//! Home Vault primary timezone resolution (`.advance/timezone.json` + `TZ` + OS IANA zone)
//! and Tier 3 `# Current Time` dynamic turn-time reader.
//!
//! Architecture invariants:
//! 1. **Tier 1b `# Runtime State` stays prompt-cache stable**: it reports the Home Vault's
//!    primary IANA timezone (`HomeTimezoneResolver::resolve()`), re-read per assembly via an
//!    `mtime`-cached check of `<home>/.advance/timezone.json` so explicit Primary Vault edits
//!    hot-reload on the next turn without restarting the daemon, while roaming mobile clients
//!    never overwrite `.advance/timezone.json` or churn Tier 1 / Tier 2 prefix caches.
//! 2. **Tier 3 `# Current Time` follows the active operator device**: when an interactive
//!    client sends `client_timezone` on `POST /client/messages`, [`ProductionTurnTimeReader`]
//!    surfaces both the active device wall-clock time and (when roaming across zones) the Home
//!    Vault wall-clock time strictly after the `2->3` cache breakpoint.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use advance_context_engine::{TurnTimeContext, TurnTimeContextReader};
use chrono::{DateTime, Datelike, Offset, Utc, Weekday};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};

use crate::reply::ReplyRegistry;

/// Maximum byte size accepted for `<home>/.advance/timezone.json`.
const MAX_TIMEZONE_FILE_BYTES: u64 = 4096;

/// Relative path under `<home>` storing the Primary Vault's timezone configuration.
pub const HOME_TIMEZONE_REL_PATH: &str = ".advance/timezone.json";

/// Callback returning the live Home Vault [`Tz`].
pub type HomeTimezoneSource = Arc<dyn Fn() -> Tz + Send + Sync>;

/// Persisted Primary Vault timezone policy (`<home>/.advance/timezone.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeTimezonePolicyFile {
    /// `"auto"` (follow Primary Host OS timezone) or `"pinned"` (explicit operator override on
    /// the Primary Host).
    #[serde(default)]
    pub mode: String,
    /// Validated IANA timezone identifier (e.g. `"Asia/Shanghai"`, `"America/Los_Angeles"`).
    /// In `"pinned"` mode, authoritative; in `"auto"` mode, optionally mirrors the Primary
    /// Host's detected system IANA identifier for headless/embedded parity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
}

/// Parse and normalize an IANA timezone string into [`chrono_tz::Tz`].
///
/// Strips POSIX leading `':'` (`TZ=":America/New_York"`) and normalizes common UTC aliases.
pub fn parse_iana_timezone(raw: &str) -> Option<Tz> {
    let trimmed = raw.trim().trim_start_matches(':').trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    match trimmed {
        "Z" | "UTC" | "GMT" | "Etc/UTC" | "Etc/GMT" | "Etc/Zulu" => Some(Tz::UTC),
        other => other.parse::<Tz>().ok(),
    }
}

/// Detect the host operating system's IANA timezone without unsafe FFI or external subprocesses.
///
/// 1. Inspects `/etc/localtime` symlink target (`.../zoneinfo/<Region>/<City>`, standard on
///    macOS and Linux).
/// 2. Falls back to `/etc/timezone` (Debian/Ubuntu/Alpine containers).
pub fn detect_os_iana_timezone() -> Option<Tz> {
    if let Ok(target) = fs::read_link("/etc/localtime") {
        if let Some(tz) = extract_zoneinfo_iana(&target) {
            return Some(tz);
        }
    }
    if let Ok(meta) = fs::symlink_metadata("/etc/timezone") {
        if meta.is_file() && meta.len() <= 256 {
            if let Ok(raw) = fs::read_to_string("/etc/timezone") {
                if let Some(line) = raw.lines().next() {
                    if let Some(tz) = parse_iana_timezone(line) {
                        return Some(tz);
                    }
                }
            }
        }
    }
    None
}

fn extract_zoneinfo_iana(path: &Path) -> Option<Tz> {
    let text = path.to_str()?.replace('\\', "/");
    let (_, after) = text.rsplit_once("zoneinfo/")?;
    let candidate = after
        .strip_prefix("posix/")
        .or_else(|| after.strip_prefix("right/"))
        .unwrap_or(after);
    parse_iana_timezone(candidate)
}

/// Resolve the Home Vault's primary [`Tz`] once (uncached convenience entry).
///
/// Precedence:
/// 1. `<home>/.advance/timezone.json` (`timezone` when non-symlink regular file `<= 4 KiB`)
/// 2. `TZ` environment variable (when non-empty and valid IANA identifier)
/// 3. Host OS IANA timezone (`/etc/localtime` symlink / `/etc/timezone`)
/// 4. [`Tz::UTC`]
pub fn resolve_home_timezone(home_root: Option<&Path>) -> Tz {
    if let Some(root) = home_root {
        if let Some(tz) = read_timezone_policy_file(&root.join(HOME_TIMEZONE_REL_PATH)) {
            return tz;
        }
    }
    if let Ok(env_tz) = std::env::var("TZ") {
        if let Some(tz) = parse_iana_timezone(&env_tz) {
            return tz;
        }
    }
    detect_os_iana_timezone().unwrap_or(Tz::UTC)
}

fn read_timezone_policy_file(path: &Path) -> Option<Tz> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_TIMEZONE_FILE_BYTES {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let parsed: HomeTimezonePolicyFile = serde_json::from_str(&raw).ok()?;
    parsed.timezone.as_deref().and_then(parse_iana_timezone)
}

#[derive(Default)]
struct CachedPolicyState {
    initialized: bool,
    mtime: Option<SystemTime>,
    parsed: Option<Tz>,
}

/// `mtime`-cached live Home Vault timezone resolver bound to one `<home>` root.
///
/// Re-checks `symlink_metadata` on `<home>/.advance/timezone.json` at each lookup so manual
/// Primary Vault timezone updates hot-reload immediately on the next turn without re-reading or
/// re-parsing JSON when unchanged.
pub struct HomeTimezoneResolver {
    policy_path: Option<PathBuf>,
    cache: Mutex<CachedPolicyState>,
    os_fallback: Option<Tz>,
}

impl HomeTimezoneResolver {
    pub fn new(home_root: Option<PathBuf>) -> Self {
        Self {
            policy_path: home_root.map(|r| r.join(HOME_TIMEZONE_REL_PATH)),
            cache: Mutex::new(CachedPolicyState::default()),
            os_fallback: detect_os_iana_timezone(),
        }
    }

    pub fn into_source(self: Arc<Self>) -> HomeTimezoneSource {
        Arc::new(move || self.resolve())
    }

    pub fn resolve(&self) -> Tz {
        if let Some(path) = &self.policy_path {
            let current_mtime = fs::symlink_metadata(path)
                .ok()
                .filter(|m| {
                    !m.file_type().is_symlink() && m.is_file() && m.len() <= MAX_TIMEZONE_FILE_BYTES
                })
                .and_then(|m| m.modified().ok());
            let mut guard = self.cache.lock().unwrap_or_else(|p| p.into_inner());
            if !guard.initialized || guard.mtime != current_mtime {
                guard.initialized = true;
                guard.mtime = current_mtime;
                guard.parsed = if current_mtime.is_some() {
                    read_timezone_policy_file(path)
                } else {
                    None
                };
            }
            if let Some(tz) = guard.parsed {
                return tz;
            }
        }
        if let Ok(env_tz) = std::env::var("TZ") {
            if let Some(tz) = parse_iana_timezone(&env_tz) {
                return tz;
            }
        }
        self.os_fallback.unwrap_or(Tz::UTC)
    }
}

/// Format an instant in `tz` for Tier 3 `# Current Time`, e.g.:
/// `"2026-12-27 (Sunday) 22:30 Asia/Shanghai (UTC+08:00)"`.
pub fn format_wall_clock_for_tier3(utc_now: DateTime<Utc>, tz: Tz) -> String {
    let local = utc_now.with_timezone(&tz);
    let weekday = match local.weekday() {
        Weekday::Mon => "Monday",
        Weekday::Tue => "Tuesday",
        Weekday::Wed => "Wednesday",
        Weekday::Thu => "Thursday",
        Weekday::Fri => "Friday",
        Weekday::Sat => "Saturday",
        Weekday::Sun => "Sunday",
    };
    let secs = local.offset().fix().local_minus_utc();
    let sign = if secs >= 0 { '+' } else { '-' };
    let abs = secs.unsigned_abs();
    let hh = abs / 3600;
    let mm = (abs % 3600) / 60;
    format!(
        "{} ({weekday}) {} {} (UTC{sign}{hh:02}:{mm:02})",
        local.format("%Y-%m-%d"),
        local.format("%H:%M"),
        tz.name()
    )
}

/// Production [`TurnTimeContextReader`] backed by the Home Vault's live [`HomeTimezoneSource`]
/// and the [`ReplyRegistry`]'s per-message / per-turn active client timezone ledger.
pub struct ProductionTurnTimeReader {
    home_tz: HomeTimezoneSource,
    replies: Option<Arc<ReplyRegistry>>,
    clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
}

impl ProductionTurnTimeReader {
    pub fn new(home_tz: HomeTimezoneSource, replies: Option<Arc<ReplyRegistry>>) -> Self {
        Self {
            home_tz,
            replies,
            clock: Arc::new(Utc::now),
        }
    }

    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }
}

impl TurnTimeContextReader for ProductionTurnTimeReader {
    fn resolve_turn_time(
        &self,
        agent_id: &str,
        message_id: &str,
        _execution_id: Option<&str>,
    ) -> Option<TurnTimeContext> {
        let now = (self.clock)();
        let home = (self.home_tz)();
        let active = self
            .replies
            .as_ref()
            .and_then(|r| r.client_timezone_for_turn(agent_id, message_id))
            .unwrap_or(home);
        let home_display = format_wall_clock_for_tier3(now, home);
        let active_display = if active == home {
            home_display.clone()
        } else {
            format_wall_clock_for_tier3(now, active)
        };
        Some(TurnTimeContext {
            active_timezone: active.name().to_string(),
            active_now_display: active_display,
            home_timezone: home.name().to_string(),
            home_now_display: home_display,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn parses_iana_and_posix_colon_prefixes() {
        assert_eq!(
            parse_iana_timezone("Asia/Shanghai"),
            Some(Tz::Asia__Shanghai)
        );
        assert_eq!(
            parse_iana_timezone(":America/Los_Angeles"),
            Some(Tz::America__Los_Angeles)
        );
        assert_eq!(parse_iana_timezone("UTC"), Some(Tz::UTC));
        assert_eq!(parse_iana_timezone("Not/AZone"), None);
    }

    #[test]
    fn extracts_iana_from_zoneinfo_symlink_paths() {
        assert_eq!(
            extract_zoneinfo_iana(Path::new("/var/db/timezone/zoneinfo/America/Los_Angeles")),
            Some(Tz::America__Los_Angeles)
        );
        assert_eq!(
            extract_zoneinfo_iana(Path::new("/usr/share/zoneinfo/posix/Asia/Tokyo")),
            Some(Tz::Asia__Tokyo)
        );
    }

    #[test]
    fn home_timezone_resolver_hot_reloads_policy_file_changes() {
        let tmp = tempfile::TempDir::new().unwrap();
        let adv = tmp.path().join(".advance");
        fs::create_dir_all(&adv).unwrap();
        let file = adv.join("timezone.json");
        fs::write(&file, r#"{"mode":"pinned","timezone":"Asia/Shanghai"}"#).unwrap();

        let resolver = HomeTimezoneResolver::new(Some(tmp.path().to_path_buf()));
        assert_eq!(resolver.resolve(), Tz::Asia__Shanghai);

        // Ensure mtime advances or file replacement triggers re-read.
        std::thread::sleep(std::time::Duration::from_millis(15));
        fs::write(&file, r#"{"mode":"pinned","timezone":"America/New_York"}"#).unwrap();
        assert_eq!(resolver.resolve(), Tz::America__New_York);
    }

    #[test]
    fn formats_wall_clock_with_weekday_and_utc_offset() {
        let instant = Utc.with_ymd_and_hms(2026, 12, 27, 14, 30, 0).unwrap();
        assert_eq!(
            format_wall_clock_for_tier3(instant, Tz::Asia__Shanghai),
            "2026-12-27 (Sunday) 22:30 Asia/Shanghai (UTC+08:00)"
        );
        assert_eq!(
            format_wall_clock_for_tier3(instant, Tz::America__Los_Angeles),
            "2026-12-27 (Sunday) 06:30 America/Los_Angeles (UTC-08:00)"
        );
    }
}
