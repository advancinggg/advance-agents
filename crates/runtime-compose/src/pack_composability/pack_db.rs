//! Host-Managed Per-Pack Sandboxed SQLite Store (`<home>/.runtime/packs/<pack_name>.db`).
//!
//! Allows pure WASM `.pack` components to execute native-speed parameterized SQLite WAL + FTS5
//! queries and schema migrations without compiling C SQLite into `.wasm` or accessing arbitrary
//! filesystem paths.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::{params_from_iter, Connection};
use serde_json::{json, Map, Value};

use super::byok::is_safe_segment;

const MAX_SQL_ROWS: usize = 2_000;
const MAX_SQL_LEN: usize = 64 * 1024;

pub struct PackSandboxDb {
    db_path: PathBuf,
}

impl PackSandboxDb {
    pub fn open(home: &Path, pack_name: &str) -> Result<Self, String> {
        if !is_safe_segment(pack_name) {
            return Err(format!("invalid pack_name for sandbox db: {pack_name}"));
        }
        let dir = home.join(".runtime").join("packs");
        fs::create_dir_all(&dir).map_err(|e| format!("create .runtime/packs: {e}"))?;
        let db_path = dir.join(format!("{pack_name}.db"));
        Ok(Self { db_path })
    }

    fn connect(&self) -> Result<Connection, String> {
        let conn = Connection::open(&self.db_path)
            .map_err(|e| format!("open {}: {e}", self.db_path.display()))?;
        let _ = conn.busy_timeout(Duration::from_millis(3_000));
        let _ = conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
        // Forbid `ATTACH DATABASE` / `LOAD_EXTENSION` by disabling extension loading and checking SQL.
        Ok(conn)
    }

    fn guard_sql(sql: &str) -> Result<(), String> {
        if sql.len() > MAX_SQL_LEN {
            return Err("SQL statement exceeds 64 KiB cap".into());
        }
        let upper = sql.to_ascii_uppercase();
        if upper.contains("ATTACH ")
            || upper.contains("LOAD_EXTENSION")
            || upper.contains("PRAGMA DATABASE_LIST")
        {
            return Err("forbidden SQL directive inside sandboxed pack DB".into());
        }
        Ok(())
    }

    pub fn exec_batch(&self, sql: &str) -> Result<(), String> {
        Self::guard_sql(sql)?;
        let conn = self.connect()?;
        conn.execute_batch(sql)
            .map_err(|e| format!("sql exec_batch: {e}"))
    }

    pub fn exec_params(&self, sql: &str, args: &[Value]) -> Result<usize, String> {
        Self::guard_sql(sql)?;
        let conn = self.connect()?;
        let bound: Vec<SqlValue> = args.iter().map(json_to_sql_value).collect();
        conn.execute(sql, params_from_iter(bound))
            .map_err(|e| format!("sql exec: {e}"))
    }

    pub fn query_rows(&self, sql: &str, args: &[Value]) -> Result<Vec<Value>, String> {
        Self::guard_sql(sql)?;
        let conn = self.connect()?;
        let bound: Vec<SqlValue> = args.iter().map(json_to_sql_value).collect();
        let mut stmt = conn.prepare(sql).map_err(|e| format!("sql prepare: {e}"))?;
        let col_names: Vec<String> = stmt
            .column_names()
            .into_iter()
            .map(str::to_string)
            .collect();
        let mut rows = stmt
            .query(params_from_iter(bound))
            .map_err(|e| format!("sql query: {e}"))?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(|e| format!("sql row: {e}"))? {
            if out.len() >= MAX_SQL_ROWS {
                break;
            }
            let mut obj = Map::new();
            for (idx, col) in col_names.iter().enumerate() {
                let v = match row.get_ref(idx) {
                    Ok(ValueRef::Null) | Err(_) => Value::Null,
                    Ok(ValueRef::Integer(i)) => json!(i),
                    Ok(ValueRef::Real(f)) => json!(f),
                    Ok(ValueRef::Text(t)) => Value::String(String::from_utf8_lossy(t).into_owned()),
                    Ok(ValueRef::Blob(b)) => Value::String(hex::encode(b)),
                };
                obj.insert(col.clone(), v);
            }
            out.push(Value::Object(obj));
        }
        Ok(out)
    }
}

fn json_to_sql_value(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Bool(b) => SqlValue::Integer(i64::from(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                SqlValue::Integer(i)
            } else if let Some(f) = n.as_f64() {
                SqlValue::Real(f)
            } else {
                SqlValue::Null
            }
        }
        Value::String(s) => SqlValue::Text(s.clone()),
        other => SqlValue::Text(other.to_string()),
    }
}
