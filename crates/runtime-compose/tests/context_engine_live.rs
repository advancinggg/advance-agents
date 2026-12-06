//! The context engine against a real model service, through the production composition.
//!
//! Opt-in. Every test is `#[ignore]` and reads four variables:
//!
//! - `ADVANCE_LIVE_LLM_ENDPOINT` — the origin of an OpenAI-compatible service
//!   (`/v1/chat/completions` and `/v1/embeddings` are appended), `https://…`.
//! - `ADVANCE_LIVE_LLM_KEY_FILE` — a file holding the API key. The key itself is never
//!   put in a variable, a command line or the output.
//! - `ADVANCE_LIVE_LLM_MODEL` — the chat model id.
//! - `ADVANCE_LIVE_LLM_EMBEDDING_MODEL` — the embedding model id.
//!
//! With none of them set a test prints `LIVE_SKIPPED` and passes; with some set it fails,
//! naming the missing ones.
//!
//! ```text
//! ADVANCE_LIVE_LLM_ENDPOINT=… ADVANCE_LIVE_LLM_KEY_FILE=… ADVANCE_LIVE_LLM_MODEL=… \
//! ADVANCE_LIVE_LLM_EMBEDDING_MODEL=… cargo test -p advance-runtime-compose \
//!     --test context_engine_live -- --ignored --nocapture --test-threads 1
//! ```
//!
//! Everything is `compose()` on a home as `advance init` creates one (a repository) whose
//! root agent declares `memory`, and the LLM
//! egress chain is the production one with the live DNS guard and the live network. A tap
//! between the chain and the network keeps each exchange's host, path, JSON bodies,
//! status and duration — never a header, so never the key. Every prompt is made up:
//! nothing of a person or a project leaves the machine.
//!
//! What a scripted peer cannot show, and these do:
//! - the service takes the requests the engine really makes (the turn, the turn-end
//!   extraction, the embeddings), with the models the entry names;
//! - vectors of a real embedding model route a question into the task of the earlier turn
//!   about its subject, and not turns about something else, and the model answers from that
//!   turn, carried in the question's recent window — also after a restart, from the index on
//!   disk (PRD §11.3.1); where a short follow-up is routed is reported;
//! - a turn indexed while its agent could not embed is recalled once it can;
//! - a child agent's question joins its own earlier turn's task, and nothing of its parent's
//!   reaches it;
//! - the knowledge a real model extracts from a deleted agent's turn is taken over by its
//!   parent, as history, and recalled by it, in the knowledge store and in the prompt;
//! - a note of the Vault, indexed and embedded at a turn end, is recalled by a later question
//!   about it, and the model answers from it;
//! - when a real model answers a Client API message with a tool call first, the answer of
//!   the call after the tool result reaches the stream the message's status names;
//! - at a task's twentieth turn a real model summarizes the turns as an epoch within its
//!   schema, and a later turn in the compact mode, whose prompt carries the epoch for those
//!   turns, answers from what only the epoch holds;
//! - a short follow-up ("Tell me more.") stays in the task of the turn before it, after notes
//!   of other subjects that asked for the same reply word: no turn's digest keeps it;
//! - a due turn end's L6 run, off the turn, has a real model classify the agent's notes within
//!   the schema; the run writes the map and commits it, and the next turn's ⑨ lists the topic.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use advance_runtime_compose::test_support::fixture::{FixtureHome, ROOT_MAILBOX};
use advance_runtime_compose::test_support::LlmSecurityOverride;
use advance_shared_types::security_validator::{HttpRequest, HttpResponse, RedirectCheck};
use cap_http::{DefaultSsrfGuard, ExecutorError, HttpExecutor, ReqwestHttpExecutor};
use cap_memory::{RusqliteSqliteIndex, SqliteIndex, TurnIndexRow};
use serde_json::{json, Value};

#[path = "support/context_home.rs"]
mod context_home;
use context_home::{
    contents, give_child_the_default_driver, is_epoch, is_extraction, is_reconcile,
    is_routing_judgement, memory_home, recalled_context, recalled_turns, serve, text_of, Agent,
    Client,
};

/// The longest a turn of a real model, with the turn-end pipeline after it, may take.
const WAIT: Duration = Duration::from_secs(300);

// ---------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------

const ENDPOINT: &str = "ADVANCE_LIVE_LLM_ENDPOINT";
const KEY_FILE: &str = "ADVANCE_LIVE_LLM_KEY_FILE";
const MODEL: &str = "ADVANCE_LIVE_LLM_MODEL";
const EMBEDDING_MODEL: &str = "ADVANCE_LIVE_LLM_EMBEDDING_MODEL";

/// The service a run was pointed at. (No `Debug`: it holds the key.)
struct Live {
    endpoint: String,
    key: String,
    chat_model: String,
    embedding_model: String,
}

/// The service the variables name, or `None` (with a `LIVE_SKIPPED` line) when none of
/// them is set.
fn live() -> Option<Live> {
    let names = [ENDPOINT, KEY_FILE, MODEL, EMBEDDING_MODEL];
    let values: Vec<Option<String>> = names
        .iter()
        .map(|name| {
            std::env::var(name)
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        })
        .collect();
    if values.iter().all(Option::is_none) {
        println!(
            "LIVE_SKIPPED: set {} to call a real model service",
            names.join(", ")
        );
        return None;
    }
    let missing: Vec<&str> = names
        .iter()
        .zip(&values)
        .filter(|(_, value)| value.is_none())
        .map(|(name, _)| *name)
        .collect();
    assert!(missing.is_empty(), "set {} as well", missing.join(", "));
    let mut values = values.into_iter().flatten();
    let (endpoint, key_file, chat_model, embedding_model) = (
        values.next().expect("endpoint"),
        values.next().expect("key file"),
        values.next().expect("chat model"),
        values.next().expect("embedding model"),
    );
    assert!(
        endpoint.starts_with("https://"),
        "{ENDPOINT} is an https origin"
    );
    for id in [&chat_model, &embedding_model] {
        assert!(
            !id.contains(['"', '\\', '\n']),
            "a model id is written into the provider list as it is: {id:?}"
        );
    }
    // Only the kind of a failure is shown: the path is the operator's own.
    let key = std::fs::read_to_string(&key_file)
        .unwrap_or_else(|e| panic!("read the file {KEY_FILE} names: {}", e.kind()))
        .trim()
        .to_string();
    assert!(!key.is_empty(), "the file {KEY_FILE} names is empty");
    Some(Live {
        endpoint: endpoint.trim_end_matches('/').to_string(),
        key,
        chat_model,
        embedding_model,
    })
}

impl Live {
    /// The `llm-providers:` item `id` on the service (openai-chat dialect, cloud-http),
    /// its id and its API key. `embeds`: whether the item names the embedding model.
    fn entry(&self, id: &'static str, embeds: bool) -> (&'static str, String, String) {
        let mut item = format!(
            "  - id: {id}\n    endpoint: {endpoint}\n    api-key-secret: {id}-api-key\n    model-aliases: {{ default: \"{model}\" }}\n    cost-per-mtoken-in: 1.0\n    cost-per-mtoken-out: 2.0\n    rate-limit: {{ requests-per-minute: 1000, tokens-per-minute: 1000000 }}\n    generate-timeout-secs: 120\n",
            endpoint = self.endpoint,
            model = self.chat_model,
        );
        if embeds {
            item.push_str(&format!(
                "    embedding-model: \"{}\"\n",
                self.embedding_model
            ));
        }
        (id, item, self.key.clone())
    }

    fn private_entry(&self, id: &'static str, embeds: bool) -> (&'static str, String, String) {
        let (id, mut item, key) = self.entry(id, embeds);
        item.push_str("    private-inference: true\n");
        (id, item, key)
    }

    fn host(&self) -> &str {
        let rest = self
            .endpoint
            .strip_prefix("https://")
            .unwrap_or(&self.endpoint);
        rest.split('/').next().unwrap_or(rest)
    }
}

// ---------------------------------------------------------------------------
// The tap
// ---------------------------------------------------------------------------

/// One buffered exchange with the model service. No header is kept: the API key travels
/// in one.
#[derive(Clone)]
struct Exchange {
    host: String,
    /// `v1/chat/completions`, `v1/embeddings`.
    path: String,
    request: Value,
    /// `None`: the transport failed before an answer, or the exchange was dropped.
    status: Option<u16>,
    response: Value,
    took: Duration,
    /// The caller stopped waiting (a deadline, a cancelled turn) before an answer came.
    dropped: bool,
}

impl Exchange {
    fn is_embedding(&self) -> bool {
        self.path == "v1/embeddings"
    }

    fn is_chat(&self) -> bool {
        self.path == "v1/chat/completions"
    }

    /// The vector an embedding exchange was answered with, empty when there is none.
    fn vector(&self) -> Vec<f64> {
        self.response
            .pointer("/data/0/embedding")
            .and_then(Value::as_array)
            .map(|vector| vector.iter().filter_map(Value::as_f64).collect())
            .unwrap_or_default()
    }

    /// The text a chat exchange was answered with, empty when there is none (a tool call).
    fn answer(&self) -> String {
        self.response
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    }

    /// The names of the tools a chat exchange was answered with a call of.
    fn tool_calls(&self) -> Vec<String> {
        self.response
            .pointer("/choices/0/message/tool_calls")
            .and_then(Value::as_array)
            .map(|calls| {
                calls
                    .iter()
                    .filter_map(|call| call.pointer("/function/name").and_then(Value::as_str))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// The live network of the LLM egress chain, keeping what crosses it.
struct Tap {
    network: ReqwestHttpExecutor,
    exchanges: Mutex<Vec<Exchange>>,
}

impl Tap {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            network: ReqwestHttpExecutor::new(),
            exchanges: Mutex::new(Vec::new()),
        })
    }

    fn len(&self) -> usize {
        self.exchanges.lock().unwrap().len()
    }

    fn since(&self, from: usize) -> Vec<Exchange> {
        self.exchanges.lock().unwrap()[from..].to_vec()
    }

    /// The live DNS guard and this tap as the DNS and the network of the egress chain.
    fn security(self: &Arc<Self>) -> LlmSecurityOverride {
        LlmSecurityOverride {
            ssrf: Arc::new(DefaultSsrfGuard::new()),
            executor: Arc::clone(self) as Arc<dyn HttpExecutor>,
        }
    }
}

#[async_trait::async_trait]
impl HttpExecutor for Tap {
    async fn execute(
        &self,
        req: &HttpRequest,
        redirect_check: Arc<dyn RedirectCheck>,
    ) -> Result<HttpResponse, ExecutorError> {
        let rest = req.url.strip_prefix("https://").unwrap_or(&req.url);
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        // Kept from the start: an exchange the caller stops waiting for shows as dropped.
        let mut pending = Pending {
            tap: self,
            index: {
                let mut exchanges = self.exchanges.lock().unwrap();
                exchanges.push(Exchange {
                    host: host.to_string(),
                    path: path.to_string(),
                    request: serde_json::from_slice(&req.body).unwrap_or(Value::Null),
                    status: None,
                    response: Value::Null,
                    took: Duration::ZERO,
                    dropped: true,
                });
                exchanges.len() - 1
            },
            started: Instant::now(),
            answered: false,
        };
        let outcome = self.network.execute(req, redirect_check).await;
        {
            let mut exchanges = self.exchanges.lock().unwrap();
            let exchange = &mut exchanges[pending.index];
            if let Ok(answer) = &outcome {
                exchange.status = Some(answer.status);
                exchange.response = serde_json::from_slice(&answer.body).unwrap_or(Value::Null);
            }
            exchange.took = pending.started.elapsed();
            exchange.dropped = false;
        }
        pending.answered = true;
        outcome
    }
}

/// One exchange in flight: when it is dropped before an answer, notes how long it ran.
struct Pending<'a> {
    tap: &'a Tap,
    index: usize,
    started: Instant,
    answered: bool,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.answered {
            if let Ok(mut exchanges) = self.tap.exchanges.lock() {
                exchanges[self.index].took = self.started.elapsed();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// One turn, and what crossed the network during it
// ---------------------------------------------------------------------------

/// The exchanges of one turn, from its message to the end of its turn-end pipeline.
struct Trace {
    /// The message the turn was started with.
    said: String,
    exchanges: Vec<Exchange>,
}

impl Trace {
    /// The agent's own model requests, in order: the chat requests that carry the turn's
    /// message and are neither the turn-end extraction nor a routing judgement, which quotes
    /// the message too. (A turn makes several when the model calls a tool. Any other chat
    /// request of the turn is the host's own — the extraction, a judgement, a consolidation —
    /// made on the agent's entry.)
    fn model_requests(&self) -> Vec<&Exchange> {
        self.exchanges
            .iter()
            .filter(|exchange| {
                exchange.is_chat()
                    && !is_extraction(&exchange.request)
                    && !is_reconcile(&exchange.request)
                    && !is_epoch(&exchange.request)
                    && !is_routing_judgement(&exchange.request)
                    && !is_l6_classification(&exchange.request)
                    && !is_l6_synthesis(&exchange.request)
                    && contents(&exchange.request).contains(&self.said)
            })
            .collect()
    }

    fn extractions(&self) -> Vec<&Exchange> {
        self.exchanges
            .iter()
            .filter(|exchange| exchange.is_chat() && is_extraction(&exchange.request))
            .collect()
    }

    /// The turn end's relation judgements (PRD §11.5.1).
    fn reconciles(&self) -> Vec<&Exchange> {
        self.exchanges
            .iter()
            .filter(|exchange| exchange.is_chat() && is_reconcile(&exchange.request))
            .collect()
    }

    /// The turn end's epoch requests (PRD §11.3.3 L3).
    fn epochs(&self) -> Vec<&Exchange> {
        self.exchanges
            .iter()
            .filter(|exchange| exchange.is_chat() && is_epoch(&exchange.request))
            .collect()
    }

    fn embeddings(&self) -> Vec<&Exchange> {
        self.exchanges
            .iter()
            .filter(|exchange| exchange.is_embedding())
            .collect()
    }

    /// All message contents of the turn's first model request: the assembled context.
    fn prompt(&self) -> String {
        self.model_requests()
            .first()
            .map(|exchange| contents(&exchange.request))
            .unwrap_or_default()
    }

    /// The last text the model answered the agent with.
    fn answer(&self) -> String {
        self.model_requests()
            .iter()
            .rev()
            .map(|exchange| exchange.answer())
            .find(|answer| !answer.trim().is_empty())
            .unwrap_or_default()
    }

    /// The `## Related Turns` items of the assembled context, best first.
    fn recalled(&self) -> Vec<String> {
        recalled_turns(&self.prompt())
            .into_iter()
            .map(str::to_string)
            .collect()
    }

    /// Print what the turn did. Everything shown is made-up text or a number.
    fn report(&self, who: &str) {
        println!("--- {who}: {:?}", self.said);
        for exchange in &self.exchanges {
            let status = match (exchange.status, exchange.dropped) {
                (Some(status), _) => status.to_string(),
                (None, true) => "DROPPED".to_string(),
                (None, false) => "no answer".to_string(),
            };
            let what = if exchange.is_embedding() {
                format!(
                    "embedding [{} dims] of {:?}",
                    exchange.vector().len(),
                    brief(&text_of(&exchange.request, "input"), 70)
                )
            } else if is_extraction(&exchange.request) {
                format!("extraction -> {:?}", brief(&exchange.answer(), 160))
            } else if is_reconcile(&exchange.request) {
                format!(
                    "a relation judgement -> {:?}",
                    brief(&exchange.answer(), 160)
                )
            } else if is_routing_judgement(&exchange.request) {
                format!(
                    "a routing judgement -> {:?}",
                    brief(&exchange.answer(), 160)
                )
            } else if is_epoch(&exchange.request) {
                format!("an epoch -> {:?}", brief(&exchange.answer(), 160))
            } else if contents(&exchange.request).contains(&self.said) {
                let calls = exchange.tool_calls();
                if calls.is_empty() {
                    format!(
                        "the agent's request -> {:?}",
                        brief(&exchange.answer(), 160)
                    )
                } else {
                    format!("the agent's request -> calls {}", calls.join(", "))
                }
            } else {
                format!("a host call -> {:?}", brief(&exchange.answer(), 160))
            };
            println!("    {status} {:>6} ms  {what}", exchange.took.as_millis());
        }
        for line in self.recalled() {
            println!("    recalled {}", brief(&line, 150));
        }
    }

    /// The service answered every exchange of the turn. A request it left unanswered
    /// past the entry's timeout is the service's hiccup, not the engine's: the engine
    /// then falls back as designed (a turn digest without the model, and no extraction
    /// for a while), and what this test looks at next would fail for that reason alone.
    /// The follow-up judgement is the exception: routing waits for it only so long
    /// (`FOLLOW_UP_JUDGEMENT_SECS`), which a reasoning model can pass on a message that may
    /// or may not follow up, and then starts a new task (MODULE-010 §1.4.2) — an outcome
    /// each test's routing checks see. So is an L6 run's request: the run goes on after the
    /// turn end that started it, so its request may still be on its way when the turn ends;
    /// the L6 test looks at its answer once the run has ended.
    fn assert_answered(&self) {
        for exchange in &self.exchanges {
            if exchange.dropped
                && (is_follow_up_judgement(&exchange.request)
                    || is_l6_classification(&exchange.request)
                    || is_l6_synthesis(&exchange.request))
            {
                continue;
            }
            assert!(
                exchange.status == Some(200),
                "the model service did not answer a request of this turn ({} after {} ms, {}) — \
                 a service hiccup, not an engine defect; run the test again",
                exchange.path,
                exchange.took.as_millis(),
                match (exchange.status, exchange.dropped) {
                    (Some(status), _) => format!("status {status}"),
                    (None, true) => "dropped: no answer before the timeout".to_string(),
                    (None, false) => "the transport failed".to_string(),
                },
            );
        }
    }

    /// Every exchange went to the service's host, a chat one for the chat model and an
    /// embedding one for the embedding model.
    fn assert_asked_of(&self, live: &Live) {
        for exchange in &self.exchanges {
            assert_eq!(
                exchange.host,
                live.host(),
                "a request left for another host"
            );
            let model = text_of(&exchange.request, "model");
            if exchange.is_embedding() {
                assert_eq!(model, live.embedding_model, "an embedding request");
            } else {
                assert!(exchange.is_chat(), "an unexpected path: {}", exchange.path);
                assert_eq!(model, live.chat_model, "a chat request");
            }
        }
    }

    /// The turn was embedded: at least one embedding was asked for, and every one was
    /// answered with a vector of the same length. Returns that length.
    fn assert_embedded(&self) -> usize {
        let lengths: Vec<usize> = self
            .embeddings()
            .iter()
            .map(|exchange| {
                assert_eq!(exchange.status, Some(200), "an embedding request");
                exchange.vector().len()
            })
            .collect();
        let dimensions = *lengths.first().expect("the turn asked for an embedding");
        assert!(dimensions > 0, "an embedding without a vector");
        assert!(
            lengths.iter().all(|length| *length == dimensions),
            "vectors of several lengths: {lengths:?}"
        );
        dimensions
    }
}

/// Whether a chat body is task routing's follow-up judgement (MODULE-010 §1.4.2), the one
/// routing call the engine bounds in time itself.
fn is_follow_up_judgement(body: &Value) -> bool {
    contents(body).contains("Reply with one word: follow-up or new.")
}

/// The first `limit` characters of `text` on one line.
fn brief(text: &str, limit: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= limit {
        flat
    } else {
        format!("{}…", flat.chars().take(limit).collect::<String>())
    }
}

/// The task and the turn a `# Related Turns` item names: `- {task}#turn-{n} ({score}) —
/// {digest}` for a turn listed as its digest, `## Turn {n} of {task} · {time}` for one loaded
/// whole.
fn recalled_turn_key(item: &str) -> Option<(String, u32)> {
    if let Some(rest) = item.strip_prefix("## Turn ") {
        let (turn, rest) = rest.split_once(" of ")?;
        let (task, _) = rest.split_once(" · ")?;
        return Some((task.to_string(), turn.parse().ok()?));
    }
    let (task, rest) = item.strip_prefix("- ")?.split_once("#turn-")?;
    let turn: String = rest.chars().take_while(char::is_ascii_digit).collect();
    Some((task.to_string(), turn.parse().ok()?))
}

/// The facts an extraction answer lists (`cross_task` items, or items with no class), as
/// written; none when the answer is no JSON object.
fn extracted_facts(answer: &str) -> Vec<String> {
    let json = answer
        .trim()
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```");
    let Ok(answer) = serde_json::from_str::<Value>(json.trim()) else {
        return Vec::new();
    };
    answer
        .get("knowledge")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|item| {
            matches!(
                item.get("class").and_then(Value::as_str),
                None | Some("cross_task")
            )
        })
        .filter_map(|item| item.get("content").and_then(Value::as_str))
        .map(str::to_string)
        .collect()
}

/// The cosine of a vector the service answered with and one the index holds.
fn cosine(asked: &[f64], stored: &[f32]) -> f64 {
    let dot: f64 = asked
        .iter()
        .zip(stored)
        .map(|(a, s)| a * f64::from(*s))
        .sum();
    let asked_norm = asked.iter().map(|a| a * a).sum::<f64>().sqrt();
    let stored_norm = stored
        .iter()
        .map(|s| f64::from(*s) * f64::from(*s))
        .sum::<f64>()
        .sqrt();
    dot / (asked_norm * stored_norm)
}

/// Whether `text` names one of `words`, whatever the case.
fn mentions(text: &str, words: &[&str]) -> bool {
    let text = text.to_lowercase();
    words.iter().any(|word| text.contains(&word.to_lowercase()))
}

/// The task the latest assembly of `context` ran in, routed to a new task or an existing one
/// as `new` says (PRD §11.3.1).
fn routed_task(context: &Value, new: bool) -> String {
    assert_eq!(
        context.pointer("/latest/routing/is_new_task"),
        Some(&Value::Bool(new)),
        "{context}"
    );
    context
        .pointer("/latest/task_id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the turn ran in a task: {context}"))
        .to_string()
}

/// What an assembled prompt carries from `# Recent Turns` on (MODULE-010 §1.4.3 ⑯): the task's
/// latest turns, then the turn's own messages. Empty when no turn is carried whole.
fn from_recent_turns(prompt: &str) -> &str {
    prompt
        .split_once("# Recent Turns")
        .map_or("", |(_, rest)| rest)
}

/// Report where routing put the turn of `said` (PRD §11.3.1): its task, whether it is
/// `task`, and the top-1 similarity behind the decision.
fn report_routing(context: &Value, said: &str, task: &str) {
    let ran_in = context
        .pointer("/latest/task_id")
        .and_then(Value::as_str)
        .unwrap_or("none");
    println!(
        "LIVE routing of {said:?}: {} task {ran_in} ({}), confidence {}",
        if context.pointer("/latest/routing/is_new_task") == Some(&Value::Bool(true)) {
            "a new"
        } else {
            "the existing"
        },
        if ran_in == task {
            "the earlier turn's task"
        } else {
            "another task"
        },
        context
            .pointer("/latest/routing/confidence")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
    );
}

/// Run a turn of the root agent to its end and return what crossed the network.
async fn root_turn(tap: &Tap, client: &Client, live: &Live, say: &str) -> Trace {
    let from = tap.len();
    let _report = ReportOnPanic {
        tap,
        from,
        said: say,
    };
    client.turn(ROOT_MAILBOX, say).await;
    let trace = Trace {
        said: say.to_string(),
        exchanges: tap.since(from),
    };
    trace.report("root");
    trace.assert_answered();
    trace.assert_asked_of(live);
    trace
}

/// Reports what crossed the network since `from` when the turn panics, so a failed live turn
/// still shows each request's status, a refused one's error body, and the messages of the
/// last chat request with its answer.
struct ReportOnPanic<'a> {
    tap: &'a Tap,
    from: usize,
    said: &'a str,
}

impl Drop for ReportOnPanic<'_> {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            return;
        }
        let trace = Trace {
            said: self.said.to_string(),
            exchanges: self.tap.since(self.from),
        };
        trace.report("the failed turn");
        for exchange in trace.exchanges.iter().filter(|e| e.status != Some(200)) {
            println!(
                "    refused {:?}: {}",
                exchange.status,
                brief(&exchange.response.to_string(), 400)
            );
        }
        let Some(last) = trace.exchanges.iter().rev().find(|e| e.is_chat()) else {
            return;
        };
        let messages = last
            .request
            .get("messages")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        let tools = last
            .request
            .get("tools")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        println!(
            "    the last request: {} messages, {tools} tools offered",
            messages.len()
        );
        for message in messages {
            let text = |key: &str| message.get(key).and_then(Value::as_str).unwrap_or("-");
            let calls = message
                .get("tool_calls")
                .map_or("-".to_string(), |calls| brief(&calls.to_string(), 120));
            println!(
                "      {} {} calls={calls} {:?}",
                text("role"),
                text("tool_call_id"),
                brief(text("content"), 90)
            );
        }
        // Its answer, each text in it replaced by its length.
        let mut answer = last.response.clone();
        if let Some(message) = answer.pointer_mut("/choices/0/message") {
            for key in ["content", "reasoning_content", "reasoning"] {
                if let Some(len) = message.get(key).and_then(Value::as_str).map(str::len) {
                    message[key] = Value::String(format!("<{len} bytes>"));
                }
            }
        }
        println!("    its answer: {}", brief(&answer.to_string(), 600));
    }
}

/// Run a turn of the child at `mailbox` to its end and return what crossed the network.
async fn child_turn(tap: &Tap, client: &Client, live: &Live, mailbox: &str, say: &str) -> Trace {
    let from = tap.len();
    let _report = ReportOnPanic {
        tap,
        from,
        said: say,
    };
    client.child_turn(mailbox, say).await;
    let trace = Trace {
        said: say.to_string(),
        exchanges: tap.since(from),
    };
    trace.report(mailbox);
    trace.assert_answered();
    trace.assert_asked_of(live);
    trace
}

/// A request's size by the workspace's `bytes / 4` estimate, as the gateway's fit counts it:
/// each message's role, content, tool calls and tool-call id, and the tools it offers.
fn estimated_tokens(request: &Value) -> usize {
    let text = |value: &Value| value.as_str().map_or(0, str::len);
    let messages: usize = request
        .get("messages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|message| {
            let calls: usize = message
                .get("tool_calls")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|call| {
                    text(&call["id"])
                        + text(&call["function"]["name"])
                        + text(&call["function"]["arguments"])
                })
                .sum();
            text(&message["role"])
                + text(&message["content"])
                + calls
                + text(&message["tool_call_id"])
        })
        .sum();
    let tools: usize = request
        .get("tools")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|tool| {
            let function = &tool["function"];
            text(&function["name"])
                + text(&function["description"])
                + function
                    .get("parameters")
                    .map_or(0, |p| p.to_string().len())
        })
        .sum();
    advance_shared_types::token_estimate::tokens_from_bytes(messages + tools)
}

/// The turn rows the home's index holds for `agent_id`, read from disk once the
/// composition is shut down.
fn indexed_turns(home: &FixtureHome, agent_id: &str) -> Vec<TurnIndexRow> {
    RusqliteSqliteIndex::open(home.home().join(".agent/memory/index.sqlite"))
        .expect("the home's index")
        .list_turns_for_agent(agent_id)
}

/// Each of `rows` has a text and a vector of `dimensions` numbers, recorded as coming
/// from the service's embedding model.
fn assert_rows_embedded(rows: &[TurnIndexRow], live: &Live, dimensions: usize) {
    for row in rows {
        println!(
            "    row {}#turn-{} [{} dims, {}] {:?}",
            row.task_id,
            row.turn,
            row.embedding.len(),
            row.embedding_model.as_deref().unwrap_or("no model"),
            brief(&row.digest, 110)
        );
        assert!(!row.digest.trim().is_empty(), "a row without a text");
        assert_eq!(
            row.embedding_model.as_deref(),
            Some(live.embedding_model.as_str()),
            "the model of a stored vector"
        );
        assert_eq!(row.embedding.len(), dimensions, "a stored vector");
    }
}

// ---------------------------------------------------------------------------
// An earlier turn is recalled by what it means
// ---------------------------------------------------------------------------

const NEAR: &str = "near";

const CODENAME_FACT: &str =
    "Please remember this for later: the internal codename of the autumn release is Bluebird-7431.";
const PLANTS_NOTE: &str = "An unrelated note: the office plants are watered every Tuesday morning.";
const LUNCH_NOTE: &str = "Another note: the team lunch has moved to the cafe on Elm Street.";
const CODENAME_QUESTION: &str =
    "What is the internal codename of the autumn release? Answer with the codename only.";
const CODENAME_QUESTION_AGAIN: &str =
    "Remind me, which codename did I give you for the autumn release? Answer with the codename only.";
/// Short follow-ups that name no subject of their own: where routing puts them is reported.
const FOLLOW_UPS: [&str; 2] = ["why?", "继续"];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_real_model_routes_a_question_into_the_task_of_the_turn_it_is_about() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = memory_home(true, &[], &[live.entry(NEAR, true)], &["provider: near"]);
    let tap = &Tap::new();
    let seen = Arc::new(Mutex::new(None));

    let noted = seen.clone();
    serve(&home, tap.security(), WAIT, |client| async move {
        let fact = root_turn(tap, &client, live, CODENAME_FACT).await;
        let context = client.context_with_turns(Agent::Root, 1).await;
        assert!(
            fact.recalled().is_empty(),
            "nothing to recall on the first turn"
        );
        // The first routed turn starts a task.
        let task = routed_task(&context, true);
        // The prompt (query side) and the turn's text (index side) were both embedded.
        let dimensions = fact.assert_embedded();
        assert!(
            fact.embeddings().len() >= 2,
            "the prompt and the turn's text are embedded"
        );
        assert_eq!(
            fact.extractions().len(),
            1,
            "the turn-end extraction was asked for once"
        );

        // Two notes about something else: neither joins the codename's task.
        for (turns, note) in [(2, PLANTS_NOTE), (3, LUNCH_NOTE)] {
            let note_turn = root_turn(tap, &client, live, note).await;
            if live.chat_model.to_ascii_lowercase().contains("deepseek-v4") {
                for ex in note_turn
                    .exchanges
                    .iter()
                    .filter(|ex| is_follow_up_judgement(&ex.request))
                {
                    assert_eq!(
                        ex.request["chat_template_kwargs"],
                        json!({"thinking": false}),
                        "live DeepSeek V4 follow-up judgement must disable thinking"
                    );
                }
            }
            let context = client.context_with_turns(Agent::Root, turns).await;
            report_routing(&context, note, &task);
            assert_ne!(
                context.pointer("/latest/task_id").and_then(Value::as_str),
                Some(task.as_str()),
                "{note:?} is not about the codename: {context}"
            );
        }

        let question = root_turn(tap, &client, live, CODENAME_QUESTION).await;
        let context = client.context_with_turns(Agent::Root, 4).await;
        assert_eq!(question.assert_embedded(), dimensions);
        report_routing(&context, CODENAME_QUESTION, &task);
        let prompt = question.prompt();
        assert!(
            prompt.contains("- recall: semantic"),
            "the runtime section reports the live route: {prompt}"
        );
        // By the vectors of a real embedding model the question is about the codename: it
        // runs in the task of the turn that gave the codename, and carries that turn whole.
        assert_eq!(routed_task(&context, false), task, "{context}");
        assert!(
            context
                .pointer("/latest/routing/confidence")
                .and_then(Value::as_f64)
                .is_some_and(|confidence| confidence >= 0.5),
            "{context}"
        );
        assert!(
            mentions(from_recent_turns(&prompt), &["bluebird"]),
            "the codename's turn is in the question's recent window: {prompt}"
        );
        assert!(
            !question
                .recalled()
                .iter()
                .any(|turn| mentions(turn, &["bluebird"])),
            "the task's own turn is not recalled as another task's: {:#?}",
            question.recalled()
        );
        assert!(
            mentions(&question.answer(), &["7431"]),
            "the model answers from what the engine gave it: {:?}",
            question.answer()
        );

        // Where routing puts a follow-up that names no subject of its own.
        for (turns, follow_up) in [(5, FOLLOW_UPS[0]), (6, FOLLOW_UPS[1])] {
            root_turn(tap, &client, live, follow_up).await;
            let context = client.context_with_turns(Agent::Root, turns).await;
            report_routing(&context, follow_up, &task);
        }

        assert_eq!(
            context.pointer("/embedding/active"),
            Some(&serde_json::json!(true)),
            "{context}"
        );
        assert_eq!(
            context.pointer("/embedding/model"),
            Some(&serde_json::json!(live.embedding_model)),
            "{context}"
        );
        let root = client.listed_id(Agent::Root).await.expect("the root");
        *noted.lock().unwrap() = Some((root, dimensions, task));
    })
    .await;

    // The index on disk: every turn has a text and a vector of the service's model.
    let (root, dimensions, task) = seen.lock().unwrap().clone().expect("the first start ran");
    let rows = indexed_turns(&home, &root);
    assert_eq!(rows.len(), 6, "one row for each turn");
    assert_rows_embedded(&rows, live, dimensions);

    // A restart: the agent is pinned, so its first prompt is embedded at once, and it is
    // routed by the index on disk into the codename's task, whose turns it carries.
    let task = &task;
    serve(&home, tap.security(), WAIT, |client| async move {
        let again = root_turn(tap, &client, live, CODENAME_QUESTION_AGAIN).await;
        let context = client.context_with_turns(Agent::Root, 7).await;
        assert_eq!(again.assert_embedded(), dimensions);
        report_routing(&context, CODENAME_QUESTION_AGAIN, task);
        assert_eq!(&routed_task(&context, false), task, "{context}");
        assert!(
            mentions(from_recent_turns(&again.prompt()), &["bluebird"]),
            "after a restart the codename's turn is still in the window: {}",
            again.prompt()
        );
        assert!(
            mentions(&again.answer(), &["7431"]),
            "the model answers from what was indexed before the restart: {:?}",
            again.answer()
        );
    })
    .await;
}

// ---------------------------------------------------------------------------
// A turn indexed before its agent could embed
// ---------------------------------------------------------------------------

/// The same service under an entry that names no embedding model.
const PLAIN: &str = "plain";

const WORKSHOP_FACT: &str =
    "For the record: the quarterly planning workshop will be held in the Juniper room on the fourth floor.";
const BAKERY_NOTE: &str =
    "A separate topic: the bakery on the corner sells sourdough only on Saturdays.";
const WORKSHOP_QUESTION: &str =
    "In which room will the quarterly planning workshop be held? Answer with the room name only.";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_turn_indexed_before_its_agent_could_embed_is_recalled_once_it_can() {
    let Some(live) = live() else { return };
    let live = &live;
    // The agent starts on an entry that serves no embeddings.
    let home = memory_home(
        true,
        &[],
        &[live.entry(PLAIN, false), live.entry(NEAR, true)],
        &["provider: plain"],
    );
    let tap = &Tap::new();
    let seen = Arc::new(Mutex::new(None));

    let noted = seen.clone();
    serve(&home, tap.security(), WAIT, |client| async move {
        let fact = root_turn(tap, &client, live, WORKSHOP_FACT).await;
        client.context_with_turns(Agent::Root, 1).await;
        assert!(
            fact.embeddings().is_empty(),
            "an entry that names no embedding model is asked for none"
        );

        // The agent moves to an entry that embeds. The end of its next turn embeds the
        // first turn's text as well.
        client.pin_root(NEAR).await;
        let note = root_turn(tap, &client, live, BAKERY_NOTE).await;
        client.context_with_turns(Agent::Root, 2).await;
        let dimensions = note.assert_embedded();

        let question = root_turn(tap, &client, live, WORKSHOP_QUESTION).await;
        client.context_with_turns(Agent::Root, 3).await;
        // `# Related Turns` lists a turn as its digest or, when its retention score lets it
        // (PRD §11.3.5), whole; either way the item names the turn.
        let recalled: Vec<(String, u32)> = question
            .recalled()
            .iter()
            .map(|item| {
                recalled_turn_key(item).unwrap_or_else(|| panic!("a recalled turn: {item:?}"))
            })
            .collect();
        let asked = question
            .embeddings()
            .into_iter()
            .find(|exchange| text_of(&exchange.request, "input").contains(WORKSHOP_QUESTION))
            .map(|exchange| exchange.vector())
            .expect("the question was embedded for recall");
        assert!(
            mentions(&question.answer(), &["juniper"]),
            "the model answers from the turn that was caught up: {:?}",
            question.answer()
        );
        let root = client.listed_id(Agent::Root).await.expect("the root");
        *noted.lock().unwrap() = Some((root, dimensions, recalled, asked));
    })
    .await;

    let (root, dimensions, recalled, asked) = seen.lock().unwrap().clone().expect("the start ran");
    let rows = indexed_turns(&home, &root);
    assert_eq!(rows.len(), 3, "one row for each turn");
    assert_rows_embedded(&rows, live, dimensions);
    // The turn caught up is recalled, and it is the closest to the question of the turns
    // recalled, by the vectors the index holds, however each turn was listed.
    let closeness: Vec<(f64, &TurnIndexRow)> = recalled
        .iter()
        .map(|(task, turn)| {
            let row = rows
                .iter()
                .find(|row| &row.task_id == task && row.turn == *turn)
                .unwrap_or_else(|| panic!("a row for the recalled {task}#turn-{turn}"));
            (cosine(&asked, &row.embedding), row)
        })
        .collect();
    for (alike, row) in &closeness {
        println!(
            "    recalled {}#turn-{} {alike:.3} alike: {:?}",
            row.task_id,
            row.turn,
            brief(&row.digest, 90)
        );
    }
    let caught_up = closeness
        .iter()
        .find(|(_, row)| mentions(&row.digest, &["juniper", "workshop"]))
        .unwrap_or_else(|| panic!("the turn indexed without a vector is recalled: {recalled:?}"))
        .0;
    assert!(
        closeness.iter().all(|(other, _)| *other <= caught_up),
        "the turn indexed without a vector is the closest to the question of the turns recalled"
    );
}

// ---------------------------------------------------------------------------
// A child agent
// ---------------------------------------------------------------------------

const HELPER: &str = "helper";
const HELPER_MAILBOX: &str = "agent:helper";

const BOOK_FACT: &str =
    "A note for you only: the reading club picked 'The Maple Orchard' as its next book.";
const ELEVATOR_FACT: &str = "Keep in mind: the freight elevator is out of service until Thursday.";
const ELEVATOR_QUESTION: &str =
    "Until which day is the freight elevator out of service? Answer with the day only.";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_child_agents_question_joins_its_own_turns_task_and_sees_nothing_of_its_parents() {
    let Some(live) = live() else { return };
    let live = &live;
    // A child is served only on a home whose root declares `messaging`.
    let home = memory_home(
        true,
        &["messaging"],
        &[live.private_entry(NEAR, true)],
        &["provider: near"],
    );
    let tap = &Tap::new();

    // A built-in template ships no driver, so the child is served from the next start,
    // once a driver is in its territory.
    serve(&home, tap.security(), WAIT, |client| async move {
        client
            .create_child(HELPER, &["fs", "llm", "memory"], NEAR)
            .await;
    })
    .await;
    give_child_the_default_driver(&home, HELPER);

    let seen = Arc::new(Mutex::new(None));
    let noted = seen.clone();
    serve(&home, tap.security(), WAIT, |client| async move {
        let book = root_turn(tap, &client, live, BOOK_FACT).await;
        client.context_with_turns(Agent::Root, 1).await;
        let dimensions = book.assert_embedded();

        let fact = child_turn(tap, &client, live, HELPER_MAILBOX, ELEVATOR_FACT).await;
        let helper = client.context_with_turns(Agent::Child(HELPER), 1).await;
        assert_eq!(fact.assert_embedded(), dimensions);
        let task = routed_task(&helper, true);

        let question = child_turn(tap, &client, live, HELPER_MAILBOX, ELEVATOR_QUESTION).await;
        let helper = client.context_with_turns(Agent::Child(HELPER), 2).await;
        report_routing(&helper, ELEVATOR_QUESTION, &task);
        assert_eq!(
            routed_task(&helper, false),
            task,
            "the child's question joins its own earlier turn's task: {helper}"
        );
        let prompt = question.prompt();
        assert!(
            mentions(from_recent_turns(&prompt), &["thursday"]),
            "the child's earlier turn is in its question's recent window: {prompt}"
        );
        assert!(
            !mentions(&prompt, &["maple orchard", "reading club"]),
            "nothing of the parent's turn is in the child's context: {prompt}"
        );
        assert!(
            mentions(&question.answer(), &["thursday"]),
            "the child answers from its own earlier turn: {:?}",
            question.answer()
        );
        assert_eq!(
            helper.pointer("/embedding/model"),
            Some(&serde_json::json!(live.embedding_model)),
            "{helper}"
        );

        let root = client.listed_id(Agent::Root).await.expect("the root");
        let child = client
            .listed_id(Agent::Child(HELPER))
            .await
            .expect("the helper");
        *noted.lock().unwrap() = Some((root, child, dimensions));
    })
    .await;

    // Each agent's rows are its own, under its own id.
    let (root, child, dimensions) = seen.lock().unwrap().clone().expect("the second start ran");
    let of_root = indexed_turns(&home, &root);
    let of_child = indexed_turns(&home, &child);
    assert_eq!(of_root.len(), 1, "the root's one turn");
    assert_eq!(of_child.len(), 2, "the child's two turns");
    assert_rows_embedded(&of_root, live, dimensions);
    assert_rows_embedded(&of_child, live, dimensions);
}

/// The knowledge a real model extracts from an agent's turn is kept, as history, when the
/// agent is deleted, and its parent takes it over (owner decision 2026-11-17): after the
/// delete every entry the helper held is the root's, naming the helper, and the helper's id
/// holds none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_deleted_agents_knowledge_is_taken_over_by_its_parent() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = memory_home(
        true,
        &["messaging"],
        &[live.private_entry(NEAR, true)],
        &["provider: near"],
    );
    let tap = &Tap::new();
    serve(&home, tap.security(), WAIT, |client| async move {
        client
            .create_child(HELPER, &["fs", "llm", "memory"], NEAR)
            .await;
    })
    .await;
    give_child_the_default_driver(&home, HELPER);
    let memory_root = home.home().join(".agent/memory");

    let seen = Arc::new(Mutex::new(None));
    let noted = seen.clone();
    let knowledge_root = memory_root.clone();
    serve(&home, tap.security(), WAIT, |client| async move {
        child_turn(tap, &client, live, HELPER_MAILBOX, ELEVATOR_FACT).await;
        client.context_with_turns(Agent::Child(HELPER), 1).await;
        let root = client.listed_id(Agent::Root).await.expect("the root");
        let helper = client
            .listed_id(Agent::Child(HELPER))
            .await
            .expect("the helper");
        // Before the delete: what the model extracted from the helper's turn is held under
        // the helper's id, and its memory rows have their vectors (the catch-up at the
        // helper's turn end).
        let held = knowledge_ids(&knowledge_root, &helper);
        assert!(
            !held.is_empty(),
            "the model extracted no knowledge from the helper's turn"
        );
        wait_for_memory_vectors(&knowledge_root, &helper).await;
        client.delete_child(HELPER).await;
        assert_eq!(client.listed_id(Agent::Child(HELPER)).await, None);
        // The root's next turn recalls what it took over in ⑮, as its own, and answers from
        // it: the memory rows moved with the entries, their vectors with them.
        let asked = root_turn(tap, &client, live, ELEVATOR_QUESTION).await;
        let prompt = asked.prompt();
        let recalled: Vec<&str> = recalled_context(&prompt)
            .into_iter()
            .filter(|line| mentions(line, &["elevator"]))
            .collect();
        assert!(
            !recalled.is_empty(),
            "the root recalls what the helper learned about the elevator: {}",
            brief(&prompt, 4000)
        );
        assert!(
            mentions(&asked.answer(), &["thursday"]),
            "the root answers from it: {:?}",
            asked.answer()
        );
        for line in &recalled {
            eprintln!("LIVE hand-over ⑮: {}", brief(line, 160));
        }
        *noted.lock().unwrap() = Some((root, helper, held));
    })
    .await;

    // The composition is shut down, its last pass over the helper's records with it: read
    // the home's knowledge as it is on disk.
    let (root, helper, held) = seen.lock().unwrap().clone().expect("the second start ran");
    let store =
        cap_memory::MemoryStore::open(&memory_root, cap_memory::DEFAULT_MAX_ACTIVE_PER_AGENT)
            .expect("the home's knowledge");
    assert!(
        store.list(&helper).is_empty(),
        "the deleted agent's id holds no knowledge: {:#?}",
        store.list(&helper)
    );
    let of_root = store.list(&root);
    let from = format!("{}{helper}", cap_memory::FROM_AGENT_TAG_PREFIX);
    for id in &held {
        let entry = of_root
            .iter()
            .find(|entry| &entry.id == id)
            .unwrap_or_else(|| panic!("the root holds the helper's entry {id}: {of_root:#?}"));
        assert_eq!(entry.agent_id, root);
        assert!(
            entry.tags.contains(&from),
            "the entry names the helper: {:?}",
            entry.tags
        );
    }
    assert!(
        of_root
            .iter()
            .any(|entry| mentions(&entry.content, &["elevator"])),
        "what the helper learned about the elevator is the root's now: {of_root:#?}"
    );
    // The root recalls it as its own: what a guest's `recall` serves from.
    let recalled = store.recall(&root, "elevator", 10);
    assert!(
        recalled.iter().any(|entry| held.contains(&entry.id)),
        "the root recalls what the helper learned about the elevator: {recalled:#?}"
    );
    eprintln!(
        "LIVE hand-over: the root holds the helper's {} entries and recalls {} of them",
        held.len(),
        recalled
            .iter()
            .filter(|entry| held.contains(&entry.id))
            .count()
    );
}

/// Wait until `agent` has a memory row recall can find, and every such row has its vector,
/// read from the home's index while the composition runs.
async fn wait_for_memory_vectors(memory_root: &std::path::Path, agent: &str) {
    let index = RusqliteSqliteIndex::open(memory_root.join("index.sqlite")).expect("the index");
    let deadline = Instant::now() + WAIT;
    loop {
        let rows: Vec<cap_memory::MemoryIndexRow> = index
            .list_memory_for_agent(agent)
            .into_iter()
            .filter(|row| {
                cap_memory::is_recallable_status(&row.epistemic_status)
                    && !row.content.trim().is_empty()
            })
            .collect();
        let embedded = rows
            .iter()
            .filter(|row| row.embedding.as_ref().is_some_and(|v| !v.is_empty()))
            .count();
        if !rows.is_empty() && embedded == rows.len() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{agent} has {embedded} of {} memory rows recall can find with a vector",
            rows.len()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The ids of the knowledge entries `agent` holds, as its file in the home's store at
/// `memory_root` has them — read while the composition runs: the file, not a second store.
fn knowledge_ids(memory_root: &std::path::Path, agent: &str) -> Vec<String> {
    let file = memory_root
        .join(cap_memory::persistence::slug(agent))
        .join(cap_memory::persistence::KNOWLEDGE_JSONL_FILENAME);
    std::fs::read_to_string(file)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter_map(|entry| entry["id"].as_str().map(str::to_string))
        .collect()
}

// ---------------------------------------------------------------------------
// A note of the Vault is recalled (⑮)
// ---------------------------------------------------------------------------

const GREENHOUSE_FILE: &str = "notes/greenhouse.md";
const GREENHOUSE_NOTE: &str = "# Greenhouse\n\nThe greenhouse heater switches on when the air \
     drops below 6 degrees Celsius.\n";
const SMALL_TALK: &str = "Good morning! Reply with one short friendly sentence.";
/// The question shares no word with the note or its path, function words aside: only the
/// note's vector can find it.
const HEATER_QUESTION: &str = "At what temperature does the glasshouse warming kick in? \
     Answer with the number only.";

/// ⑮ on a real embedding model (MODULE-010): a note of the Vault is indexed at the first turn
/// end and given its vector by the catch-up, on the agent's own entry; a later question about
/// it, in other words, recalls it under `# Recalled Context` by its vector, with its path, and
/// the model answers from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_real_model_answers_from_a_note_of_the_vault_that_recall_finds() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = memory_home(true, &[], &[live.entry(NEAR, true)], &["provider: near"]);
    let note = home.home().join(GREENHOUSE_FILE);
    std::fs::create_dir_all(note.parent().expect("a directory")).expect("the notes");
    std::fs::write(&note, GREENHOUSE_NOTE).expect("the note");
    let index_path = home.home().join(".agent/memory/index.sqlite");
    let tap = &Tap::new();
    serve(&home, tap.security(), WAIT, |client| async move {
        let first = root_turn(tap, &client, live, SMALL_TALK).await;
        assert!(
            recalled_context(&first.prompt()).is_empty(),
            "nothing is indexed before a turn has ended"
        );
        client.context_with_turns(Agent::Root, 1).await;
        let root = client.listed_id(Agent::Root).await.expect("the root");
        // The first turn end indexed the note; the catch-up gives it its vector.
        let index = RusqliteSqliteIndex::open(&index_path).expect("the index");
        let deadline = Instant::now() + WAIT;
        let row = loop {
            let row = index.get_content(&root, GREENHOUSE_FILE).ok().flatten();
            if let Some(row) = row.filter(|row| row.embedding.is_some()) {
                break row;
            }
            assert!(Instant::now() < deadline, "the note got no vector");
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        assert_eq!(
            row.embedding_model.as_deref(),
            Some(live.embedding_model.as_str()),
            "the note is embedded with the entry's model"
        );
        drop(index);

        let asked = root_turn(tap, &client, live, HEATER_QUESTION).await;
        let prompt = asked.prompt();
        let recalled = recalled_context(&prompt);
        let line = recalled
            .iter()
            .find(|line| line.contains(GREENHOUSE_FILE))
            .unwrap_or_else(|| panic!("the note is recalled: {}", brief(&prompt, 4000)));
        assert!(line.contains("6 degrees"), "its snippet: {line}");
        assert!(
            mentions(&asked.answer(), &["6"]),
            "the model answers from the note: {:?}",
            asked.answer()
        );
        eprintln!(
            "LIVE ⑮ file: {} ({} dims)",
            brief(line, 160),
            row.embedding.map_or(0, |v| v.len())
        );
    })
    .await;
}

const PLAN_FILE: &str = "garden-plan.md";
const PLAN_TEXT: &str =
    "# Garden plan\n\n1. Dig the beds\n2. Plant the tomatoes\n3. Water the seedlings\n";
const READ_THE_PLAN: &str = "Use the read tool to open garden-plan.md in the workspace, then tell me how many numbered steps it lists.";

/// The model calls `read` first and answers from the file after the tool result: the one
/// stream the message's status names carries the turn's text through the answer, and ends
/// once, completed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_tool_turns_answer_reaches_the_stream_its_message_names() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = memory_home(true, &[], &[live.entry(NEAR, true)], &["provider: near"]);
    std::fs::write(home.home().join(PLAN_FILE), PLAN_TEXT).expect("the plan");
    let tap = &Tap::new();
    serve(&home, tap.security(), WAIT, |client| async move {
        let from = tap.len();
        let id = client.send_message(ROOT_MAILBOX, READ_THE_PLAN).await;
        // Read as the app reads it, while the turn runs: the steps after the reply's
        // dispatch (extraction, consolidation, embeddings) can outlast the hub's linger.
        let page = client.read_message_stream(&id).await;
        client.await_message_turn(&id).await;
        let trace = Trace {
            said: READ_THE_PLAN.to_string(),
            exchanges: tap.since(from),
        };
        trace.report("root");
        trace.assert_answered();
        trace.assert_asked_of(live);
        let requests = trace.model_requests();
        assert!(
            requests.len() >= 2,
            "the model was to call a tool first: {} model request(s)",
            requests.len()
        );
        assert!(
            requests[0].tool_calls().iter().any(|name| name == "read"),
            "the first model call calls read: {:?}",
            requests[0].tool_calls()
        );
        let answer = trace.answer();
        assert!(!answer.trim().is_empty(), "the last model call answered");

        let text: String = page.deltas.iter().map(|item| item.text.as_str()).collect();
        let terminal = page.terminal.as_ref().expect("the stream ended");
        assert_eq!(terminal.reason, "completed", "{terminal:?}");
        // The hub holds back a tail that could begin a secret only until the stream's
        // complete terminal (MODULE-020-T24-h): an answer that ends in such a start
        // (`… Water the seedlings`) reads whole too, every seq to the terminal's.
        let read_to = page.deltas.last().map_or(0, |item| item.to_seq + 1);
        let answer = answer.trim();
        println!("LIVE stream of the message: {}", brief(&text, 400));
        assert_eq!(
            read_to, terminal.seq,
            "every seq read, to the terminal's: {text:?}"
        );
        assert!(
            text.contains(answer),
            "the stream carries the answer of the call after the tool result: {text:?}"
        );
        assert!(
            mentions(&text, &["3", "three"]),
            "the answer counts the plan's steps: {text:?}"
        );
    })
    .await;
}

/// A turn's limit of model calls (MODULE-009 §1.4.2a): with `run-budget.model-calls-per-turn`
/// at 2, the model calls `read` first; the call that reaches the limit goes without tools and
/// ends with the closing note, the model answers from the tool's result, and no call is made
/// past the limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_real_model_answers_on_the_call_that_reaches_the_turns_limit() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = memory_home(true, &[], &[live.entry(NEAR, true)], &["provider: near"]);
    home.append_runtime_config("run-budget:\n  model-calls-per-turn: 2\n")
        .expect("the limit");
    std::fs::write(home.home().join(PLAN_FILE), PLAN_TEXT).expect("the plan");
    let tap = &Tap::new();
    serve(&home, tap.security(), WAIT, |client| async move {
        let from = tap.len();
        let id = client.send_message(ROOT_MAILBOX, READ_THE_PLAN).await;
        client.await_message_turn(&id).await;
        let trace = Trace {
            said: READ_THE_PLAN.to_string(),
            exchanges: tap.since(from),
        };
        trace.report("root");
        trace.assert_asked_of(live);
        let requests = trace.model_requests();
        assert_eq!(requests.len(), 2, "two model calls: the limit");
        assert!(requests[0].request.get("tools").is_some());
        assert!(
            requests[0].tool_calls().iter().any(|name| name == "read"),
            "the first model call calls read: {:?}",
            requests[0].tool_calls()
        );
        let closing = requests[1];
        assert!(
            closing.request.get("tools").is_none(),
            "the call that reaches the limit offers no tool"
        );
        let note = closing
            .request
            .pointer("/messages")
            .and_then(Value::as_array)
            .and_then(|messages| messages.last())
            .and_then(|message| message["content"].as_str())
            .unwrap_or_default();
        assert!(
            note.starts_with("[runtime] This turn has made 2 model calls, its limit"),
            "{note}"
        );
        let answer = closing.answer();
        println!("LIVE closing answer: {}", brief(&answer, 300));
        assert!(
            mentions(&answer, &["3", "three"]),
            "the model answers from the tool's result: {answer:?}"
        );
    })
    .await;
}

const SAY_THE_LINE: &str =
    "Reply with only these three words, exactly as written, with no punctuation: Water the seedlings";

/// A real model's answer that ends in what could begin a secret (`… seedlings` ends in `s`)
/// reaches the message's stream whole: the hub holds that tail back only until the stream's
/// complete terminal, then releases it, as its end-of-stream sweep finds no secret
/// (MODULE-020-T24-h; on v0.1.58 such an answer was held back for good).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn an_answer_ending_in_a_held_start_reaches_the_stream_whole() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = memory_home(true, &[], &[live.entry(NEAR, true)], &["provider: near"]);
    let tap = &Tap::new();
    serve(&home, tap.security(), WAIT, |client| async move {
        let from = tap.len();
        let id = client.send_message(ROOT_MAILBOX, SAY_THE_LINE).await;
        let page = client.read_message_stream(&id).await;
        client.await_message_turn(&id).await;
        let trace = Trace {
            said: SAY_THE_LINE.to_string(),
            exchanges: tap.since(from),
        };
        trace.report("root");
        trace.assert_answered();
        trace.assert_asked_of(live);
        let answer = trace.answer();
        let answer = answer.trim();
        // The precondition: the wire layer's hold geometry holds this answer's tail.
        let held_from =
            cap_http::canonical_facade::decoded_hold_split(answer.as_bytes(), 4 * 1024 * 1024)
                .expect("the hold geometry");
        assert!(
            held_from < answer.len(),
            "the model's answer {answer:?} ends in no held start: run again"
        );
        let text: String = page.deltas.iter().map(|item| item.text.as_str()).collect();
        let terminal = page.terminal.as_ref().expect("the stream ended");
        let read_to = page.deltas.last().map_or(0, |item| item.to_seq + 1);
        println!("LIVE stream of the message: {text:?}; held from byte {held_from} of the answer");
        assert_eq!(terminal.reason, "completed", "{terminal:?}");
        assert_eq!(read_to, terminal.seq, "every seq read: {text:?}");
        assert_eq!(text.trim(), answer, "the answer, whole");
        assert_eq!(
            (page.dropped_count, page.rejected_count, page.redacted_count),
            (0, 0, 0)
        );
    })
    .await;
}

// ---------------------------------------------------------------------------
// S6: a turn's later requests carry its reads L0-processed and fit the window
// ---------------------------------------------------------------------------

/// The contents of the tool results a model request carries, in order.
fn tool_results(request: &Value) -> Vec<String> {
    request
        .get("messages")
        .and_then(Value::as_array)
        .map(|messages| {
            messages
                .iter()
                .filter(|message| message.get("role").and_then(Value::as_str) == Some("tool"))
                .map(|message| {
                    message
                        .get("content")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string()
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The tool results of the turn log of the root agent's one task, in order.
fn logged_results(home: &FixtureHome) -> Vec<String> {
    let active = home.home().join(".agent/tasks/active");
    let tasks: Vec<std::path::PathBuf> = std::fs::read_dir(&active)
        .unwrap_or_else(|e| panic!("the task directories: {}", e.kind()))
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.is_dir())
        .collect();
    assert_eq!(tasks.len(), 1, "one task: {tasks:?}");
    std::fs::read_to_string(tasks[0].join("llm-turns.jsonl"))
        .expect("the turn log")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("a log line"))
        .filter(|line| line["role"] == "tool")
        .map(|line| line["content"].as_str().unwrap_or_default().to_string())
        .collect()
}

const READ_TWICE: &str = "Use the read tool to open garden-plan.md. Then use the read tool to open garden-plan.md a second time, to double-check it. Then tell me how many numbered steps it lists.";

/// MODULE-010 S6 — a real tool turn that reads the same file twice: the request after the
/// second read carries the first as superseded (PRD §11.3.3 L0, Step A), and the service
/// takes it — each tool message still answers its call; the turn log keeps both reads whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_real_tool_turn_sends_a_file_it_read_twice_once() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = memory_home(true, &[], &[live.entry(NEAR, true)], &["provider: near"]);
    std::fs::write(home.home().join(PLAN_FILE), PLAN_TEXT).expect("the plan");
    let tap = &Tap::new();
    serve(&home, tap.security(), WAIT, |client| async move {
        let trace = root_turn(tap, &client, live, READ_TWICE).await;
        trace.report("root");
        trace.assert_answered();
        trace.assert_asked_of(live);
        let requests = trace.model_requests();
        let reads: usize = requests
            .iter()
            .map(|request| {
                request
                    .tool_calls()
                    .iter()
                    .filter(|name| *name == "read")
                    .count()
            })
            .sum();
        assert!(
            reads >= 2,
            "the model was to read the plan twice, it made {reads} read call(s): run again"
        );
        let collapsed = requests
            .iter()
            .find(|request| {
                tool_results(&request.request).iter().any(|result| {
                    result.starts_with("[superseded: a later read of ")
                        && result.contains(PLAN_FILE)
                })
            })
            .unwrap_or_else(|| {
                let seen: Vec<Vec<String>> = requests
                    .iter()
                    .map(|request| {
                        tool_results(&request.request)
                            .iter()
                            .map(|result| brief(result, 80))
                            .collect()
                    })
                    .collect();
                panic!("no request carries the first read superseded: {seen:?}")
            });
        let results = tool_results(&collapsed.request);
        println!(
            "LIVE tool results of the request after the second read: {:?}",
            results
                .iter()
                .map(|result| brief(result, 80))
                .collect::<Vec<_>>()
        );
        assert!(
            results
                .iter()
                .any(|result| result.contains("Plant the tomatoes")),
            "the later read is carried whole: {results:?}"
        );
        assert_eq!(collapsed.status, Some(200), "the service took the request");
        assert!(
            mentions(&trace.answer(), &["3", "three"]),
            "the answer counts the plan's steps: {}",
            trace.answer()
        );
    })
    .await;
    let logged = logged_results(&home);
    assert!(
        logged
            .iter()
            .filter(|result| result.contains("Plant the tomatoes"))
            .count()
            >= 2,
        "the turn log keeps both reads whole: {:?}",
        logged
            .iter()
            .map(|result| brief(result, 80))
            .collect::<Vec<_>>()
    );
}

/// Four lists: the default driver offers its tools for eight rounds of a turn, and asks once
/// more without them.
const SHELF_FILES: [(&str, &str); 4] = [
    ("shelf-a.md", "Marigold"),
    ("shelf-b.md", "Sunflower"),
    ("shelf-c.md", "Lavender"),
    ("shelf-d.md", "Peony"),
];
const READ_THE_SHELVES: &str = "Use the read tool to open shelf-a.md, then shelf-b.md, then shelf-c.md, then shelf-d.md. Then tell me the first word of the last line of shelf-d.md.";
/// The window the entry declares for the chat model, so a request may take 4_590 tokens (the
/// window less the reserve). The turn's seed (about 900 tokens) and three shelf lists of about
/// 1_000 tokens each fit in that; with the fourth list the request does not.
const SMALL_WINDOW: u32 = 5_400;

/// A made-up shelf list of about 3.8 KB, whose last line starts with `last`. It stays under
/// the 4 KiB an agent's `fs.read` returns of a file, so a result holds the whole list.
fn shelf_text(shelf: &str, last: &str) -> String {
    let mut text = String::new();
    for n in 1..=55 {
        text.push_str(&format!(
            "Line {n} of {shelf}: a packet of heirloom seeds, sorted by colour.\n"
        ));
    }
    text.push_str(&format!("{last} closes the list.\n"));
    text
}

/// MODULE-010 S6 — the request of a real tool turn that outgrows the window the entry
/// declares for the model is fitted before it is sent: its oldest tool result is cut to one
/// line, the last two stay whole, and the service takes it — the cut result still answers
/// its call. The turn log keeps every result whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_real_tool_turn_is_fitted_to_the_window_its_entry_declares() {
    let Some(live) = live() else { return };
    let live = &live;
    let (id, mut item, key) = live.entry(NEAR, true);
    item.push_str(&format!(
        "    model-context-windows: {{ \"{}\": {SMALL_WINDOW} }}\n",
        live.chat_model
    ));
    let home = memory_home(true, &[], &[(id, item, key)], &["provider: near"]);
    for (file, last) in SHELF_FILES {
        std::fs::write(home.home().join(file), shelf_text(file, last)).expect("a shelf list");
    }
    let tap = &Tap::new();
    serve(&home, tap.security(), WAIT, |client| async move {
        let trace = root_turn(tap, &client, live, READ_THE_SHELVES).await;
        trace.report("root");
        trace.assert_answered();
        trace.assert_asked_of(live);
        let requests = trace.model_requests();
        println!(
            "LIVE request sizes (bytes / 4): {:?}",
            requests
                .iter()
                .map(|request| estimated_tokens(&request.request))
                .collect::<Vec<_>>()
        );
        let cut_prefix = "[cut to fit the model's context window: the result of read(path=";
        // The reads' results: a `list` or `scan` the model calls first is not one.
        let read_results = |request: &Value| -> Vec<String> {
            tool_results(request)
                .into_iter()
                .filter(|result| {
                    result.starts_with(cut_prefix) || result.contains("closes the list.")
                })
                .collect()
        };
        let fitted = requests
            .iter()
            .find(|request| {
                tool_results(&request.request)
                    .iter()
                    .any(|result| result.starts_with(cut_prefix))
            })
            .unwrap_or_else(|| {
                let seen: Vec<Vec<String>> = requests
                    .iter()
                    .map(|request| {
                        tool_results(&request.request)
                            .iter()
                            .map(|result| brief(result, 80))
                            .collect()
                    })
                    .collect();
                panic!("no request was fitted: {seen:?}")
            });
        let results = read_results(&fitted.request);
        println!(
            "LIVE tool results of the fitted request: {:?}",
            results
                .iter()
                .map(|result| brief(result, 100))
                .collect::<Vec<_>>()
        );
        assert!(results.len() >= 3, "{results:?}");
        assert!(
            results[0].starts_with(cut_prefix) && results[0].contains("shelf-"),
            "the oldest read's result is cut to the line naming its call: {:?}",
            brief(&results[0], 120)
        );
        for result in &results[results.len() - 2..] {
            assert!(
                result.contains("closes the list."),
                "the last two results are whole: {:?}",
                brief(result, 120)
            );
        }
        assert_eq!(
            fitted.status,
            Some(200),
            "the service took the fitted request"
        );
        assert!(!trace.answer().trim().is_empty(), "the turn was answered");
    })
    .await;
    let logged = logged_results(&home);
    for (file, _) in SHELF_FILES {
        assert!(
            logged
                .iter()
                .any(|result| result.contains(&format!("of {file}:"))
                    && result.contains("closes the list.")),
            "the turn log keeps every result whole: {file}"
        );
    }
}

const STATUS_REQUEST: &str =
    "Please write a short status update for the garden project as a Markdown list.";
const STATUS_CORRECTION: &str = "No, that is not what I asked for: I wanted YAML, not Markdown. \
     From now on, always write my status updates as YAML. Also keep in mind that the garden \
     project's budget is 4,200 euros.";

/// A correction turn as a real model extracts it (PRD §11.1.2, §11.2.1, §11.4 step 6): the
/// turn's index entry says the user corrected the agent and that the turn mattered, the
/// preference it stated is a user-preference entry, and what the turn added to the agent's
/// knowledge is traced to it (its task and its turn). The extraction's answer fits its
/// token budget: had it been cut short, the turn would have the fallback's mechanical digest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_correction_turn_is_judged_and_what_it_adds_is_traced_to_it() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = memory_home(true, &[], &[live.entry(NEAR, true)], &["provider: near"]);
    let tap = &Tap::new();
    let seen = Arc::new(Mutex::new(None));
    let noted = seen.clone();
    serve(&home, tap.security(), WAIT, |client| async move {
        root_turn(tap, &client, live, STATUS_REQUEST).await;
        client.context_with_turns(Agent::Root, 1).await;
        let correction = root_turn(tap, &client, live, STATUS_CORRECTION).await;
        let context = client.context_with_turns(Agent::Root, 2).await;
        assert_eq!(
            correction.extractions().len(),
            1,
            "the turn-end extraction was asked for once"
        );
        for exchange in correction.extractions() {
            eprintln!(
                "LIVE correction extraction ({} answer chars): {}",
                exchange.answer().len(),
                brief(&exchange.answer(), 1200)
            );
        }
        let task = context
            .pointer("/latest/task_id")
            .and_then(Value::as_str)
            .expect("the correction turn's task")
            .to_string();
        let root = client.listed_id(Agent::Root).await.expect("the root");
        *noted.lock().unwrap() = Some((root, task));
    })
    .await;
    let (root, task) = seen.lock().unwrap().clone().expect("the turn ran");

    // The correction turn is the last entry of its task's index.
    let dir = home.home().join(".agent/tasks/active").join(&task);
    let index: Value = serde_yml::from_str(
        &std::fs::read_to_string(dir.join("turn-index.yaml")).expect("the turn index"),
    )
    .expect("the turn index parses");
    let entry = index["turns"]
        .as_array()
        .and_then(|turns| turns.last())
        .cloned()
        .expect("the correction turn's entry");
    eprintln!(
        "LIVE correction turn entry: {}",
        brief(&entry.to_string(), 600)
    );
    let turn = entry["turn"].as_u64().expect("its turn") as u32;
    assert_ne!(
        entry["digest"],
        json!(cap_memory::MECHANICAL_TURN_DIGEST),
        "the extraction succeeded (an answer cut short gives the mechanical digest)"
    );
    assert_eq!(entry["has_user_correction"], json!(true), "{entry}");
    assert_ne!(entry["importance"], json!("normal"), "{entry}");
    let summary = std::fs::read_to_string(dir.join("summary.yaml")).expect("the summary");
    eprintln!("LIVE correction summary: {}", brief(&summary, 1200));

    // What the turn added is traced to it; the preference it stated is a user preference.
    let store = cap_memory::MemoryStore::open(
        home.home().join(".agent/memory"),
        cap_memory::DEFAULT_MAX_ACTIVE_PER_AGENT,
    )
    .expect("the home's knowledge");
    let source = cap_memory::MemorySource::TaskTurn {
        task_id: task.clone(),
        turn,
    };
    let added: Vec<cap_memory::MemoryEntry> = store
        .list(&root)
        .into_iter()
        .filter(|e| e.sources.contains(&source))
        .collect();
    for e in &added {
        eprintln!(
            "LIVE correction entry: {:?} {:?} origin={:?}",
            e.entry_type,
            brief(&e.content, 160),
            e.task_origin
        );
    }
    assert!(
        added
            .iter()
            .any(|e| e.entry_type == cap_memory::MemoryType::UserPreference
                && mentions(&e.content, &["yaml"])),
        "the YAML preference is a user-preference entry of the turn: {added:?}"
    );
    let origin = (!task.starts_with("_agent-")).then(|| task.clone());
    for e in &added {
        assert_eq!(e.sources, vec![source.clone()], "{e:?}");
        assert_eq!(e.task_origin, origin, "{e:?}");
    }
}

const MEETING_FIRST: &str = "For all future tasks: the team's weekly meeting is on Tuesdays. \
     Just reply Noted. Do not use any tool, not even a memory tool: what I tell you is kept for \
     you.";
const MEETING_AGAIN: &str = "As I said before, the team's weekly meeting is on Tuesdays. Just \
     reply Noted. Do not use any tool, not even a memory tool: what I tell you is kept for you.";
const MEETING_MOVED: &str = "An update for all future tasks: the team's weekly meeting has \
     moved from Tuesdays to Thursdays. Just reply Noted. Do not use any tool, not even a memory \
     tool: what I tell you is kept for you.";

/// PRD §11.4 steps 4–5 and §11.5.1 with a real model and real vectors (the chat model judges,
/// the embedding model finds the pair): a fact the user repeats stays one active entry, and a
/// fact that changes a stored one supersedes it. The model is asked to use no tool, so the
/// knowledge comes from the turn ends alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_repeated_fact_stays_one_entry_and_a_changed_one_supersedes_it() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = memory_home(true, &[], &[live.entry(NEAR, true)], &["provider: near"]);
    let tap = &Tap::new();
    let seen = Arc::new(Mutex::new(None));
    let noted = seen.clone();
    let memory = home.home().join(".agent/memory");
    serve(&home, tap.security(), WAIT, |client| async move {
        let root = client.listed_id(Agent::Root).await.expect("the root");
        let mut after = Vec::new();
        let mut judged = 0;
        for (turn, say) in (1u64..).zip([MEETING_FIRST, MEETING_AGAIN, MEETING_MOVED]) {
            let trace = root_turn(tap, &client, live, say).await;
            let called: Vec<String> = trace
                .model_requests()
                .iter()
                .flat_map(|exchange| exchange.tool_calls())
                .collect();
            assert!(
                called.is_empty(),
                "turn {turn}: the model was asked to use no tool and called {called:?}"
            );
            client.context_with_turns(Agent::Root, turn).await;
            for exchange in trace.reconciles() {
                judged += 1;
                eprintln!(
                    "LIVE relation judgement after turn {turn}: {} -> {}",
                    brief(&contents(&exchange.request), 900),
                    brief(&exchange.answer(), 600)
                );
            }
            let store = cap_memory::MemoryStore::open(
                memory.clone(),
                cap_memory::DEFAULT_MAX_ACTIVE_PER_AGENT,
            )
            .expect("the home's knowledge");
            after.push(store.list(&root));
        }
        *noted.lock().unwrap() = Some((after, judged));
    })
    .await;
    let (after, judged) = seen.lock().unwrap().take().expect("the turns ran");
    for (turn, entries) in after.iter().enumerate() {
        for e in entries {
            eprintln!(
                "LIVE after turn {}: {:?} {:?} {:?} reason={:?}",
                turn + 1,
                e.status,
                e.entry_type,
                brief(&e.content, 200),
                e.supersession_reason
            );
        }
    }
    eprintln!("LIVE relation judgements: {judged}");
    let says = |entries: &Vec<cap_memory::MemoryEntry>, day: &str| -> usize {
        entries
            .iter()
            .filter(|e| {
                e.is_active
                    && e.entry_type == cap_memory::MemoryType::Fact
                    && mentions(&e.content, &["meeting"])
                    && mentions(&e.content, &[day])
            })
            .count()
    };
    assert_eq!(
        says(&after[0], "tuesday"),
        1,
        "turn 1 stored the meeting day"
    );
    assert_eq!(
        says(&after[1], "tuesday"),
        1,
        "the repeated fact stays one active entry"
    );
    let still_tuesday: Vec<&cap_memory::MemoryEntry> = after[2]
        .iter()
        .filter(|e| {
            e.is_active
                && e.entry_type == cap_memory::MemoryType::Fact
                && mentions(&e.content, &["tuesday"])
                && !mentions(&e.content, &["thursday"])
        })
        .collect();
    assert!(
        still_tuesday.is_empty(),
        "no active fact still says Tuesday only: {still_tuesday:#?}"
    );
    assert!(says(&after[2], "thursday") >= 1, "the change is stored");
    assert!(
        after[2].iter().any(|e| {
            e.status == cap_memory::MemoryStatus::Superseded
                && mentions(&e.content, &["tuesday"])
                && !mentions(&e.content, &["thursday"])
        }),
        "the Tuesday fact is superseded, not deleted"
    );
}

const ROOM_NOTE: &str = "Team meeting location: room 4B (weekly).";
const REMEMBER_THE_ROOM: &str = "For all future tasks: our weekly team meeting is held in room \
     4B. Please use your remember tool to save a note of it, word for word: \"Team meeting \
     location: room 4B (weekly).\" Then just reply Noted.";

/// PRD §11.5 with a real model and real vectors: a fact the model writes with `remember()`
/// during a turn, and the turn end's extraction then finds in the same turn, is held once —
/// the turn end compares what it extracted with what the turn remembered. The note is worded
/// apart from the plain sentence the extraction writes, so the two are compared by their
/// vectors (0.915 alike on Qwen3-Embedding-0.6B), not by their words. Whether the extraction
/// restates a fact the model already saved is the model's choice: when it does not, there is
/// nothing to compare, and the run says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_fact_remembered_in_its_turn_is_held_once() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = memory_home(true, &[], &[live.entry(NEAR, true)], &["provider: near"]);
    let tap = &Tap::new();
    let seen = Arc::new(Mutex::new(None));
    let noted = seen.clone();
    let memory = home.home().join(".agent/memory");
    serve(&home, tap.security(), WAIT, |client| async move {
        let root = client.listed_id(Agent::Root).await.expect("the root");
        let trace = root_turn(tap, &client, live, REMEMBER_THE_ROOM).await;
        let called: Vec<String> = trace
            .model_requests()
            .iter()
            .flat_map(|exchange| exchange.tool_calls())
            .collect();
        client.context_with_turns(Agent::Root, 1).await;
        let restated: Vec<String> = trace
            .extractions()
            .iter()
            .flat_map(|exchange| extracted_facts(&exchange.answer()))
            .filter(|fact| mentions(fact, &["4b"]))
            .collect();
        let judged: Vec<(String, String)> = trace
            .reconciles()
            .iter()
            .map(|exchange| (contents(&exchange.request), exchange.answer()))
            .collect();
        let store =
            cap_memory::MemoryStore::open(memory.clone(), cap_memory::DEFAULT_MAX_ACTIVE_PER_AGENT)
                .expect("the home's knowledge");
        *noted.lock().unwrap() = Some((called, restated, judged, store.list(&root)));
    })
    .await;
    let (called, restated, judged, entries) = seen.lock().unwrap().take().expect("the turn ran");
    eprintln!("LIVE tools called: {called:?}");
    eprintln!("LIVE facts the extraction found about the room: {restated:?}");
    for (asked, answer) in &judged {
        let pairs: String = asked
            .chars()
            .skip(asked.chars().count().saturating_sub(600))
            .collect();
        eprintln!(
            "LIVE relation judgement: …{pairs} -> {}",
            brief(answer, 600)
        );
    }
    for e in &entries {
        eprintln!(
            "LIVE entry: {:?} {:?} {:?} reason={:?}",
            e.status,
            e.entry_type,
            brief(&e.content, 200),
            e.supersession_reason
        );
    }
    assert!(
        called.iter().any(|name| name.contains("remember")),
        "the model wrote the note with remember(): {called:?}"
    );
    let words = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    if restated.iter().any(|fact| words(fact) != words(ROOM_NOTE)) {
        assert!(
            judged.iter().any(|(asked, _)| mentions(asked, &["4b"])),
            "the turn end compared the fact its extraction found with the note remembered in \
             the turn (no relation judgement was asked about the room)"
        );
    } else {
        eprintln!(
            "LIVE the extraction did not restate the note in other words: nothing to compare"
        );
    }
    let room: Vec<&cap_memory::MemoryEntry> = entries
        .iter()
        .filter(|e| e.is_active && mentions(&e.content, &["4b"]))
        .collect();
    assert_eq!(room.len(), 1, "one active entry holds it: {room:#?}");
}

const SIGN_OFF_PREFERENCE: &str = "A preference for all future answers: always end your answer \
     with the single word Cheers.";
const AFTER_SIGN_OFF: &str = "Name one vegetable that grows well in a shady garden bed.";

/// PRD §11.3.2 ⑧ with a real model: the preference a turn end learnt is listed in the next
/// turn's system prompt, and the model's answer follows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn the_model_follows_a_learnt_preference() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = memory_home(true, &[], &[live.entry(NEAR, true)], &["provider: near"]);
    let tap = &Tap::new();
    let seen = Arc::new(Mutex::new(None));
    let noted = seen.clone();
    serve(&home, tap.security(), WAIT, |client| async move {
        root_turn(tap, &client, live, SIGN_OFF_PREFERENCE).await;
        client.context_with_turns(Agent::Root, 1).await;
        let after = root_turn(tap, &client, live, AFTER_SIGN_OFF).await;
        client.context_with_turns(Agent::Root, 2).await;
        *noted.lock().unwrap() = Some((after.prompt(), after.answer()));
    })
    .await;
    let (request, answer) = seen.lock().unwrap().take().expect("the turns ran");
    // The section's items: the lines after its header and its one line of guidance.
    let section = request
        .split("# User Preferences\n")
        .nth(1)
        .map(|rest| {
            rest.lines()
                .skip(1)
                .take_while(|line| line.starts_with("- "))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_else(|| {
            panic!(
                "⑧ is in the second turn's request: {}",
                brief(&request, 2000)
            )
        });
    eprintln!("LIVE ⑧ section: {}", brief(&section, 800));
    eprintln!("LIVE answer: {}", brief(&answer, 600));
    // Whether the second turn's history or recall carried the instruction as well (then the
    // answer does not show ⑧ alone at work).
    let outside = request.to_lowercase().matches("cheers").count()
        - section.to_lowercase().matches("cheers").count();
    eprintln!("LIVE the instruction outside ⑧: {outside} time(s)");
    assert!(
        mentions(&section, &["cheers"]),
        "the learnt preference is listed: {section}"
    );
    assert!(
        answer
            .trim_end()
            .trim_end_matches(['.', '!', '*', '"', '\''])
            .to_lowercase()
            .ends_with("cheers"),
        "the answer follows the preference: {answer}"
    );
}

// ---------------------------------------------------------------------------
// L3: a real model's epoch, and a compact turn that answers from it
// ---------------------------------------------------------------------------

/// The fruits of the harvest log, one an entry: no name holds another, nor a common word.
const FRUITS: [&str; 20] = [
    "apricots",
    "blackberries",
    "cherries",
    "damsons",
    "elderberries",
    "feijoas",
    "gooseberries",
    "huckleberries",
    "jostaberries",
    "kumquats",
    "loganberries",
    "mulberries",
    "nectarines",
    "olives",
    "persimmons",
    "quinces",
    "raspberries",
    "sloes",
    "tayberries",
    "whitecurrants",
];

/// Entry `n` (from 0) of the harvest log.
/// The text a chat request carries besides its epoch section and the model's own earlier
/// answers: every other message (the text parts of one whose content is a list), the
/// `# Epoch Summary` section cut out of the message that holds it, up to the next heading in that
/// message or its end.
fn outside_the_epoch_section(body: &Value) -> String {
    let text = |content: &Value| match content {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    };
    body.get("messages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|message| message.get("role").and_then(Value::as_str) != Some("assistant"))
        .map(|message| {
            let content = message.get("content").map(text).unwrap_or_default();
            match content.split_once("# Epoch Summary\n") {
                Some((head, rest)) => {
                    let tail = rest.split_once("\n# ").map_or("", |(_, tail)| tail);
                    format!("{head}\n{tail}")
                }
                None => content,
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn harvest_entry(n: usize) -> String {
    format!(
        "Harvest log entry {}: we picked {} crates of {} today. Just reply Noted.",
        n + 1,
        n + 3,
        FRUITS[n]
    )
}

const HARVEST_QUESTION: &str =
    "Which fruits has the harvest log named so far? Name every one you can.";

/// The turn index of the root agent's task `task`, parsed.
fn task_turn_index(home: &FixtureHome, task: &str) -> Value {
    let path = home
        .home()
        .join(".agent/tasks/active")
        .join(task)
        .join("turn-index.yaml");
    let yaml = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    serde_yml::from_str(&yaml).expect("the turn index parses")
}

/// Wait until the running config gives the root agent `window` for the model it chats on.
async fn wait_for_root_window(client: &Client, window: u32) {
    let deadline = Instant::now() + WAIT;
    while client
        .gateway()
        .chat_model_for("root")
        .and_then(|model| model.window)
        .map(|(tokens, _)| tokens)
        != Some(window)
    {
        assert!(
            Instant::now() < deadline,
            "the root agent's window is not {window}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The task the latest assembly of `context` ran in.
fn ran_in(context: &Value) -> &str {
    context
        .pointer("/latest/task_id")
        .and_then(Value::as_str)
        .unwrap_or("none")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_real_model_makes_an_epoch_that_a_compact_turn_answers_from() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = &memory_home(true, &[], &[live.entry(NEAR, true)], &["provider: near"]);
    let tap = &Tap::new();
    serve(home, tap.security(), WAIT, |client| async move {
        let mut task = String::new();
        let mut used = 0;
        for n in 0..FRUITS.len() {
            let say = harvest_entry(n);
            let trace = root_turn(tap, &client, live, &say).await;
            let context = client.context_with_turns(Agent::Root, n as u64 + 1).await;
            if n == 0 {
                task = routed_task(&context, true);
            } else {
                report_routing(&context, &say, &task);
                assert_eq!(
                    ran_in(&context),
                    task,
                    "routing put entry {} in another task: the real vectors' call, not an \
                     engine defect; run the test again",
                    n + 1
                );
            }
            let epochs = trace.epochs();
            if n + 1 < FRUITS.len() {
                assert!(epochs.is_empty(), "no epoch before the twentieth turn");
            } else {
                assert_eq!(epochs.len(), 1, "one epoch request at the twentieth turn");
                eprintln!("LIVE epoch answer: {}", brief(&epochs[0].answer(), 1500));
            }
            used = context
                .pointer("/latest/used_tokens")
                .and_then(Value::as_u64)
                .expect("the used tokens");
        }

        // The model's epoch, within its schema: not the turns' digests.
        let index = task_turn_index(home, &task);
        let epochs = index["epochs"].as_array().expect("the epochs");
        assert_eq!(epochs.len(), 1, "{index}");
        assert_eq!(epochs[0]["turns"], json!([1, 20]));
        let summary = epochs[0]["summary"].as_str().expect("a summary");
        eprintln!("LIVE epoch: {summary}");
        assert!(
            !summary.starts_with("Turns 1–20, by their digests")
                && !summary.starts_with("Turns 1–20: no digest"),
            "the model's summary, not the mechanical one: {summary}"
        );
        assert!(
            epochs[0]["key_turns"].as_array().is_some_and(|turns| turns
                .iter()
                .all(|turn| turn.as_u64().is_some_and(|turn| (1..=20).contains(&turn)))),
            "{index}"
        );

        // The compact mode: a window that leaves about 7_500 tokens for the history.
        let window = u32::try_from(((used + 7_500) * 100).div_ceil(85)).expect("a window");
        let mut windows = serde_json::Map::new();
        windows.insert(live.chat_model.clone(), json!(window));
        client
            .update_provider(NEAR, json!({ "model_context_windows": windows }))
            .await;
        wait_for_root_window(&client, window).await;
        let question = root_turn(tap, &client, live, HARVEST_QUESTION).await;
        let context = client.context_with_turns(Agent::Root, 21).await;
        report_routing(&context, HARVEST_QUESTION, &task);
        assert_eq!(
            ran_in(&context),
            task,
            "the question joins the log's task: {context}"
        );
        assert_eq!(
            context.pointer("/latest/progressive_mode"),
            Some(&json!("compact")),
            "{context}"
        );
        assert_eq!(
            context.pointer("/latest/history/l3_epoch"),
            Some(&json!(true)),
            "{context}"
        );
        let prompt = question.prompt();
        let (_, rest) = prompt
            .split_once("# Epoch Summary\n")
            .unwrap_or_else(|| panic!("the epoch section: {prompt}"));
        let section = rest.split_once("\n# ").map_or(rest, |(section, _)| section);
        let section = section.to_lowercase();
        // All the turn's model requests carry but the epoch section and the model's own text:
        // the rest of the assembled context and, after a tool call, what the tool gave back.
        let elsewhere = question
            .model_requests()
            .iter()
            .map(|exchange| outside_the_epoch_section(&exchange.request))
            .collect::<Vec<_>>()
            .join("\n")
            .to_lowercase();
        let only_epoch: Vec<&str> = FRUITS
            .iter()
            .copied()
            .filter(|fruit| section.contains(fruit) && !elsewhere.contains(fruit))
            .collect();
        let answer = question.answer();
        let answered: Vec<&str> = only_epoch
            .iter()
            .copied()
            .filter(|fruit| mentions(&answer, &[fruit]))
            .collect();
        eprintln!(
            "LIVE fruits only the epoch carries: {only_epoch:?}; the answer names {answered:?}"
        );
        eprintln!("LIVE answer: {}", brief(&answer, 600));
        assert!(
            !only_epoch.is_empty(),
            "the epoch names a fruit nothing else in the prompt does: {prompt}"
        );
        assert!(
            !answered.is_empty(),
            "the model answers from the epoch: {answer}"
        );
    })
    .await;
}

// ---------------------------------------------------------------------------
// A short follow-up, after notes that asked for the same reply word
// ---------------------------------------------------------------------------

const PARROT_FACT: &str = "Please keep this in mind for later: my neighbour's parrot is called Captain Pickles, and it only eats sunflower seeds from a blue bowl. Just reply Noted.";
const TOMATO_NOTE: &str =
    "Unrelated note: I watered the tomato plants this morning and they look healthy. Just reply Noted.";
const PARROT_QUESTION: &str = "What is the name of the talking bird that lives next door to me?";
const TELL_ME_MORE: &str = "Tell me more.";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_short_follow_up_stays_in_the_task_of_the_turn_before_it() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = &memory_home(true, &[], &[live.entry(NEAR, true)], &["provider: near"]);
    let tap = &Tap::new();
    serve(home, tap.security(), WAIT, |client| async move {
        root_turn(tap, &client, live, PARROT_FACT).await;
        let task = routed_task(&client.context_with_turns(Agent::Root, 1).await, true);
        root_turn(tap, &client, live, TOMATO_NOTE).await;
        let context = client.context_with_turns(Agent::Root, 2).await;
        report_routing(&context, TOMATO_NOTE, &task);
        assert_ne!(
            ran_in(&context),
            task,
            "the unrelated note opens a task of its own, which a follow-up could go to: {context}"
        );
        let question = root_turn(tap, &client, live, PARROT_QUESTION).await;
        let context = client.context_with_turns(Agent::Root, 3).await;
        report_routing(&context, PARROT_QUESTION, &task);
        assert_eq!(
            ran_in(&context),
            task,
            "the question joins the fact's task: {context}"
        );
        assert!(
            mentions(&question.answer(), &["pickles"]),
            "{}",
            question.answer()
        );
        let follow_up = root_turn(tap, &client, live, TELL_ME_MORE).await;
        let context = client.context_with_turns(Agent::Root, 4).await;
        report_routing(&context, TELL_ME_MORE, &task);
        eprintln!(
            "LIVE follow-up routing: {}",
            context
                .pointer("/latest/routing")
                .cloned()
                .unwrap_or_default()
        );
        assert_eq!(
            ran_in(&context),
            task,
            "the follow-up stays in the fact's task: {context}"
        );
        assert!(
            mentions(
                &follow_up.answer(),
                &["pickles", "parrot", "sunflower", "bowl"]
            ),
            "{}",
            follow_up.answer()
        );
    })
    .await;
    // No turn's digest keeps the reply word the user asked for.
    let active = home.home().join(".agent/tasks/active");
    for dir in std::fs::read_dir(&active).expect("the task directories") {
        let dir = dir.expect("a task directory").path();
        let task = dir
            .file_name()
            .map(|name| name.to_string_lossy().to_string());
        let index = task_turn_index(home, task.as_deref().unwrap_or_default());
        for turn in index["turns"].as_array().into_iter().flatten() {
            let digest = turn["digest"].as_str().unwrap_or_default();
            eprintln!(
                "LIVE digest in {}: {digest}",
                task.as_deref().unwrap_or("?")
            );
            assert!(
                !digest.contains("Noted"),
                "the digest keeps how the user asked to be answered: {digest}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// L6: a real model classifies the knowledge a run compiles
// ---------------------------------------------------------------------------

const READY: &str = "Reply only with the word Ready.";
const KILN_ASK: &str =
    "Name one thing to check before firing a pottery kiln. Answer in one sentence.";
const KILN_AGAIN: &str = "What do you know about the pottery kiln? Answer in one sentence.";
/// Two notes close enough for L6 to put in one cluster (a word apart), under one tag.
const KILN_NOTES: [&str; 2] = [
    "The pottery kiln reaches 1240 degrees at its peak",
    "The pottery kiln reaches 1240 degrees at its peak firing",
];
const KILN_TAG: &str = "pottery-kiln";

/// The consolidation request of an L6 run (`l6_classifier::LlmL6Classifier`).
fn is_l6_classification(body: &Value) -> bool {
    contents(body).contains("L6 memory-consolidation classifier")
}

fn is_l6_synthesis(body: &Value) -> bool {
    let text = contents(body);
    text.contains("synthesize consolidated agent memory entries")
        || text.contains("synthesize completed task outcomes")
}

/// The `[l6]` commits of the home's history (none before its first commit).
fn l6_commits(home: &FixtureHome) -> Vec<String> {
    let repo = git2::Repository::open(home.home()).expect("the home is a repository");
    let mut walk = repo.revwalk().expect("a revwalk");
    if walk.push_head().is_err() {
        return Vec::new();
    }
    walk.filter_map(|oid| repo.find_commit(oid.ok()?).ok())
        .filter_map(|commit| commit.message().map(str::to_string))
        .filter(|message| message.starts_with("[l6] "))
        .collect()
}

/// The `component.error` events of the home's L6 runs.
fn l6_errors(home: &FixtureHome) -> Vec<Value> {
    let dir = home.home().join(".runtime/events/jsonl");
    let Ok(files) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    files
        .filter_map(|file| std::fs::read_to_string(file.ok()?.path()).ok())
        .flat_map(|text| {
            text.lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .collect::<Vec<_>>()
        })
        .filter(|event| {
            event["event_type"] == json!("component.error")
                && event["payload"]["id"] == json!("memory.l6")
        })
        .collect()
}

/// PRD §11.3.3 L6 with a real model. The first turn end starts the root's L6 clock; with two
/// close notes in its knowledge and the clock a day old, the next turn end starts a run off
/// the turn, and the real model classifies the run's cluster within the schema. The run
/// writes the map and commits it as `[l6]`, and the next turn's ⑨ lists the topic. The notes
/// are put in the store between two runs of the home (nothing else holds it then), so the
/// cluster does not hang on what an extraction makes of a turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn a_real_model_classifies_the_knowledge_an_l6_run_compiles() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = memory_home(true, &[], &[live.entry(NEAR, true)], &["provider: near"]);
    let tap = &Tap::new();
    let memory = home.home().join(".agent/memory");

    let named = Arc::new(Mutex::new(String::new()));
    let naming = named.clone();
    serve(&home, tap.security(), WAIT, |client| async move {
        let root = client.listed_id(Agent::Root).await.expect("the root");
        root_turn(tap, &client, live, READY).await;
        client.context_with_turns(Agent::Root, 1).await;
        *naming.lock().unwrap() = root;
    })
    .await;
    let root = named.lock().unwrap().clone();
    let folder = memory.join(cap_memory::agent_dir_slug(&root));
    let cursor_file = folder.join("_knowledge_cursor.yaml");
    assert!(
        cursor_file.is_file(),
        "the first turn end starts the root's L6 clock"
    );
    assert!(l6_commits(&home).is_empty(), "no run at the first turn end");

    let a_day_ago = (chrono::Utc::now() - chrono::Duration::days(1))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    {
        let store =
            cap_memory::MemoryStore::open(memory.clone(), cap_memory::DEFAULT_MAX_ACTIVE_PER_AGENT)
                .expect("the home's knowledge");
        for (n, note) in KILN_NOTES.iter().enumerate() {
            store
                .insert(
                    &root,
                    cap_memory::MemoryEntry {
                        id: format!("kiln-{n}"),
                        agent_id: root.clone(),
                        entry_type: cap_memory::MemoryType::Fact,
                        content: (*note).to_string(),
                        tags: vec![KILN_TAG.to_string()],
                        created_at: a_day_ago.clone(),
                        task_origin: None,
                        is_active: true,
                        superseded_by: None,
                        status: cap_memory::MemoryStatus::Active,
                        supersession_reason: None,
                        cluster_id: None,
                        sources: vec![],
                    },
                )
                .expect("a note is stored");
        }
    }
    let aged: String = std::fs::read_to_string(&cursor_file)
        .expect("the cursor")
        .lines()
        .map(|line| {
            if line.starts_with("last_l6_at:") {
                "last_l6_at: \"1970-01-01T00:00:00Z\"\n".to_string()
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    std::fs::write(&cursor_file, aged).expect("the cursor is aged");

    let from = tap.len();
    let seen = Arc::new(Mutex::new(None));
    let noted = seen.clone();
    let home_ref = &home;
    serve(&home, tap.security(), WAIT, |client| async move {
        root_turn(tap, &client, live, KILN_ASK).await;
        client.context_with_turns(Agent::Root, 2).await;
        let ended = Instant::now();
        // The run goes on after the turn: wait for its commit, or for its error.
        let deadline = ended + Duration::from_secs(240);
        while l6_commits(home_ref).is_empty() && l6_errors(home_ref).is_empty() {
            assert!(Instant::now() < deadline, "the L6 run ends within 240 s");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        eprintln!("LIVE the run ended {:?} after the turn", ended.elapsed());
        let after = root_turn(tap, &client, live, KILN_AGAIN).await;
        client.context_with_turns(Agent::Root, 3).await;
        *noted.lock().unwrap() = Some((after.prompt(), after.answer()));
    })
    .await;
    let (prompt, answer) = seen.lock().unwrap().take().expect("the turns ran");

    let asks: Vec<Exchange> = tap
        .since(from)
        .into_iter()
        .filter(|exchange| exchange.is_chat() && is_l6_classification(&exchange.request))
        .collect();
    for ask in &asks {
        eprintln!(
            "LIVE L6 classification: status {:?}, {:?}: {} -> {}",
            ask.status,
            ask.took,
            brief(&contents(&ask.request), 1500),
            brief(&ask.answer(), 800)
        );
    }
    let errors = l6_errors(&home);
    assert!(errors.is_empty(), "the run failed: {errors:#?}");
    assert_eq!(asks.len(), 1, "one classification");
    assert_eq!(asks[0].status, Some(200));

    let map_text = std::fs::read_to_string(folder.join("_knowledge_map.yaml")).expect("the map");
    eprintln!("LIVE map: {}", brief(&map_text, 1500));
    let map: Value = serde_yml::from_str(&map_text).expect("the map is YAML");
    assert!(map["generated_at"].is_string(), "{map:#?}");
    let topic = map["topics"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|topic| topic["slug"] == json!(KILN_TAG))
        .unwrap_or_else(|| panic!("the notes' topic: {map:#?}"));
    assert_eq!(topic["entries"], json!(2), "{topic:#?}");
    eprintln!(
        "LIVE the model's verdict on the cluster: issues {}",
        topic["issues"]
    );
    let commits = l6_commits(&home);
    assert_eq!(commits.len(), 1, "{commits:?}");

    let section = prompt
        .split("# Knowledge Map\n")
        .nth(1)
        .unwrap_or_else(|| panic!("⑨ is in the next turn's request: {}", brief(&prompt, 2000)));
    eprintln!("LIVE ⑨: {}", brief(section, 800));
    eprintln!("LIVE answer: {}", brief(&answer, 600));
    assert!(
        section.contains(&format!("- {KILN_TAG} (2 entries")),
        "the topic is listed: {section}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "calls a real model service; set the ADVANCE_LIVE_LLM_* variables"]
async fn l6_synthesizes_topic_from_file_ref_and_agent_completes_task() {
    let Some(live) = live() else { return };
    let live = &live;
    let home = memory_home(true, &[], &[live.entry(NEAR, true)], &["provider: near"]);
    let tap = &Tap::new();
    let memory = home.home().join(".agent/memory");

    // Seed a real workspace file so its FileRef blob_id resolves Valid under ResolverStalenessProbe.
    let notes_dir = home.home().join("notes");
    std::fs::create_dir_all(&notes_dir).expect("notes dir");
    let note_bytes = b"Solar battery bank nominal voltage: 48V LiFePO4.\n";
    std::fs::write(notes_dir.join("battery.md"), note_bytes).expect("write battery.md");
    let blob_id = advance_git::blob_oid_of_file(&notes_dir.join("battery.md"))
        .expect("git blob oid of battery.md");

    // Turn 1 opens a real task reading notes/battery.md; Turn 2 closes it via `complete-task`.
    let named = Arc::new(Mutex::new(String::new()));
    let naming = named.clone();
    serve(&home, tap.security(), WAIT, |client| async move {
        let root = client.listed_id(Agent::Root).await.expect("the root");
        root_turn(
            tap,
            &client,
            live,
            "Use the read tool to open notes/battery.md and tell me the nominal voltage in one short sentence.",
        )
        .await;
        client.context_with_turns(Agent::Root, 1).await;
        let finish_trace = root_turn(
            tap,
            &client,
            live,
            "That battery check is finished. You MUST invoke the `complete-task` tool right now with empty arguments `{}` before replying, then reply Closed.",
        )
        .await;
        assert!(
            finish_trace
                .model_requests()
                .iter()
                .flat_map(|e| e.tool_calls())
                .any(|name| name == "complete-task"),
            "expected complete-task tool call in Turn 2; got: {:?}",
            finish_trace
                .model_requests()
                .iter()
                .map(|e| e.tool_calls())
                .collect::<Vec<_>>()
        );
        client.context_with_turns(Agent::Root, 2).await;
        *naming.lock().unwrap() = root;
    })
    .await;
    let root = named.lock().unwrap().clone();
    let folder = memory.join(cap_memory::agent_dir_slug(&root));
    let completed_log = folder.join("_completed_tasks.jsonl");
    assert!(
        completed_log.is_file(),
        "real model called complete-task and Step 7 wrote _completed_tasks.jsonl"
    );
    let completed_text = std::fs::read_to_string(&completed_log).expect("read completed log");
    assert!(
        completed_text.contains("\"task_id\":"),
        "completed task logged: {completed_text}"
    );

    // Seed 3 consistent facts under tag `solar-battery` (1 with valid FileRef) and age cursor.
    let a_day_ago = (chrono::Utc::now() - chrono::Duration::days(1))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    {
        let store =
            cap_memory::MemoryStore::open(memory.clone(), cap_memory::DEFAULT_MAX_ACTIVE_PER_AGENT)
                .expect("open memory store");
        let items = [
            (
                "sb-0",
                "The solar battery bank operates at 48 volts nominal voltage",
                true,
            ),
            (
                "sb-1",
                "The solar battery bank operates at 48 volts nominal LiFePO4",
                false,
            ),
            (
                "sb-2",
                "The solar battery bank operates at 48 volts nominal capacity",
                false,
            ),
        ];
        for (id, text, with_ref) in items {
            let sources = if with_ref {
                vec![cap_memory::MemorySource::FileRef {
                    agent_id: root.clone(),
                    vpath: "notes/battery.md".into(),
                    commit_ish: "working-tree".into(),
                    blob_id: blob_id.clone(),
                    line_range: None,
                }]
            } else {
                vec![]
            };
            store
                .insert(
                    &root,
                    cap_memory::MemoryEntry {
                        id: id.into(),
                        agent_id: root.clone(),
                        entry_type: cap_memory::MemoryType::Fact,
                        content: text.into(),
                        tags: vec!["solar-battery".into()],
                        created_at: a_day_ago.clone(),
                        task_origin: None,
                        is_active: true,
                        superseded_by: None,
                        status: cap_memory::MemoryStatus::Active,
                        supersession_reason: None,
                        cluster_id: None,
                        sources,
                    },
                )
                .expect("seed battery fact");
        }
    }
    let cursor_file = folder.join("_knowledge_cursor.yaml");
    let aged: String = std::fs::read_to_string(&cursor_file)
        .expect("cursor")
        .lines()
        .map(|line| {
            if line.starts_with("last_l6_at:") {
                "last_l6_at: \"1970-01-01T00:00:00Z\"\n".to_string()
            } else {
                format!("{line}\n")
            }
        })
        .collect();
    std::fs::write(&cursor_file, aged).expect("age cursor");

    let home_ref = &home;
    let seen = Arc::new(Mutex::new(String::new()));
    let noted = seen.clone();
    serve(&home, tap.security(), WAIT, |client| async move {
        root_turn(tap, &client, live, READY).await;
        client.context_with_turns(Agent::Root, 3).await;
        let deadline = Instant::now() + Duration::from_secs(240);
        while l6_commits(home_ref).is_empty() && l6_errors(home_ref).is_empty() {
            assert!(
                Instant::now() < deadline,
                "L6 synthesis run ends within 240 s"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let after = root_turn(
            tap,
            &client,
            live,
            "What voltage does the solar battery bank use? Answer in one sentence.",
        )
        .await;
        client.context_with_turns(Agent::Root, 4).await;
        *noted.lock().unwrap() = after.prompt();
    })
    .await;

    assert!(
        l6_errors(&home).is_empty(),
        "L6 errors: {:#?}",
        l6_errors(&home)
    );
    let synth_file = folder.join("syntheses/solar-battery.md");
    assert!(
        synth_file.is_file(),
        "LlmSynthesisGenerator wrote syntheses/solar-battery.md"
    );
    let synth_text = std::fs::read_to_string(&synth_file).expect("read synthesis");
    assert!(
        synth_text.starts_with("---\ntopic: \"solar-battery\"\n"),
        "{synth_text}"
    );
    assert!(synth_text.contains("48"), "{synth_text}");

    let prompt = seen.lock().unwrap().clone();
    assert!(
        prompt.contains("syntheses/solar-battery.md"),
        "Tier 1b ⑨ exposes the synthesis path in the next turn's prompt: {}",
        brief(&prompt, 2000)
    );
}
