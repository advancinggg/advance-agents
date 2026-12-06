//! The context engine on a real home, through the production composition.
//!
//! Everything is `compose()` on a home whose root agent declares `memory`. The model is a
//! scripted peer standing in for the network inside the production LLM egress chain
//! (`ComposeFailpoints::llm_security`): credential injection, leak scan, rate limit and
//! events stay the production ones, and every request that leaves the home is recorded
//! with the host it was sent to.
//!
//! What an agent says goes only where that agent chats:
//! - A root agent pinned to one provider entry embeds its prompt and its turn digest ONLY
//!   on that entry, with that entry's embedding model — never on another
//!   embedding-capable entry, even one listed first — and its next turn recalls the first.
//! - A child agent pinned to another entry embeds on THAT entry, never on its parent's,
//!   and recalls only its own turns. The model call the host makes for it at the end of a
//!   turn (the memory extraction) is asked of the child's entry too: nothing that carries
//!   the child's text reaches the root's entry, and nothing of the root's reaches the
//!   child's.
//! - An entry that names no `embedding-model` (and is not OpenAI's own API) is never sent
//!   an embedding request: the turns run, their index rows are written, nothing is guessed.
//! - An agent whose `llm:` block leaves several entries open embeds on the entry that
//!   served its own request, even one listed after another that could embed — and nowhere
//!   before an entry has served it, which is the case again after every restart.
//! - A turn indexed while its agent could not embed gets its vector at a later turn end,
//!   once the agent chats on an entry that embeds, and is recalled from then on.
//! - A turn runs in the task routing settles: an agent's first routed turn starts a task
//!   (`task.created`) and is logged under it, a turn as close to that task as can be joins
//!   it (`task.routed`), and a turn far from every task starts its own and recalls the other
//!   tasks' turns and briefs — unless it follows up the agent's latest turn: a short one
//!   stays in that turn's task with no model call, and a longer one stays there when the
//!   light model judges it a follow-up.
//! - Deleting an agent removes what the home's index holds under its id, and nothing of
//!   another agent.
//! - The prompt budget is the window of the model the agent chats on: the window its entry
//!   declares for that model, an edit of which applies from the next turn on; without one, a
//!   model of no known family gets the small-model fallback.
//! - Every turn is logged under its task (`.agent/tasks/active/<task>/llm-turns.jsonl`) — the
//!   prompt, each tool call, its result and each reply, one line each, numbered from 1 and
//!   never rewritten — and its turn-index entry locates it by line and records what it did:
//!   its tool use, the files it named, the version of each file it read, its collapsed view.
//!   A later turn that names one of those files is a reference to it.
//! - The next turns carry the last turns of the task whole — the prompt, each tool call, its
//!   result, the reply — until a file a turn read changes: that turn is then carried as its
//!   digest.
//! - A task's twentieth turn makes an epoch of its turns: one model request, made as the
//!   agent on its own entry, whose summary of the turns the task's index keeps — or, when the
//!   model gives none, the turns' digests. The prompts of the task's later turns load it, and
//!   in the compact mode it stands for the turns it covers.
//! - The turn-end extraction judges the turn and classes what it brought: a fact and a
//!   preference become knowledge entries traced to the turn, as does what the turn wrote
//!   with `remember()`; a finding and a decision go to the task's summary; the turn's index
//!   entry carries the judgement.
//! - L6 runs only when it is due: a home's first turn end starts its clock and a restart reads
//!   it back. A due turn end starts the run off the turn — the turn ends while the run waits on
//!   the model — and the run writes the map, commits it as `[l6]` and moves the cursor on. The
//!   map is read at each assembly: the next turn's ⑨ lists its topics, one with an issue first
//!   and without a path; a file that is not a map is reported once and ⑨ lists the agent's
//!   newest facts instead.
//!
//! A turn is awaited to its END — the reply and the whole turn-end pipeline — before
//! anything it sent is looked at, so no request it makes is missed.

use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use advance_runtime_compose::test_support::fixture::{FixtureHome, ROOT_MAILBOX};
use advance_runtime_compose::test_support::LlmSecurityOverride;
use advance_shared_types::security_validator::{HttpRequest, HttpResponse, RedirectCheck};
use cap_http::{DefaultSsrfGuard, ExecutorError, HttpExecutor, MockResolver};
use cap_memory::{RusqliteSqliteIndex, SqliteIndex};
use serde_json::{json, Value};

#[path = "support/context_home.rs"]
mod context_home;
use context_home::{
    contents, give_child_the_default_driver, is_epoch, is_extraction, is_reconcile,
    recalled_context, recalled_turns, recalls, text_of, Agent, Client,
};

/// The entry the root agent chats with.
const MAIN: &str = "main";
const MAIN_HOST: &str = "llm.example.test";
/// Another entry of the same home, which the root agent does not chat with.
const OTHER: &str = "other";
const OTHER_HOST: &str = "other.example.test";

/// The longest a scripted turn, with the turn-end pipeline after it, may take.
const WAIT: Duration = Duration::from_secs(90);

/// The id of the `read` call a scripted read makes.
const READ_CALL_ID: &str = "call_read_scripted";

/// The id of the `remember` call a scripted turn makes.
const REMEMBER_CALL_ID: &str = "call_remember_scripted";

// ---------------------------------------------------------------------------
// The scripted peer
// ---------------------------------------------------------------------------

/// One request that left the home.
#[derive(Clone, Debug)]
struct Sent {
    host: String,
    body: Value,
}

/// Serves `/v1/chat/completions` and `/v1/embeddings` on every host it is asked for and
/// records each request.
///
/// - The turn-end memory extraction (its system message names the
///   "memory-extraction assistant") of the turn a scripted prompt started is answered
///   with that prompt's digest, and with the fact scripted for that prompt if there is
///   one.
/// - Every other chat request is answered in text.
/// - Every embedding request is answered with the SAME vector ([`DIGEST_VECTOR`]), so any
///   stored row is as close as can be to any query, and every turn an agent routes joins
///   the task its first routed turn started. A peer that embeds digests apart
///   ([`Self::embed_digests_apart`]) answers every text but a scripted digest with
///   [`QUERY_VECTOR`] instead: no routed turn then matches a task, so each starts a task of
///   its own unless it follows up the agent's latest turn, and recall finds the earlier turns
///   as other tasks' turns. Either way, whether a row is recalled depends only on whether a
///   vector was stored and may be compared, never on ranking.
/// - The turn end's epoch request (its system message names the "memory-epoch assistant") is
///   answered with the scripted epoch, or in plain text when none is scripted, and recorded
///   apart from the other chat requests ([`Peer::epoch_asks`]).
/// - Task routing's follow-up judgement of a message no task matched is answered `new`, or
///   `follow-up` for a message scripted as one ([`Peer::judging`]), and recorded apart from
///   the other chat requests ([`Peer::judgements`]).
/// - The turn of a prompt scripted to read a file calls `read` on it in its first round and
///   answers with the scripted conclusion once the result is back.
struct Peer {
    /// `(prompt, the digest of its turn)`.
    turns: Vec<(&'static str, &'static str)>,
    /// `(prompt, a fact the extraction of its turn yields)`.
    facts: Vec<(&'static str, &'static str)>,
    /// `(prompt, more of the extraction's answer for its turn)`: its keys are added to the
    /// answer, and its `knowledge` items after the scripted facts.
    judged: Vec<(&'static str, Value)>,
    /// `(prompt, what its turn remembers)`: the turn calls `remember` in its first round and
    /// answers once the result is back.
    remembers: Vec<(&'static str, &'static str)>,
    /// Prompts whose turn calls `complete-task` with `{}` in its first round.
    completes: Vec<&'static str>,
    /// `(prompt, the path its turn reads, the conclusion it answers with)`.
    reads: Vec<(&'static str, &'static str, &'static str)>,
    /// `(prompt, the paths its turn reads one after the other, the conclusion it answers
    /// with)`.
    loops: Vec<(&'static str, &'static [&'static str], &'static str)>,
    /// The prompts whose turn sees its first request after its last read refused as too
    /// long, as NEAR AI refuses it ([`NEAR_TOO_LONG`]).
    refuse_once: Mutex<Vec<&'static str>>,
    /// Whether the scripted digests are embedded apart ([`Self::embed_digests_apart`]).
    apart: AtomicBool,
    /// Whether every embedding request is refused ([`Self::refuse_embeddings`]).
    refuse_embeddings: AtomicBool,
    /// The messages task routing's follow-up judgement is answered `follow-up` for; it is
    /// answered `new` for every other.
    follow_ups: Vec<&'static str>,
    /// The follow-up judgements asked, apart from [`Self::chats`].
    judgements: Mutex<Vec<Sent>>,
    chats: Mutex<Vec<Sent>>,
    embeddings: Mutex<Vec<Sent>>,
    /// `(a text, a vector)`: an embedding request for a text that holds it is answered with
    /// the vector, before anything else.
    vectors: Vec<(&'static str, [f32; 2])>,
    /// `(a new fact, a relation object)`: the turn end's relation judgement (PRD §11.5.1) of
    /// a pair whose NEW text is the fact is answered with the object (`relation`, and
    /// `merged`); any other pair gets no answer.
    relations: Vec<(&'static str, Value)>,
    /// The relation judgements asked, apart from [`Self::chats`].
    reconciles: Mutex<Vec<Sent>>,
    /// The answer to the turn end's epoch request (PRD §11.3.3 L3); with none, the request
    /// is answered in plain text, outside its schema.
    epoch: Option<Value>,
    /// The epoch requests asked, apart from [`Self::chats`].
    epoch_asks: Mutex<Vec<Sent>>,
    /// Whether the turn end's L6 classification is held unanswered ([`Self::hold_l6`]).
    l6_held: AtomicBool,
    /// Opened by [`Self::release_l6`].
    l6_gate: tokio::sync::Semaphore,
    /// The L6 classifications asked, apart from [`Self::chats`].
    l6_asks: Mutex<Vec<Sent>>,
}

/// The vector the peer answers an embedding request with — but a query's, once it embeds
/// digests apart ([`Peer::embed_digests_apart`]).
const DIGEST_VECTOR: [f32; 2] = [0.6, 0.8];

/// The vector of every text but a scripted digest, once the peer embeds digests apart: at a
/// similarity of 0.4 to [`DIGEST_VECTOR`] — below the 0.5 from which routing enters a task,
/// above the 0.3 from which recall reads.
const QUERY_VECTOR: [f32; 2] = [0.973_212_1, -0.229_909_08];

impl Peer {
    fn new(turns: &[(&'static str, &'static str)]) -> Arc<Self> {
        Self::with_facts(turns, &[])
    }

    fn with_facts(
        turns: &[(&'static str, &'static str)],
        facts: &[(&'static str, &'static str)],
    ) -> Arc<Self> {
        Self::scripted(turns, facts, &[])
    }

    fn with_reads(
        turns: &[(&'static str, &'static str)],
        reads: &[(&'static str, &'static str, &'static str)],
    ) -> Arc<Self> {
        Self::scripted(turns, &[], reads)
    }

    fn scripted(
        turns: &[(&'static str, &'static str)],
        facts: &[(&'static str, &'static str)],
        reads: &[(&'static str, &'static str, &'static str)],
    ) -> Arc<Self> {
        Arc::new(Self {
            turns: turns.to_vec(),
            facts: facts.to_vec(),
            judged: Vec::new(),
            remembers: Vec::new(),
            completes: Vec::new(),
            reads: reads.to_vec(),
            loops: Vec::new(),
            refuse_once: Mutex::new(Vec::new()),
            apart: AtomicBool::new(false),
            refuse_embeddings: AtomicBool::new(false),
            follow_ups: Vec::new(),
            judgements: Mutex::new(Vec::new()),
            chats: Mutex::new(Vec::new()),
            embeddings: Mutex::new(Vec::new()),
            vectors: Vec::new(),
            relations: Vec::new(),
            reconciles: Mutex::new(Vec::new()),
            epoch: None,
            epoch_asks: Mutex::new(Vec::new()),
            l6_held: AtomicBool::new(false),
            l6_gate: tokio::sync::Semaphore::new(0),
            l6_asks: Mutex::new(Vec::new()),
        })
    }

    /// A peer whose follow-up judgement calls each of `follow_ups` a follow-up.
    fn judging(turns: &[(&'static str, &'static str)], follow_ups: &[&'static str]) -> Arc<Self> {
        let mut peer = Self::scripted(turns, &[], &[]);
        Arc::get_mut(&mut peer).expect("not shared yet").follow_ups = follow_ups.to_vec();
        peer
    }

    /// A peer whose extraction of each `judged` prompt's turn answers more ([`Self::judged`]
    /// field), and whose `remembers` prompts' turns call `remember`.
    fn judged(
        turns: &[(&'static str, &'static str)],
        judged: &[(&'static str, Value)],
        remembers: &[(&'static str, &'static str)],
    ) -> Arc<Self> {
        let mut peer = Self::scripted(turns, &[], &[]);
        let inner = Arc::get_mut(&mut peer).expect("not shared yet");
        inner.judged = judged.to_vec();
        inner.remembers = remembers.to_vec();
        peer
    }

    /// A peer for the turn end's reconcile (PRD §11.4 steps 4–5): `judged` as
    /// [`Self::judged`], the texts that hold a `vectors` key embedded with its vector, and
    /// the relation judgement answered by `relations`.
    fn reconciling(
        turns: &[(&'static str, &'static str)],
        judged: &[(&'static str, Value)],
        vectors: &[(&'static str, [f32; 2])],
        relations: &[(&'static str, Value)],
    ) -> Arc<Self> {
        let mut peer = Self::judged(turns, judged, &[]);
        let inner = Arc::get_mut(&mut peer).expect("not shared yet");
        inner.vectors = vectors.to_vec();
        inner.relations = relations.to_vec();
        peer
    }

    /// A peer for a task's epochs: `judged` as [`Self::judged`], and the epoch request
    /// answered with `epoch` ([`Self::epoch`] field).
    fn epochs(
        turns: &[(&'static str, &'static str)],
        judged: &[(&'static str, Value)],
        epoch: Option<Value>,
    ) -> Arc<Self> {
        let mut peer = Self::judged(turns, judged, &[]);
        Arc::get_mut(&mut peer).expect("not shared yet").epoch = epoch;
        peer
    }

    /// The epoch requests asked so far.
    fn epoch_asks(&self) -> Vec<Sent> {
        self.epoch_asks.lock().unwrap().clone()
    }

    /// Hold the L6 classification unanswered until [`Self::release_l6`].
    fn hold_l6(&self) {
        self.l6_held.store(true, Ordering::SeqCst);
    }

    /// Answer the L6 classification held, and every later one at once.
    fn release_l6(&self) {
        self.l6_held.store(false, Ordering::SeqCst);
        self.l6_gate
            .add_permits(tokio::sync::Semaphore::MAX_PERMITS / 2);
    }

    /// The L6 classifications asked so far.
    fn l6_asks(&self) -> Vec<Sent> {
        self.l6_asks.lock().unwrap().clone()
    }

    /// The relation judgements asked so far.
    fn reconciles(&self) -> Vec<Sent> {
        self.reconciles.lock().unwrap().clone()
    }

    /// The follow-up judgements asked so far.
    fn judgements(&self) -> Vec<Sent> {
        self.judgements.lock().unwrap().clone()
    }

    /// A peer whose `loops` prompts read several files one after the other, and whose
    /// `refuse_once` prompts see their first request after the last read refused as too long.
    fn with_read_loops(
        turns: &[(&'static str, &'static str)],
        reads: &[(&'static str, &'static str, &'static str)],
        loops: &[(&'static str, &'static [&'static str], &'static str)],
        refuse_once: &[&'static str],
    ) -> Arc<Self> {
        Arc::new(Self {
            turns: turns.to_vec(),
            facts: Vec::new(),
            judged: Vec::new(),
            remembers: Vec::new(),
            completes: Vec::new(),
            reads: reads.to_vec(),
            loops: loops.to_vec(),
            refuse_once: Mutex::new(refuse_once.to_vec()),
            apart: AtomicBool::new(false),
            refuse_embeddings: AtomicBool::new(false),
            follow_ups: Vec::new(),
            judgements: Mutex::new(Vec::new()),
            chats: Mutex::new(Vec::new()),
            embeddings: Mutex::new(Vec::new()),
            vectors: Vec::new(),
            relations: Vec::new(),
            reconciles: Mutex::new(Vec::new()),
            epoch: None,
            epoch_asks: Mutex::new(Vec::new()),
            l6_held: AtomicBool::new(false),
            l6_gate: tokio::sync::Semaphore::new(0),
            l6_asks: Mutex::new(Vec::new()),
        })
    }

    /// The answer of a `loops` turn to `sent`: its next read, the refusal as too long once,
    /// then its conclusion. `None` for any other request.
    fn read_loop_step(&self, sent: &Sent) -> Option<HttpResponse> {
        if is_extraction(&sent.body) {
            return None;
        }
        let (prompt, paths, conclusion) = self
            .loops
            .iter()
            .find(|(prompt, _, _)| last_user(&sent.body).contains(prompt))?;
        let done = results_since_last_user(&sent.body);
        if let Some(path) = paths.get(done) {
            return Some(json_response(
                200,
                read_call_as(&format!("call_read_{done}"), path),
            ));
        }
        let mut armed = self.refuse_once.lock().unwrap();
        if let Some(i) = armed.iter().position(|armed| armed == prompt) {
            armed.remove(i);
            return Some(HttpResponse {
                status: 400,
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: NEAR_TOO_LONG.as_bytes().to_vec(),
            });
        }
        Some(json_response(200, text_completion(conclusion)))
    }

    /// From now on, answer every embedding of a text but a scripted digest with
    /// [`QUERY_VECTOR`]: no routed turn joins an earlier task, and recall still finds the
    /// earlier turns, as other tasks' turns.
    fn embed_digests_apart(&self) {
        self.apart.store(true, Ordering::SeqCst);
    }

    /// From now on, refuse every embedding request (a 400): no query vector, so no routing.
    fn refuse_embeddings(&self) {
        self.refuse_embeddings.store(true, Ordering::SeqCst);
    }

    fn chats(&self) -> Vec<Sent> {
        self.chats.lock().unwrap().clone()
    }

    fn embeddings(&self) -> Vec<Sent> {
        self.embeddings.lock().unwrap().clone()
    }

    /// Every request so far — a model request, a turn-end extraction, an embedding —
    /// whose body carries `text`.
    fn carrying(&self, text: &str) -> Vec<Sent> {
        let mut sent = self.chats();
        sent.extend(self.embeddings());
        sent.retain(|sent| sent.body.to_string().contains(text));
        sent
    }

    /// The text of every embedding request so far.
    fn embedded_texts(&self) -> Vec<String> {
        self.embeddings()
            .iter()
            .map(|sent| text_of(&sent.body, "input"))
            .collect()
    }

    /// The agent's own model request (not the memory extraction) that carries `prompt`.
    fn turn_request(&self, prompt: &str) -> Sent {
        self.chats()
            .into_iter()
            .find(|sent| !is_extraction(&sent.body) && contents(&sent.body).contains(prompt))
            .unwrap_or_else(|| panic!("no model request carries {prompt:?}: {:#?}", self.chats()))
    }

    /// All message contents of [`Self::turn_request`], joined.
    fn turn_prompt(&self, prompt: &str) -> String {
        contents(&self.turn_request(prompt).body)
    }

    fn security(self: &Arc<Self>) -> LlmSecurityOverride {
        let public = vec!["8.8.8.8".parse::<IpAddr>().expect("public address")];
        let resolver = MockResolver::new()
            .with(MAIN_HOST, public.clone())
            .with(OTHER_HOST, public);
        LlmSecurityOverride {
            ssrf: Arc::new(DefaultSsrfGuard::with_resolver(Box::new(resolver))),
            executor: Arc::clone(self) as Arc<dyn HttpExecutor>,
        }
    }
}

#[async_trait::async_trait]
impl HttpExecutor for Peer {
    async fn execute(
        &self,
        req: &HttpRequest,
        _redirect_check: Arc<dyn RedirectCheck>,
    ) -> Result<HttpResponse, ExecutorError> {
        let rest = req.url.strip_prefix("https://").unwrap_or(&req.url);
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let sent = Sent {
            host: host.to_string(),
            body: serde_json::from_slice(&req.body).unwrap_or(Value::Null),
        };
        Ok(match path {
            "v1/embeddings" if self.refuse_embeddings.load(Ordering::SeqCst) => {
                self.embeddings.lock().unwrap().push(sent);
                json_response(
                    400,
                    json!({ "error": { "type": "invalid_request_error", "message": "refused" } }),
                )
            }
            "v1/embeddings" => {
                let input = text_of(&sent.body, "input");
                let digest = self.turns.iter().any(|(_, digest)| input.contains(digest));
                let vector = if let Some((_, vector)) =
                    self.vectors.iter().find(|(text, _)| input.contains(text))
                {
                    *vector
                } else if self.apart.load(Ordering::SeqCst) && !digest {
                    QUERY_VECTOR
                } else {
                    DIGEST_VECTOR
                };
                self.embeddings.lock().unwrap().push(sent);
                json_response(200, json!({ "data": [{ "embedding": vector }] }))
            }
            "v1/chat/completions" if is_reconcile(&sent.body) => {
                let asked = last_user(&sent.body);
                let mut relations = Vec::new();
                for (pair, new) in reconcile_pairs(&asked).iter().enumerate() {
                    if let Some((_, relation)) = self.relations.iter().find(|(fact, _)| new == fact)
                    {
                        let mut answer = relation.clone();
                        answer["pair"] = json!(pair);
                        relations.push(answer);
                    }
                }
                self.reconciles.lock().unwrap().push(sent);
                json_response(
                    200,
                    text_completion(&json!({ "relations": relations }).to_string()),
                )
            }
            "v1/chat/completions" if is_epoch(&sent.body) => {
                let answer = self
                    .epoch
                    .as_ref()
                    .map_or_else(|| "No summary today.".to_string(), Value::to_string);
                self.epoch_asks.lock().unwrap().push(sent);
                json_response(200, text_completion(&answer))
            }
            "v1/chat/completions"
                if contents(&sent.body).contains("memory-synthesis assistant") =>
            {
                json_response(
                    200,
                    text_completion("# Synthesized Topic\n\n- Consolidated fact.\n"),
                )
            }
            "v1/chat/completions" if is_l6_classification(&sent.body) => {
                // Every cluster it lists is consistent.
                let decisions: serde_json::Map<String, Value> = last_user(&sent.body)
                    .lines()
                    .filter_map(|line| line.trim_start().strip_prefix("- cluster `"))
                    .filter_map(|rest| rest.split_once('`'))
                    .map(|(id, _)| (id.to_string(), json!("consistent")))
                    .collect();
                let held = self.l6_held.load(Ordering::SeqCst);
                self.l6_asks.lock().unwrap().push(sent);
                if held {
                    let _open = self
                        .l6_gate
                        .acquire()
                        .await
                        .expect("the gate is never closed");
                }
                json_response(
                    200,
                    text_completion(&json!({ "cluster_decisions": decisions }).to_string()),
                )
            }
            "v1/chat/completions" if is_follow_up_judgement(&sent.body) => {
                let asked = last_user(&sent.body);
                let message = asked
                    .split_once("New message: ")
                    .and_then(|(_, rest)| rest.split_once("\n\n"))
                    .map_or("", |(message, _)| message);
                let verdict = if self.follow_ups.contains(&message) {
                    "follow-up"
                } else {
                    "new"
                };
                self.judgements.lock().unwrap().push(sent);
                json_response(200, text_completion(verdict))
            }
            "v1/chat/completions" => {
                if let Some(response) = self.read_loop_step(&sent) {
                    self.chats.lock().unwrap().push(sent);
                    return Ok(response);
                }
                if self
                    .completes
                    .iter()
                    .filter(|_| !is_extraction(&sent.body))
                    .any(|prompt| last_user(&sent.body).contains(prompt))
                    && !answered_since_last_user(&sent.body)
                {
                    self.chats.lock().unwrap().push(sent);
                    return Ok(json_response(
                        200,
                        tool_call("call_complete_scripted", "complete-task", &json!({})),
                    ));
                }
                let remember = self
                    .remembers
                    .iter()
                    .filter(|_| !is_extraction(&sent.body))
                    .find(|(prompt, _)| last_user(&sent.body).contains(prompt));
                if let Some((_, content)) = remember {
                    if !answered_since_last_user(&sent.body) {
                        self.chats.lock().unwrap().push(sent);
                        return Ok(json_response(
                            200,
                            tool_call(REMEMBER_CALL_ID, "remember", &json!({ "content": content })),
                        ));
                    }
                }
                let read = self
                    .reads
                    .iter()
                    .filter(|_| !is_extraction(&sent.body))
                    .find(|(prompt, _, _)| last_user(&sent.body).contains(prompt));
                let content = if let Some((_, path, conclusion)) = read {
                    if !answered_since_last_user(&sent.body) {
                        self.chats.lock().unwrap().push(sent);
                        return Ok(json_response(200, read_call(path)));
                    }
                    conclusion.to_string()
                } else if is_extraction(&sent.body) {
                    let turn = contents(&sent.body);
                    let digest = self
                        .turns
                        .iter()
                        .find(|(prompt, _)| turn.contains(prompt))
                        .map_or("an unscripted turn", |(_, digest)| digest);
                    let mut knowledge: Vec<Value> = self
                        .facts
                        .iter()
                        .filter(|(prompt, _)| turn.contains(prompt))
                        .map(|(_, fact)| json!({ "content": fact, "class": "cross_task" }))
                        .collect();
                    let mut answer = json!({ "digest": digest, "descriptions": [] });
                    for (_, more) in self
                        .judged
                        .iter()
                        .filter(|(prompt, _)| turn.contains(prompt))
                    {
                        for (key, value) in more.as_object().expect("an object") {
                            if key == "knowledge" {
                                knowledge.extend(value.as_array().expect("a list").iter().cloned());
                            } else {
                                answer[key.as_str()] = value.clone();
                            }
                        }
                    }
                    answer["knowledge"] = Value::Array(knowledge);
                    answer.to_string()
                } else {
                    "noted".to_string()
                };
                self.chats.lock().unwrap().push(sent);
                json_response(
                    200,
                    json!({
                        "id": "chatcmpl-scripted",
                        "object": "chat.completion",
                        "model": "scripted-model",
                        "choices": [{
                            "index": 0,
                            "message": { "role": "assistant", "content": content },
                            "finish_reason": "stop"
                        }],
                        "usage": { "prompt_tokens": 12, "completion_tokens": 3 }
                    }),
                )
            }
            _ => json_response(404, json!({ "error": { "message": "not scripted" } })),
        })
    }
}

fn json_response(status: u16, body: Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: serde_json::to_vec(&body).expect("response json"),
    }
}

/// The messages of a chat body.
fn messages_of(body: &Value) -> Vec<Value> {
    body.get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

/// Whether a chat body is task routing's follow-up judgement (MODULE-010 §1.4.2): it asks
/// for one word, `follow-up` or `new`.
/// The L6 classification a due turn end's run asks (`l6_classifier::LlmL6Classifier`).
fn is_l6_classification(body: &Value) -> bool {
    contents(body).contains("L6 memory-consolidation classifier")
}

fn is_follow_up_judgement(body: &Value) -> bool {
    last_user(body).contains("Reply with one word: follow-up or new.")
}

/// The pairs a relation judgement asks about, in order — the stored fact's text and the new
/// one's — read from the prompt's JSON array (the block after its first blank line).
fn asked_pairs(asked: &str) -> Vec<(String, String)> {
    asked
        .split("\n\n")
        .nth(1)
        .and_then(|array| serde_json::from_str::<Vec<Value>>(array).ok())
        .unwrap_or_default()
        .iter()
        .map(|pair| {
            let text = |key: &str| {
                pair.get(key)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string()
            };
            (text("existing"), text("new"))
        })
        .collect()
}

/// The NEW text of each pair a relation judgement asks about, in order.
fn reconcile_pairs(asked: &str) -> Vec<String> {
    asked_pairs(asked).into_iter().map(|(_, new)| new).collect()
}

/// The content of the last user message of a chat body.
fn last_user(body: &Value) -> String {
    messages_of(body)
        .iter()
        .rev()
        .find(|message| message.get("role").and_then(Value::as_str) == Some("user"))
        .and_then(|message| message.get("content").and_then(Value::as_str))
        .unwrap_or_default()
        .to_string()
}

/// Whether a tool result follows the last user message of a chat body.
fn answered_since_last_user(body: &Value) -> bool {
    let messages = messages_of(body);
    let last_user = messages
        .iter()
        .rposition(|message| message.get("role").and_then(Value::as_str) == Some("user"));
    messages[last_user.map_or(0, |i| i + 1)..]
        .iter()
        .any(|message| message.get("role").and_then(Value::as_str) == Some("tool"))
}

/// How many tool results follow the last user message of a chat body.
fn results_since_last_user(body: &Value) -> usize {
    let messages = messages_of(body);
    let last_user = messages
        .iter()
        .rposition(|message| message.get("role").and_then(Value::as_str) == Some("user"));
    messages[last_user.map_or(0, |i| i + 1)..]
        .iter()
        .filter(|message| message.get("role").and_then(Value::as_str) == Some("tool"))
        .count()
}

/// A chat completion that answers `content`.
fn text_completion(content: &str) -> Value {
    json!({
        "id": "chatcmpl-scripted",
        "object": "chat.completion",
        "model": "scripted-model",
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": content },
            "finish_reason": "stop"
        }],
        "usage": { "prompt_tokens": 12, "completion_tokens": 3 }
    })
}

/// A chat completion that calls `read` on `path`.
fn read_call(path: &str) -> Value {
    read_call_as(READ_CALL_ID, path)
}

/// A chat completion that calls `read` on `path`, as the call `id`.
fn read_call_as(id: &str, path: &str) -> Value {
    tool_call(id, "read", &json!({ "path": path }))
}

/// A chat completion that calls the tool `name` with `arguments`, as the call `id`.
fn tool_call(id: &str, name: &str, arguments: &Value) -> Value {
    json!({
        "id": "chatcmpl-tool",
        "object": "chat.completion",
        "model": "scripted-model",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": id,
                    "type": "function",
                    "function": { "name": name, "arguments": arguments.to_string() }
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": { "prompt_tokens": 12, "completion_tokens": 5 }
    })
}

// ---------------------------------------------------------------------------
// The home and the composition
// ---------------------------------------------------------------------------

/// One `llm-providers:` list item (openai-chat dialect, cloud-http) at `host`.
fn entry(id: &str, host: &str, extra_keys: &[&str]) -> String {
    let mut item = format!(
        "  - id: {id}\n    endpoint: https://{host}\n    api-key-secret: {id}-api-key\n    model-aliases: {{ default: {id}-chat }}\n    cost-per-mtoken-in: 1.0\n    cost-per-mtoken-out: 2.0\n    rate-limit: {{ requests-per-minute: 1000, tokens-per-minute: 1000000 }}\n"
    );
    for key in extra_keys {
        item.push_str(&format!("    {key}\n"));
    }
    item
}

/// A home whose root agent declares `fs` + `llm` + `memory` and `more`, runs the default
/// driver and has `entries` as its provider list. `agent_llm` is the agent's `llm:` block
/// body (one `key: value` per item), empty for none.
fn memory_home(
    more: &[&'static str],
    entries: &[(&str, String)],
    agent_llm: &[&str],
) -> FixtureHome {
    let entries: Vec<(&str, String, String)> = entries
        .iter()
        .map(|(id, item)| (*id, item.clone(), format!("{id}-key-value")))
        .collect();
    context_home::memory_home(false, more, &entries, agent_llm)
}

/// Compose `home` as the daemon does, with `peer` as the network of the LLM egress chain,
/// and run `body` against the live Client API ([`context_home::serve`]).
async fn serve<F, Fut>(home: &FixtureHome, peer: &Arc<Peer>, body: F)
where
    F: FnOnce(Client) -> Fut,
    Fut: Future<Output = ()>,
{
    context_home::serve(home, peer.security(), WAIT, body).await;
}

// ---------------------------------------------------------------------------
// Embedding follows the agent's chat provider
// ---------------------------------------------------------------------------

const FIRST_PROMPT: &str = "the launch codename is bluebird";
const SECOND_PROMPT: &str = "what is the launch codename?";
const THIRD_PROMPT: &str = "who chose the launch codename?";
const FOURTH_PROMPT: &str = "when is the launch?";
const FIRST_DIGEST: &str = "The user fixed the launch codename as bluebird.";
const SECOND_DIGEST: &str = "The user asked for the launch codename.";
const THIRD_DIGEST: &str = "The user asked who chose the launch codename.";
const FOURTH_DIGEST: &str = "The user asked for the launch date.";

/// The four scripted turns of the root agent.
const FOUR_TURNS: [(&str, &str); 4] = [
    (FIRST_PROMPT, FIRST_DIGEST),
    (SECOND_PROMPT, SECOND_DIGEST),
    (THIRD_PROMPT, THIRD_DIGEST),
    (FOURTH_PROMPT, FOURTH_DIGEST),
];

const RECALL_OFF: &str = "- recall: disabled (no embedding model is available to this agent)";

/// Each of `texts` was embedded, and every embedding request carrying one of them went
/// to `host` with `model`. (A digest is embedded with its turn and again in the brief of
/// its task, so a text may be carried by several requests.)
fn assert_embedded_only_on(peer: &Peer, texts: &[&str], host: &str, model: &str) {
    for text in texts {
        let carried: Vec<(String, String)> = peer
            .embeddings()
            .iter()
            .filter(|sent| text_of(&sent.body, "input").contains(text))
            .map(|sent| (sent.host.clone(), text_of(&sent.body, "model")))
            .collect();
        assert!(!carried.is_empty(), "{text:?} was embedded");
        for (sent_host, sent_model) in carried {
            assert_eq!(
                (sent_host.as_str(), sent_model.as_str()),
                (host, model),
                "an embedding of {text:?}"
            );
        }
    }
}

/// Each of `texts` left the home, and every request carrying one — the agent's own model
/// request, the extraction of its turn, an embedding — went to `host`.
fn assert_carried_only_to(peer: &Peer, texts: &[&str], host: &str) {
    for text in texts {
        let carried = peer.carrying(text);
        assert!(!carried.is_empty(), "{text:?} left the home");
        for sent in carried {
            assert_eq!(
                sent.host, host,
                "a request carrying {text:?}: {}",
                sent.body
            );
        }
    }
}

/// The hosts the turn-end extraction of the turn `prompt` started was asked of.
fn extraction_hosts(peer: &Peer, prompt: &str) -> Vec<String> {
    peer.chats()
        .iter()
        .filter(|sent| is_extraction(&sent.body) && contents(&sent.body).contains(prompt))
        .map(|sent| sent.host.clone())
        .collect()
}

/// Every embedding request so far carries one of `texts`: nothing else was embedded.
fn assert_nothing_else_embedded(peer: &Peer, texts: &[&str]) {
    for input in peer.embedded_texts() {
        assert!(
            texts.iter().any(|text| input.contains(text)),
            "an embedding of something else: {input:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pinned_agent_embeds_only_on_its_own_provider_and_recalls_its_earlier_turn() {
    // `other` is listed FIRST and serves embeddings too: an embedding that went to the
    // first embedding-capable entry of the list would land there.
    let home = memory_home(
        &[],
        &[
            (
                OTHER,
                entry(OTHER, OTHER_HOST, &["embedding-model: other-embed"]),
            ),
            (
                MAIN,
                entry(MAIN, MAIN_HOST, &["embedding-model: main-embed"]),
            ),
        ],
        &["provider: main"],
    );
    let peer = &Peer::new(&[(FIRST_PROMPT, FIRST_DIGEST), (SECOND_PROMPT, SECOND_DIGEST)]);
    // Each routed turn starts a task of its own: the earlier turns are other tasks'.
    peer.embed_digests_apart();
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, FIRST_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        let first = peer.turn_prompt(FIRST_PROMPT);
        assert!(
            recalled_turns(&first).is_empty(),
            "nothing to recall on the first turn: {first}"
        );

        client.turn(ROOT_MAILBOX, SECOND_PROMPT).await;
        let context = client.context_with_turns(Agent::Root, 2).await;
        let second = peer.turn_prompt(SECOND_PROMPT);
        assert!(
            recalls(&second, FIRST_DIGEST),
            "the second turn recalls the first: {second}"
        );
        assert!(
            second.contains("- recall: semantic"),
            "the runtime section reports the live route: {second}"
        );

        // Both prompts were embedded for the query side and both digests for the index —
        // each on the agent's own entry, with that entry's model.
        let texts = [FIRST_PROMPT, FIRST_DIGEST, SECOND_PROMPT, SECOND_DIGEST];
        assert_embedded_only_on(peer, &texts, MAIN_HOST, "main-embed");
        assert_nothing_else_embedded(peer, &texts);
        // Nothing at all reached the entry the agent does not chat with.
        for sent in peer.embeddings().iter().chain(&peer.chats()) {
            assert_eq!(sent.host, MAIN_HOST, "a request left for {}", sent.host);
        }

        assert_eq!(
            context.pointer("/embedding/active"),
            Some(&json!(true)),
            "{context}"
        );
        assert_eq!(
            context.pointer("/embedding/model"),
            Some(&json!("main-embed")),
            "{context}"
        );
        assert_eq!(
            context.pointer("/latest/recall/attempted"),
            Some(&json!(true)),
            "{context}"
        );
        assert_eq!(
            context.pointer("/latest/recall/turns"),
            Some(&json!(1)),
            "{context}"
        );
    })
    .await;
}

const HELPER: &str = "helper";
const HELPER_MAILBOX: &str = "agent:helper";
const ROOT_PROMPT: &str = "the office door code is 4411";
const ROOT_DIGEST: &str = "The user gave the office door code.";
const ROOT_SECOND_PROMPT: &str = "who else has the office door code?";
const ROOT_SECOND_DIGEST: &str = "The user asked who else has the office door code.";
const HELPER_FIRST_PROMPT: &str = "the staging password rotates on fridays";
const HELPER_SECOND_PROMPT: &str = "when does the staging password rotate?";
const HELPER_FIRST_DIGEST: &str = "The user said the staging password rotates on Fridays.";
const HELPER_SECOND_DIGEST: &str = "The user asked when the staging password rotates.";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_child_agent_embeds_on_its_own_provider_not_on_its_parents() {
    // A child is served only on a home whose root declares `messaging`.
    let home = memory_home(
        &["messaging"],
        &[
            (
                MAIN,
                entry(MAIN, MAIN_HOST, &["embedding-model: main-embed"]),
            ),
            (
                OTHER,
                entry(OTHER, OTHER_HOST, &["embedding-model: other-embed"]),
            ),
        ],
        &["provider: main"],
    );
    let peer = &Peer::new(&[
        (ROOT_PROMPT, ROOT_DIGEST),
        (HELPER_FIRST_PROMPT, HELPER_FIRST_DIGEST),
        (HELPER_SECOND_PROMPT, HELPER_SECOND_DIGEST),
        (ROOT_SECOND_PROMPT, ROOT_SECOND_DIGEST),
    ]);
    // Each routed turn starts a task of its own: the earlier turns are other tasks'.
    peer.embed_digests_apart();

    // A child created over the Client API and pinned to the other entry. A built-in
    // template ships no driver, so the child is served from the next start, once a driver
    // is in its territory.
    serve(&home, peer, |client| async move {
        client
            .create_child(HELPER, &["fs", "llm", "memory"], OTHER)
            .await;
    })
    .await;
    give_child_the_default_driver(&home, HELPER);

    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, ROOT_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        client.child_turn(HELPER_MAILBOX, HELPER_FIRST_PROMPT).await;
        client.context_with_turns(Agent::Child(HELPER), 1).await;
        client
            .child_turn(HELPER_MAILBOX, HELPER_SECOND_PROMPT)
            .await;
        let helper = client.context_with_turns(Agent::Child(HELPER), 2).await;
        // A turn of the root's after the child's: what the root reads at its turn — its
        // recall, its catch-up, its memory — has the child's rows in the index by now.
        client.turn(ROOT_MAILBOX, ROOT_SECOND_PROMPT).await;
        let root = client.context_with_turns(Agent::Root, 2).await;

        // Each agent's own model requests went to the entry it is pinned to.
        for prompt in [ROOT_PROMPT, ROOT_SECOND_PROMPT] {
            assert_eq!(peer.turn_request(prompt).host, MAIN_HOST, "{prompt:?}");
        }
        for prompt in [HELPER_FIRST_PROMPT, HELPER_SECOND_PROMPT] {
            assert_eq!(peer.turn_request(prompt).host, OTHER_HOST, "{prompt:?}");
        }

        // So did its embeddings — the prompt (query side) and the digest (index side).
        let of_root = [
            ROOT_PROMPT,
            ROOT_DIGEST,
            ROOT_SECOND_PROMPT,
            ROOT_SECOND_DIGEST,
        ];
        let of_helper = [
            HELPER_FIRST_PROMPT,
            HELPER_FIRST_DIGEST,
            HELPER_SECOND_PROMPT,
            HELPER_SECOND_DIGEST,
        ];
        assert_embedded_only_on(peer, &of_root, MAIN_HOST, "main-embed");
        assert_embedded_only_on(peer, &of_helper, OTHER_HOST, "other-embed");
        assert_nothing_else_embedded(peer, &[of_root.as_slice(), &of_helper].concat());

        // And so did the model call the host makes for it at the end of each turn: the
        // extraction of a child's turn is asked of the child's entry, not of the root's.
        for prompt in [ROOT_PROMPT, ROOT_SECOND_PROMPT] {
            assert_eq!(extraction_hosts(peer, prompt), [MAIN_HOST], "{prompt:?}");
        }
        for prompt in [HELPER_FIRST_PROMPT, HELPER_SECOND_PROMPT] {
            assert_eq!(extraction_hosts(peer, prompt), [OTHER_HOST], "{prompt:?}");
        }
        // Nothing that carries an agent's text reached the other agent's entry.
        assert_carried_only_to(peer, &of_root, MAIN_HOST);
        assert_carried_only_to(peer, &of_helper, OTHER_HOST);

        // The child recalls its own earlier turn, and nothing of its parent's.
        let second = peer.turn_prompt(HELPER_SECOND_PROMPT);
        assert!(
            recalls(&second, HELPER_FIRST_DIGEST),
            "the child's second turn recalls its first: {second}"
        );
        assert!(
            !second.contains(ROOT_DIGEST),
            "the parent's turn is not the child's to recall: {second}"
        );
        // Nor the child's the parent's.
        let root_second = peer.turn_prompt(ROOT_SECOND_PROMPT);
        for digest in [HELPER_FIRST_DIGEST, HELPER_SECOND_DIGEST] {
            assert!(
                !root_second.contains(digest),
                "the child's turn is not the parent's to recall: {root_second}"
            );
        }

        assert_eq!(
            helper.pointer("/embedding/model"),
            Some(&json!("other-embed")),
            "{helper}"
        );
        assert_eq!(
            helper.pointer("/latest/recall/turns"),
            Some(&json!(1)),
            "{helper}"
        );
        assert_eq!(
            root.pointer("/embedding/model"),
            Some(&json!("main-embed")),
            "{root}"
        );
        assert_eq!(root.pointer("/index/turns"), Some(&json!(2)), "{root}");
    })
    .await;
}

/// Two agents of one home on one entry, and so on one embedding model: every vector of
/// one may be compared with every vector of the other, and the peer gives every digest the
/// same vector, so the other's rows are as close to a query as the agent's own. Each still
/// recalls its own turns and none of the other's — recall is the agent's, not only the
/// model's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agents_on_one_embedding_model_recall_only_their_own_turns() {
    let home = memory_home(
        &["messaging"],
        &[(
            MAIN,
            entry(
                MAIN,
                MAIN_HOST,
                &["embedding-model: main-embed", "private-inference: true"],
            ),
        )],
        &["provider: main"],
    );
    let peer = &Peer::new(&[
        (ROOT_PROMPT, ROOT_DIGEST),
        (HELPER_FIRST_PROMPT, HELPER_FIRST_DIGEST),
        (HELPER_SECOND_PROMPT, HELPER_SECOND_DIGEST),
        (ROOT_SECOND_PROMPT, ROOT_SECOND_DIGEST),
    ]);
    // Each routed turn starts a task of its own: the earlier turns are other tasks'.
    peer.embed_digests_apart();
    serve(&home, peer, |client| async move {
        client
            .create_child(HELPER, &["fs", "llm", "memory"], MAIN)
            .await;
    })
    .await;
    give_child_the_default_driver(&home, HELPER);

    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, ROOT_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        client.child_turn(HELPER_MAILBOX, HELPER_FIRST_PROMPT).await;
        client.context_with_turns(Agent::Child(HELPER), 1).await;
        client
            .child_turn(HELPER_MAILBOX, HELPER_SECOND_PROMPT)
            .await;
        client.context_with_turns(Agent::Child(HELPER), 2).await;
        client.turn(ROOT_MAILBOX, ROOT_SECOND_PROMPT).await;
        client.context_with_turns(Agent::Root, 2).await;

        // Everything of both was embedded on the one entry, by the one model.
        let texts = [
            ROOT_PROMPT,
            ROOT_DIGEST,
            HELPER_FIRST_PROMPT,
            HELPER_FIRST_DIGEST,
            HELPER_SECOND_PROMPT,
            HELPER_SECOND_DIGEST,
            ROOT_SECOND_PROMPT,
            ROOT_SECOND_DIGEST,
        ];
        assert_embedded_only_on(peer, &texts, MAIN_HOST, "main-embed");

        // Each recalls its own earlier turn ...
        let helper_second = peer.turn_prompt(HELPER_SECOND_PROMPT);
        assert!(
            recalls(&helper_second, HELPER_FIRST_DIGEST),
            "the child's second turn recalls its first: {helper_second}"
        );
        let root_second = peer.turn_prompt(ROOT_SECOND_PROMPT);
        assert!(
            recalls(&root_second, ROOT_DIGEST),
            "the root's second turn recalls its first: {root_second}"
        );
        // ... and nothing of the other's.
        assert!(
            !helper_second.contains(ROOT_DIGEST),
            "the parent's turn is not the child's to recall: {helper_second}"
        );
        for digest in [HELPER_FIRST_DIGEST, HELPER_SECOND_DIGEST] {
            assert!(
                !root_second.contains(digest),
                "the child's turn is not the parent's to recall: {root_second}"
            );
        }
    })
    .await;
}

/// The fact the extraction of the helper's first turn yields: a memory row of the helper.
const HELPER_FACT: &str = "The staging password rotates every Friday.";

/// Deleting an agent removes what the home's index holds under its id — the digests of
/// its turns, the briefs of its tasks, their vectors, its memory rows — and what the
/// gateway noted of it (the entry that served it), and nothing of another agent. (The
/// index is the home's, not the agent's territory: it outlives the agent's `.agent/`.)
///
/// The helper is pinned to no entry and the home has two, so the entry it chats with is
/// known only from the one that served it: while that record stands the gateway can
/// name the helper's embedding route, and once it is gone it cannot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_agent_leaves_no_rows_in_the_homes_index() {
    let home = memory_home(
        &["messaging"],
        &[
            (
                MAIN,
                entry(MAIN, MAIN_HOST, &["embedding-model: main-embed"]),
            ),
            (
                OTHER,
                entry(OTHER, OTHER_HOST, &["embedding-model: other-embed"]),
            ),
        ],
        &["provider: main"],
    );
    let peer = &Peer::with_facts(
        &[
            (ROOT_PROMPT, ROOT_DIGEST),
            (HELPER_FIRST_PROMPT, HELPER_FIRST_DIGEST),
        ],
        &[(HELPER_FIRST_PROMPT, HELPER_FACT)],
    );
    serve(&home, peer, |client| async move {
        client
            .create_unpinned_child(HELPER, &["fs", "llm", "memory"])
            .await;
    })
    .await;
    give_child_the_default_driver(&home, HELPER);
    let index_path = home.home().join(".agent/memory/index.sqlite");

    let ids = Arc::new(Mutex::new(None));
    let noted = ids.clone();
    let index_file = index_path.clone();
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, ROOT_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        client.child_turn(HELPER_MAILBOX, HELPER_FIRST_PROMPT).await;
        let helper = client.context_with_turns(Agent::Child(HELPER), 1).await;
        assert_eq!(helper.pointer("/index/tasks"), Some(&json!(1)), "{helper}");
        let root_id = client.listed_id(Agent::Root).await.expect("the root");
        let helper_id = client
            .listed_id(Agent::Child(HELPER))
            .await
            .expect("the helper");
        // Before the delete: the helper's memory row is in the index, and the gateway
        // knows the entry that served it.
        let live = RusqliteSqliteIndex::open(&index_file).expect("the home's index");
        assert!(
            !live.list_memory_for_agent(&helper_id).is_empty(),
            "the helper's fact has its memory row"
        );
        drop(live);
        let gateway = client.gateway();
        assert!(
            gateway.embedding_route_for(&helper_id).is_ok(),
            "the entry that served the helper is known"
        );

        client.delete_child(HELPER).await;
        assert_eq!(client.listed_id(Agent::Child(HELPER)).await, None);
        assert_eq!(
            client
                .status_of(&format!("/client/agents/{helper_id}/context"))
                .await,
            404,
            "the context of a deleted agent"
        );
        assert!(
            matches!(
                gateway.embedding_route_for(&helper_id),
                Err(cap_llm::EmbeddingUnavailable::ChatProviderUnknown)
            ),
            "the gateway still knows the entry that served the deleted agent: {:?}",
            gateway
                .embedding_route_for(&helper_id)
                .map(|route| route.model)
        );
        assert_eq!(
            gateway
                .embedding_route_for(&root_id)
                .map(|route| route.model)
                .ok(),
            Some("main-embed".to_string()),
            "the root's route is the root's"
        );
        *noted.lock().unwrap() = Some((root_id, helper_id));
    })
    .await;

    // The composition is shut down — the last pass over the helper's records with it:
    // read the home's index as it is on disk.
    let (root_id, helper_id) = ids.lock().unwrap().clone().expect("the ids were noted");
    let index = RusqliteSqliteIndex::open(&index_path).expect("the home's index");
    assert!(
        index.list_turns_for_agent(&helper_id).is_empty(),
        "turn rows of the deleted agent"
    );
    assert!(
        index.list_tasks_for_agent(&helper_id).is_empty(),
        "task rows of the deleted agent"
    );
    assert!(
        index.list_memory_for_agent(&helper_id).is_empty(),
        "memory rows of the deleted agent"
    );
    assert_eq!(index.list_turns_for_agent(&root_id).len(), 1);
    assert_eq!(index.list_tasks_for_agent(&root_id).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_without_an_embedding_model_is_never_sent_an_embedding_request() {
    // An OpenAI-compatible endpoint that is not OpenAI's own API, with no
    // `embedding-model`: no model id is guessed for it.
    let home = memory_home(&[], &[(MAIN, entry(MAIN, MAIN_HOST, &[]))], &[]);
    let peer = &Peer::new(&[(FIRST_PROMPT, FIRST_DIGEST), (SECOND_PROMPT, SECOND_DIGEST)]);
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, FIRST_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        client.turn(ROOT_MAILBOX, SECOND_PROMPT).await;
        let context = client.context_with_turns(Agent::Root, 2).await;

        assert!(
            peer.embeddings().is_empty(),
            "no embedding request may be made: {:#?}",
            peer.embeddings()
        );
        let second = peer.turn_prompt(SECOND_PROMPT);
        assert!(recalled_turns(&second).is_empty(), "{second}");
        assert!(second.contains(RECALL_OFF), "{second}");
        assert_eq!(
            context.pointer("/embedding/active"),
            Some(&json!(false)),
            "{context}"
        );
        assert_eq!(context.pointer("/embedding/model"), None, "{context}");
        assert_eq!(
            context.pointer("/latest/recall/attempted"),
            Some(&json!(false)),
            "{context}"
        );
        // The turns were extracted and indexed all the same: both digests were asked for.
        assert_eq!(
            peer.chats()
                .iter()
                .filter(|sent| is_extraction(&sent.body))
                .count(),
            2
        );
    })
    .await;
}

/// No request so far — a model request, an extraction, an embedding — went anywhere but
/// to `host`.
fn assert_everything_went_to(peer: &Peer, host: &str) {
    for sent in peer.embeddings().iter().chain(&peer.chats()) {
        assert_eq!(sent.host, host, "a request left for {}", sent.host);
    }
}

/// Whether `prompt` was sent for embedding as a recall query: alone. A turn's own
/// vector quotes its prompt too, in the turn's collapsed view after its digest (PRD
/// §11.3, the L1 layer), so a mention inside another text is no query.
fn embedded_as_query(peer: &Peer, prompt: &str) -> bool {
    peer.embedded_texts().iter().any(|input| input == prompt)
}

/// `prompt` was never sent for embedding as a recall query.
fn assert_not_embedded(peer: &Peer, prompt: &str) {
    assert!(
        !embedded_as_query(peer, prompt),
        "{prompt:?} was sent for embedding: {:#?}",
        peer.embeddings()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_free_to_chat_on_several_entries_embeds_where_it_is_served() {
    // The agent's `llm:` block names a model and no provider: both entries stay open to
    // it, and each of its requests is placed by that model — on `main`, which is listed
    // SECOND. `other`, listed first, serves embeddings too: an embedding sent to the
    // first embedding-capable entry of the list would land there.
    let home = memory_home(
        &[],
        &[
            (
                OTHER,
                entry(OTHER, OTHER_HOST, &["embedding-model: other-embed"]),
            ),
            (
                MAIN,
                entry(MAIN, MAIN_HOST, &["embedding-model: main-embed"]),
            ),
        ],
        &["model: main-chat"],
    );
    let peer = &Peer::new(&FOUR_TURNS);
    // Each routed turn starts a task of its own: the earlier turns are other tasks'.
    peer.embed_digests_apart();
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, FIRST_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        assert_eq!(peer.turn_request(FIRST_PROMPT).host, MAIN_HOST);

        // Until an entry has served the agent nobody can say where it chats: its first
        // prompt was embedded nowhere, and the turn was told that recall is off.
        assert_not_embedded(peer, FIRST_PROMPT);
        let first = peer.turn_prompt(FIRST_PROMPT);
        assert!(first.contains(RECALL_OFF), "{first}");

        client.turn(ROOT_MAILBOX, SECOND_PROMPT).await;
        let context = client.context_with_turns(Agent::Root, 2).await;
        let second = peer.turn_prompt(SECOND_PROMPT);
        assert!(
            recalls(&second, FIRST_DIGEST),
            "the second turn recalls the first: {second}"
        );
        assert!(second.contains("- recall: semantic"), "{second}");
        // The second prompt was embedded as a query (the form the checks above and below
        // look for), and the first turn's own vector quotes its prompt in its view.
        assert!(
            embedded_as_query(peer, SECOND_PROMPT),
            "{:#?}",
            peer.embeddings()
        );
        let quoted = format!("[user] \"{FIRST_PROMPT}\"");
        assert!(
            peer.embedded_texts()
                .iter()
                .any(|input| input.starts_with(FIRST_DIGEST) && input.contains(&quoted)),
            "{:#?}",
            peer.embeddings()
        );

        // From its first reply on, everything of the agent's goes where it was served:
        // the digest of the first turn, the second prompt, the second digest, and the
        // extraction of both turns.
        let embedded = [FIRST_DIGEST, SECOND_PROMPT, SECOND_DIGEST];
        assert_embedded_only_on(peer, &embedded, MAIN_HOST, "main-embed");
        assert_nothing_else_embedded(peer, &embedded);
        for prompt in [FIRST_PROMPT, SECOND_PROMPT] {
            assert_eq!(extraction_hosts(peer, prompt), [MAIN_HOST], "{prompt:?}");
        }
        assert_everything_went_to(peer, MAIN_HOST);

        assert_eq!(
            context.pointer("/embedding/model"),
            Some(&json!("main-embed")),
            "{context}"
        );
        assert_eq!(
            context.pointer("/latest/recall/turns"),
            Some(&json!(1)),
            "{context}"
        );
    })
    .await;

    // A restart forgets where the agent was served. Its first prompt after the start is
    // embedded nowhere again; from its first reply on it embeds where it was served, and
    // the turns indexed before the restart are recalled as before.
    serve(&home, peer, |client| async move {
        let context = client.context(Agent::Root).await;
        assert_eq!(
            context.pointer("/embedding/active"),
            Some(&json!(false)),
            "no entry has served the agent since the start: {context}"
        );

        client.turn(ROOT_MAILBOX, THIRD_PROMPT).await;
        client.context_with_turns(Agent::Root, 3).await;
        assert_not_embedded(peer, THIRD_PROMPT);
        let third = peer.turn_prompt(THIRD_PROMPT);
        assert!(third.contains(RECALL_OFF), "{third}");
        assert!(recalled_turns(&third).is_empty(), "{third}");

        client.turn(ROOT_MAILBOX, FOURTH_PROMPT).await;
        let context = client.context_with_turns(Agent::Root, 4).await;
        let fourth = peer.turn_prompt(FOURTH_PROMPT);
        for digest in [FIRST_DIGEST, SECOND_DIGEST, THIRD_DIGEST] {
            assert!(
                recalls(&fourth, digest),
                "the fourth turn recalls {digest:?}: {fourth}"
            );
        }
        assert_embedded_only_on(
            peer,
            &[THIRD_DIGEST, FOURTH_PROMPT, FOURTH_DIGEST],
            MAIN_HOST,
            "main-embed",
        );
        assert_everything_went_to(peer, MAIN_HOST);
        assert_eq!(
            context.pointer("/latest/recall/turns"),
            Some(&json!(3)),
            "{context}"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_turn_indexed_without_a_vector_gets_one_once_the_agent_can_embed() {
    // The agent starts on an entry that serves no embeddings.
    let home = memory_home(
        &[],
        &[
            (OTHER, entry(OTHER, OTHER_HOST, &[])),
            (
                MAIN,
                entry(MAIN, MAIN_HOST, &["embedding-model: main-embed"]),
            ),
        ],
        &["provider: other"],
    );
    let peer = &Peer::new(&FOUR_TURNS);
    // Each routed turn starts a task of its own: the earlier turns are other tasks'.
    peer.embed_digests_apart();
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, FIRST_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        assert!(
            peer.embeddings().is_empty(),
            "the first turn is indexed without a vector: {:#?}",
            peer.embeddings()
        );

        // The agent moves to an entry that embeds. The move applies to its next turn.
        client.pin_root(MAIN).await;
        client.turn(ROOT_MAILBOX, SECOND_PROMPT).await;
        client.context_with_turns(Agent::Root, 2).await;
        let second = peer.turn_prompt(SECOND_PROMPT);
        assert!(second.contains("- recall: semantic"), "{second}");
        assert_eq!(
            recalled_turns(&second),
            Vec::<&str>::new(),
            "the first turn had no vector when the second was assembled: {second}"
        );

        // The end of the second turn embedded the first turn's digest as well, so the
        // third turn recalls both.
        client.turn(ROOT_MAILBOX, THIRD_PROMPT).await;
        let context = client.context_with_turns(Agent::Root, 3).await;
        let third = peer.turn_prompt(THIRD_PROMPT);
        for digest in [FIRST_DIGEST, SECOND_DIGEST] {
            assert!(
                recalls(&third, digest),
                "the third turn recalls {digest:?}: {third}"
            );
        }
        assert_eq!(recalled_turns(&third).len(), 2, "{third}");
        assert_eq!(
            context.pointer("/latest/recall/turns"),
            Some(&json!(2)),
            "{context}"
        );

        // Every embedding was asked of the entry the agent chats on now — the first
        // turn's digest too — and none of the entry it left.
        assert_embedded_only_on(
            peer,
            &[FIRST_DIGEST, SECOND_PROMPT, SECOND_DIGEST, THIRD_PROMPT],
            MAIN_HOST,
            "main-embed",
        );
        for sent in peer.embeddings() {
            assert_eq!(sent.host, MAIN_HOST, "an embedding left for {}", sent.host);
        }
        assert_not_embedded(peer, FIRST_PROMPT);
    })
    .await;
}

/// The knowledge a deleted agent learned is kept, as history, and its parent takes it over
/// (owner decision 2026-11-17). On the production terminate path the fact the helper's turn
/// extracted, held under the helper's id, ends under the root's — naming the helper — and
/// the helper's id holds no knowledge, as the composition leaves the home on disk. The root
/// recalls it, and its memory rows mirror it once its next turn has ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_agent_hands_its_knowledge_over_to_its_parent() {
    let home = memory_home(
        &["messaging"],
        &[(
            MAIN,
            entry(
                MAIN,
                MAIN_HOST,
                &["embedding-model: main-embed", "private-inference: true"],
            ),
        )],
        &["provider: main"],
    );
    let peer = &Peer::with_facts(
        &[
            (ROOT_PROMPT, ROOT_DIGEST),
            (HELPER_FIRST_PROMPT, HELPER_FIRST_DIGEST),
        ],
        &[(HELPER_FIRST_PROMPT, HELPER_FACT)],
    );
    serve(&home, peer, |client| async move {
        client
            .create_unpinned_child(HELPER, &["fs", "llm", "memory"])
            .await;
    })
    .await;
    give_child_the_default_driver(&home, HELPER);
    let memory_root = home.home().join(".agent/memory");
    let paths = host_paths(home.home());

    let ids = Arc::new(Mutex::new(None));
    let noted = ids.clone();
    let knowledge_dir = memory_root.clone();
    let helper_file = home
        .home()
        .join(HELPER)
        .join(".agent/memory")
        .join(cap_memory::persistence::KNOWLEDGE_JSONL_FILENAME);
    serve(&home, peer, |client| async move {
        client.child_turn(HELPER_MAILBOX, HELPER_FIRST_PROMPT).await;
        client.context_with_turns(Agent::Child(HELPER), 1).await;
        // ⑦ names the child's workspace `.` too (MODULE-010 §1.4.3).
        assert_names_no_host_path(&peer.turn_prompt(HELPER_FIRST_PROMPT), &paths);
        let root_id = client.listed_id(Agent::Root).await.expect("the root");
        let helper_id = client
            .listed_id(Agent::Child(HELPER))
            .await
            .expect("the helper");
        // Before the delete: the helper's turn left its fact in its own workspace `.agent/memory/knowledge.jsonl`.
        let held = std::fs::read_to_string(&helper_file).unwrap_or_default();
        assert!(
            held.contains(HELPER_FACT),
            "the helper's fact is held under its id: {held}"
        );
        // The helper's turn end gives the fact's memory row its vector (the catch-up): wait
        // for it, so that the delete below hands over a row that has one.
        let index = RusqliteSqliteIndex::open(knowledge_dir.join("index.sqlite"))
            .expect("the home's index");
        let deadline = Instant::now() + WAIT;
        while !index
            .list_memory_for_agent(&helper_id)
            .iter()
            .any(|row| row.content.contains(HELPER_FACT) && row.embedding.is_some())
        {
            assert!(Instant::now() < deadline, "the helper's fact got no vector");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        drop(index);

        client.delete_child(HELPER).await;
        assert_eq!(client.listed_id(Agent::Child(HELPER)).await, None);
        // The root's next turn recalls what it took over, as its own (⑮): the memory row
        // came over with the fact, its vector with it.
        client.turn(ROOT_MAILBOX, ROOT_PROMPT).await;
        let prompt = peer.turn_prompt(ROOT_PROMPT);
        assert!(
            recalled_context(&prompt)
                .iter()
                .any(|line| line.contains(HELPER_FACT)),
            "the root recalls the helper's fact: {prompt}"
        );
        // Its turn ends: its memory rows mirror what it took over.
        client.context_with_turns(Agent::Root, 1).await;
        *noted.lock().unwrap() = Some((root_id, helper_id));
    })
    .await;

    // The composition is shut down, its last pass over the helper's records with it: read
    // the home's knowledge as it is on disk.
    let (root_id, helper_id) = ids.lock().unwrap().clone().expect("the ids were noted");
    let store =
        cap_memory::MemoryStore::open(&memory_root, cap_memory::DEFAULT_MAX_ACTIVE_PER_AGENT)
            .expect("the home's knowledge");
    assert!(
        store.list(&helper_id).is_empty(),
        "the deleted agent's id holds no knowledge: {:?}",
        store.list(&helper_id)
    );
    let taken: Vec<cap_memory::MemoryEntry> = store
        .list(&root_id)
        .into_iter()
        .filter(|entry| entry.content.contains(HELPER_FACT))
        .collect();
    assert_eq!(
        taken.len(),
        1,
        "the root holds the helper's fact, once: {:?}",
        store.list(&root_id)
    );
    assert_eq!(taken[0].agent_id, root_id);
    assert!(
        taken[0]
            .tags
            .contains(&format!("{}{helper_id}", cap_memory::FROM_AGENT_TAG_PREFIX)),
        "the fact names the agent it came from: {:?}",
        taken[0].tags
    );
    assert!(taken[0].is_active, "it is the root's knowledge now");
    // The root recalls it as its own — what a guest's `recall` serves from
    // (`MemoryStore::recall`) —, and the deleted helper's id recalls nothing.
    let recalled: Vec<String> = store
        .recall(&root_id, "staging password", 10)
        .into_iter()
        .map(|entry| entry.id)
        .collect();
    assert!(
        recalled.contains(&taken[0].id),
        "the root recalls the helper's fact: {recalled:?}"
    );
    assert!(store.recall(&helper_id, "staging password", 10).is_empty());
    // The root's memory rows mirror it since its turn ended; the deleted helper has none.
    let index = RusqliteSqliteIndex::open(&home.home().join(".agent/memory/index.sqlite"))
        .expect("the home's index");
    let rows: Vec<String> = index
        .list_memory_for_agent(&root_id)
        .into_iter()
        .map(|row| row.memory_id)
        .collect();
    assert!(
        rows.contains(&taken[0].id),
        "the root's memory rows mirror the fact it took over: {rows:?}"
    );
    assert!(index.list_memory_for_agent(&helper_id).is_empty());
}

const SHED_PROMPT: &str = "the shed key hangs by the back door";
const SHED_DIGEST: &str = "The user said where the shed key hangs.";
const SHED_SECOND_PROMPT: &str = "where is the shed key?";
const SHED_SECOND_DIGEST: &str = "The user asked where the shed key is.";
const SHED_FILE: &str = "notes/shed.md";
const SHED_NOTE: &str = "The shed key hangs on the hook by the back door.";

/// ⑮ (MODULE-010): a file of the agent's workspace is indexed once a turn ends, and a later
/// turn recalls it, with its path, under `# Recalled Context`; what the file holds is
/// embedded on the agent's own entry, with that entry's model.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_of_the_workspace_is_recalled_by_a_later_turn() {
    let home = memory_home(
        &[],
        &[(
            MAIN,
            entry(MAIN, MAIN_HOST, &["embedding-model: main-embed"]),
        )],
        &["provider: main"],
    );
    let note = home.home().join(SHED_FILE);
    std::fs::create_dir_all(note.parent().expect("a directory")).expect("notes");
    std::fs::write(&note, SHED_NOTE).expect("the note");
    let peer = &Peer::new(&[
        (SHED_PROMPT, SHED_DIGEST),
        (SHED_SECOND_PROMPT, SHED_SECOND_DIGEST),
    ]);
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, SHED_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        let first = peer.turn_prompt(SHED_PROMPT);
        assert!(
            recalled_context(&first).is_empty(),
            "nothing is indexed before a turn has ended: {first}"
        );

        client.turn(ROOT_MAILBOX, SHED_SECOND_PROMPT).await;
        client.context_with_turns(Agent::Root, 2).await;
        let second = peer.turn_prompt(SHED_SECOND_PROMPT);
        assert!(
            recalled_context(&second)
                .iter()
                .any(|line| line.contains(SHED_FILE) && line.contains(SHED_NOTE)),
            "the second turn recalls the file: {second}"
        );
        assert_embedded_only_on(peer, &[SHED_NOTE], MAIN_HOST, "main-embed");
    })
    .await;
}

/// The forms a host path of `root` can take in a prompt: as it was given, and resolved.
fn host_paths(root: &Path) -> Vec<String> {
    let mut paths = vec![root.display().to_string()];
    if let Ok(resolved) = root.canonicalize() {
        paths.push(resolved.display().to_string());
    }
    paths
}

/// Assert `prompt` names the workspace `.` and holds none of `paths`.
fn assert_names_no_host_path(prompt: &str, paths: &[String]) {
    assert!(
        prompt.contains(
            "- workspace: `.` (file paths the tools take are relative to it, such as \
             `notes/plan.md`; an absolute path is refused)\n"
        ),
        "the workspace is `.`: {prompt}"
    );
    for path in paths {
        assert!(
            !prompt.contains(path.as_str()),
            "no host path {path:?}: {prompt}"
        );
    }
}

/// ⑦ names the root's workspace `.` (MODULE-010 §1.4.3): the fs tools take paths relative to
/// it, so the prompt shows no host path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_prompt_names_the_workspace_relative_to_itself() {
    let home = memory_home(
        &[],
        &[(
            MAIN,
            entry(MAIN, MAIN_HOST, &["embedding-model: main-embed"]),
        )],
        &["provider: main"],
    );
    let paths = host_paths(home.home());
    let peer = &Peer::new(&[(SHED_PROMPT, SHED_DIGEST)]);
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, SHED_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        assert_names_no_host_path(&peer.turn_prompt(SHED_PROMPT), &paths);
    })
    .await;
}

// ---------------------------------------------------------------------------
// The budget follows the model the agent chats on
// ---------------------------------------------------------------------------

const GARDEN_PROMPT: &str = "the greenhouse is watered on tuesdays";
const GARDEN_SECOND_PROMPT: &str = "which day is the greenhouse watered?";
const GARDEN_THIRD_PROMPT: &str = "who waters the greenhouse?";

/// The latest assembly of the root agent's context, once its index holds `turns` turns.
async fn latest_assembly(client: &context_home::Client, turns: u64) -> Value {
    let context = client.context_with_turns(Agent::Root, turns).await;
    context
        .get("latest")
        .cloned()
        .unwrap_or_else(|| panic!("no assembly recorded: {context}"))
}

/// Wait until the running config gives the root agent `window` for the model it chats on:
/// the config watcher has applied an edit of the provider list.
async fn wait_for_root_window(client: &context_home::Client, window: Option<u32>) {
    let deadline = Instant::now() + WAIT;
    loop {
        let live = client
            .gateway()
            .chat_model_for("root")
            .and_then(|model| model.window)
            .map(|(tokens, _)| tokens);
        if live == window {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the root agent's window is still {live:?}, not {window:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_budget_is_the_window_of_the_model_the_agent_chats_on() {
    let home = memory_home(
        &[],
        &[(
            MAIN,
            entry(
                MAIN,
                MAIN_HOST,
                &["model-context-windows: { main-chat: 1048576 }"],
            ),
        )],
        &["provider: main"],
    );
    let peer = &Peer::new(&[]);
    serve(&home, peer, |client| async move {
        // The window the agent's entry declares for the model it chats on.
        client.turn(ROOT_MAILBOX, GARDEN_PROMPT).await;
        let latest = latest_assembly(&client, 1).await;
        assert_eq!(latest["model_provider"], json!(MAIN), "{latest}");
        assert_eq!(latest["model"], json!("main-chat"), "{latest}");
        assert_eq!(latest["model_context_window"], json!(1_048_576), "{latest}");
        assert_eq!(latest["model_window_source"], json!("provider"), "{latest}");
        assert_eq!(latest["response_reserve"], json!(30_000), "{latest}");
        assert_eq!(latest["budget_tokens"], json!(1_018_576), "{latest}");
        let prompt = peer.turn_prompt(GARDEN_PROMPT);
        assert!(prompt.contains("- llm: main / main-chat\n"), "{prompt}");
        assert!(
            prompt.contains("- context window: 1048576 tokens (prompt budget 1018576)\n"),
            "{prompt}"
        );

        // An edit of the entry applies from the next turn on, with nothing restarted.
        client
            .update_provider(
                MAIN,
                json!({ "model_context_windows": { "main-chat": 200_000 } }),
            )
            .await;
        wait_for_root_window(&client, Some(200_000)).await;
        client.turn(ROOT_MAILBOX, GARDEN_SECOND_PROMPT).await;
        let latest = latest_assembly(&client, 2).await;
        assert_eq!(latest["model_context_window"], json!(200_000), "{latest}");
        assert_eq!(latest["model_window_source"], json!("provider"), "{latest}");
        assert_eq!(latest["budget_tokens"], json!(170_000), "{latest}");

        // Without a declared window, a model of no known family gets the small-model
        // fallback — still on the agent's own entry.
        client
            .update_provider(MAIN, json!({ "model_context_windows": {} }))
            .await;
        wait_for_root_window(&client, None).await;
        client.turn(ROOT_MAILBOX, GARDEN_THIRD_PROMPT).await;
        let latest = latest_assembly(&client, 3).await;
        assert_eq!(latest["model_provider"], json!(MAIN), "{latest}");
        assert_eq!(latest["model_context_window"], json!(8_192), "{latest}");
        assert_eq!(latest["model_window_source"], json!("fallback"), "{latest}");
    })
    .await;
}

// ---------------------------------------------------------------------------
// Every turn is logged under its task, and indexed by line
// ---------------------------------------------------------------------------

const PLAN_PATH: &str = "notes/plan.md";
const PLAN_TEXT: &str = "Step one: water the seedlings.\nStep two: label the trays.\n";
/// `git hash-object` of [`PLAN_TEXT`].
const PLAN_BLOB: &str = "eea8a7d39d0a25fd06266426aefcacca83d9ebb1";
const PLAN_PROMPT: &str = "read the greenhouse plan";
const PLAN_DIGEST: &str = "The user asked for the greenhouse plan.";
const PLAN_CONCLUSION: &str = "The plan has two steps. Watering comes first.";
const PLAN_FOLLOW_UP: &str = "is notes/plan.md still current?";
const PLAN_FOLLOW_UP_DIGEST: &str = "The user asked whether the plan is current.";

/// The root agent's one task directory, `.agent/tasks/active/<task>`.
fn root_task_dir(home: &FixtureHome) -> PathBuf {
    let active = home.home().join(".agent/tasks/active");
    let dirs: Vec<PathBuf> = std::fs::read_dir(&active)
        .unwrap_or_else(|e| panic!("{active:?}: {e}"))
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.is_dir())
        .collect();
    assert_eq!(dirs.len(), 1, "one task directory: {dirs:?}");
    dirs[0].clone()
}

/// Every line of the task's turn log, parsed.
fn turn_log(dir: &Path) -> Vec<Value> {
    std::fs::read_to_string(dir.join("llm-turns.jsonl"))
        .expect("the turn log")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{line}: {e}")))
        .collect()
}

/// The entries of the task's turn index.
fn turn_entries(dir: &Path) -> Vec<Value> {
    let yaml = std::fs::read_to_string(dir.join("turn-index.yaml")).expect("the turn index");
    let index: Value = serde_yml::from_str(&yaml).expect("the turn index parses");
    index["turns"].as_array().cloned().unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn turns_are_logged_under_their_task_and_indexed_by_line() {
    let home = memory_home(
        &[],
        &[(MAIN, entry(MAIN, MAIN_HOST, &[]))],
        &["provider: main"],
    );
    let plan = home.home().join(PLAN_PATH);
    std::fs::create_dir_all(plan.parent().expect("a parent")).expect("the notes directory");
    std::fs::write(&plan, PLAN_TEXT).expect("the plan");
    let peer = &Peer::with_reads(
        &[
            (PLAN_PROMPT, PLAN_DIGEST),
            (PLAN_FOLLOW_UP, PLAN_FOLLOW_UP_DIGEST),
        ],
        &[(PLAN_PROMPT, PLAN_PATH, PLAN_CONCLUSION)],
    );
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, PLAN_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        client.turn(ROOT_MAILBOX, PLAN_FOLLOW_UP).await;
        client.context_with_turns(Agent::Root, 2).await;
    })
    .await;

    // The task layout of PRD §11.2; nothing is written under the memory directory.
    assert!(
        !home.home().join(".agent/memory/tasks").exists(),
        "no task directory under .agent/memory"
    );
    let dir = root_task_dir(&home);
    assert!(dir.join("summary.yaml").is_file(), "{dir:?}");

    // Turn 1 is the prompt, the read call, its result and the conclusion; turn 2 the
    // prompt and the reply.
    let log = turn_log(&dir);
    let shape: Vec<(u64, u64, &str)> = log
        .iter()
        .map(|line| {
            (
                line["turn"].as_u64().expect("turn"),
                line["seq"].as_u64().expect("seq"),
                line["role"].as_str().expect("role"),
            )
        })
        .collect();
    assert_eq!(
        shape,
        [
            (1, 0, "user"),
            (1, 1, "assistant"),
            (1, 2, "tool"),
            (1, 3, "assistant"),
            (2, 0, "user"),
            (2, 1, "assistant"),
        ],
        "{log:#?}"
    );
    assert_eq!(log[0]["content"], json!(PLAN_PROMPT), "{log:#?}");
    assert_eq!(log[1]["tool_calls"][0]["name"], json!("read"), "{log:#?}");
    assert_eq!(log[2]["tool_call_id"], json!(READ_CALL_ID), "{log:#?}");
    assert!(
        log[2]["content"]
            .as_str()
            .is_some_and(|result| result.contains("water the seedlings")),
        "the read result is logged: {log:#?}"
    );
    assert!(log[2].get("l0").is_none(), "a lone read is kept: {log:#?}");
    assert_eq!(log[3]["content"], json!(PLAN_CONCLUSION), "{log:#?}");
    assert_eq!(log[4]["content"], json!(PLAN_FOLLOW_UP), "{log:#?}");
    assert_eq!(log[5]["content"], json!("noted"), "{log:#?}");

    // Each entry locates its turn by line and records what the turn did.
    let turns = turn_entries(&dir);
    assert_eq!(turns.len(), 2, "{turns:#?}");
    let (first, second) = (&turns[0], &turns[1]);
    assert_eq!(first["turn"], json!(1), "{first}");
    assert_eq!(
        first["log_offset"],
        json!({ "start_line": 1, "end_line": 4 }),
        "{first}"
    );
    assert_eq!(
        second["log_offset"],
        json!({ "start_line": 5, "end_line": 6 }),
        "{second}"
    );
    assert_eq!(first["digest"], json!(PLAN_DIGEST), "{first}");
    assert_eq!(first["has_user_instruction"], json!(true), "{first}");
    assert_eq!(first["has_tool_use"], json!(true), "{first}");
    assert_eq!(second["has_tool_use"], json!(false), "{second}");
    assert_eq!(first["content_identifiers"], json!([PLAN_PATH]), "{first}");
    assert_eq!(
        first["read_file_versions"],
        json!([{ "path": PLAN_PATH, "blob_id": PLAN_BLOB }]),
        "{first}"
    );
    assert_eq!(
        first["collapsed_view"],
        json!(format!(
            "[user] \"{PLAN_PROMPT}\"\n[assistant] read(\"{PLAN_PATH}\")\n→ \"The plan has two steps.\""
        )),
        "{first}"
    );
    for field in [
        "tokens_digest",
        "tokens_collapse_excerpt",
        "tokens_l0_processed",
    ] {
        assert!(
            first[field].as_u64().is_some_and(|tokens| tokens > 0),
            "{field}: {first}"
        );
    }
    // Turn 2 names the file turn 1 read: turn 1 gained a reference.
    assert_eq!(first["reference_count"], json!(1), "{first}");
    assert_eq!(second["reference_count"], json!(0), "{second}");
}

// ---------------------------------------------------------------------------
// A turn runs in the task routing settles (PRD §11.3.1)
// ---------------------------------------------------------------------------

const ROUTE_FIRST_PROMPT: &str = "the greenhouse vents open at nine";
const ROUTE_FIRST_DIGEST: &str = "The user said the greenhouse vents open at nine.";
const ROUTE_SECOND_PROMPT: &str = "and when do the greenhouse vents close?";
const ROUTE_SECOND_DIGEST: &str = "The user asked when the greenhouse vents close.";
const ROUTE_THIRD_PROMPT: &str = "book the van for the market on saturday";
const ROUTE_FOURTH_PROMPT: &str = "and load the crates the night before";
const ROUTE_THIRD_DIGEST: &str = "The user asked to book the van for the market.";

/// The events of type `ty` the home has written so far (`.runtime/events/jsonl`, the
/// production event log), in the order they were written.
fn home_events(home: &FixtureHome, ty: &str) -> Vec<Value> {
    let dir = home.home().join(".runtime/events/jsonl");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "jsonl"))
        .collect();
    files.sort();
    files
        .iter()
        .flat_map(|path| {
            std::fs::read_to_string(path)
                .unwrap_or_default()
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .collect::<Vec<_>>()
        })
        .filter(|event| event["event_type"] == json!(ty))
        .collect()
}

/// [`home_events`] once the home has written `n` of them.
async fn wait_home_events(home: &FixtureHome, ty: &str, n: usize) -> Vec<Value> {
    let deadline = Instant::now() + WAIT;
    loop {
        let events = home_events(home, ty);
        if events.len() >= n {
            return events;
        }
        assert!(
            Instant::now() < deadline,
            "{n} {ty} event(s) within {WAIT:?}: {events:#?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Whether `id` is a task id routing mints: `task-<YYYYMMDD>-<8 lowercase hex>`.
fn is_minted_task_id(id: &str) -> bool {
    let Some((day, tail)) = id
        .strip_prefix("task-")
        .and_then(|rest| rest.split_once('-'))
    else {
        return false;
    };
    day.len() == 8
        && day.bytes().all(|b| b.is_ascii_digit())
        && tail.len() == 8
        && tail.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The root agent's task directories, by name.
fn root_task_names(home: &FixtureHome) -> Vec<String> {
    let active = home.home().join(".agent/tasks/active");
    let mut names: Vec<String> = std::fs::read_dir(&active)
        .unwrap_or_else(|e| panic!("{active:?}: {e}"))
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// PRD §11.3.1 and §15.3.4 on the production composition. The root's first
/// routed turn starts a task: `task.created` names a minted id, the turn's assembly names
/// it, and the turn is logged under `.agent/tasks/active/<id>/`. A second turn as close to
/// that task's brief as can be joins it (`task.routed`): it carries the first turn whole in
/// its recent window and recalls nothing. From then on the peer embeds digests apart: a
/// third turn, far from every task, is judged a new topic, starts a task of its own and
/// recalls the first task's two turns under `# Related Turns` and its brief under
/// `# Related Task Briefs`. A fourth
/// turn, while the embedder refuses, cannot be routed: it runs in the agent's current task,
/// the task of its latest turn (the third's), as the index rows the post-processor wrote
/// name it, with no task event.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_turn_runs_in_the_task_routing_settles() {
    // A window the turns fit in whole.
    let home = memory_home(
        &[],
        &[(
            MAIN,
            entry(
                MAIN,
                MAIN_HOST,
                &[
                    "embedding-model: main-embed",
                    "model-context-windows: { main-chat: 1048576 }",
                ],
            ),
        )],
        &["provider: main"],
    );
    let peer = &Peer::new(&[
        (ROUTE_FIRST_PROMPT, ROUTE_FIRST_DIGEST),
        (ROUTE_SECOND_PROMPT, ROUTE_SECOND_DIGEST),
        (ROUTE_THIRD_PROMPT, ROUTE_THIRD_DIGEST),
    ]);
    let at = &home;
    let tasks = Arc::new(Mutex::new(None));
    let noted = tasks.clone();
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, ROUTE_FIRST_PROMPT).await;
        let context = client.context_with_turns(Agent::Root, 1).await;
        let created = wait_home_events(at, "task.created", 1).await;
        let task = created[0]["payload"]["task_id"]
            .as_str()
            .expect("a task id")
            .to_string();
        assert!(is_minted_task_id(&task), "{task}");
        assert_eq!(created[0]["task_id"], json!(task), "{created:#?}");
        assert_eq!(
            created[0]["payload"]["title"],
            json!(format!("Task {task}")),
            "{created:#?}"
        );
        // The event hangs below the turn's chain root, in the turn's trace.
        let assembled: Vec<Value> = home_events(at, "context.assembled")
            .into_iter()
            .filter(|event| event["task_id"] == json!(task))
            .collect();
        assert_eq!(assembled.len(), 1, "{assembled:#?}");
        assert_eq!(created[0]["parent_span_id"], assembled[0]["span_id"]);
        assert_eq!(created[0]["trace_id"], assembled[0]["trace_id"]);
        assert_eq!(
            context.pointer("/latest/task_id"),
            Some(&json!(task)),
            "{context}"
        );
        assert_eq!(
            context.pointer("/latest/routing/is_new_task"),
            Some(&json!(true)),
            "{context}"
        );
        assert_eq!(root_task_names(at), [task.clone()]);
        // The turn's model calls are the task's: neither the guest nor the message names
        // one, and the assembly settled it.
        let requests = wait_home_events(at, "llm.request", 1).await;
        assert!(
            requests.iter().any(|event| event["task_id"] == json!(task)),
            "{requests:#?}"
        );

        client.turn(ROOT_MAILBOX, ROUTE_SECOND_PROMPT).await;
        let context = client.context_with_turns(Agent::Root, 2).await;
        let routed = wait_home_events(at, "task.routed", 1).await;
        assert_eq!(routed[0]["payload"]["task_id"], json!(task), "{routed:#?}");
        let confidence = routed[0]["payload"]["confidence"]
            .as_f64()
            .expect("a confidence");
        assert!(confidence > 0.99, "{routed:#?}");
        assert_eq!(
            context.pointer("/latest/task_id"),
            Some(&json!(task)),
            "{context}"
        );
        assert_eq!(
            context.pointer("/latest/routing/is_new_task"),
            Some(&json!(false)),
            "{context}"
        );
        let second = peer.turn_prompt(ROUTE_SECOND_PROMPT);
        assert!(recalled_turns(&second).is_empty(), "{second}");
        let (_, recent) = second
            .split_once("# Recent Turns")
            .unwrap_or_else(|| panic!("the recent window: {second}"));
        assert!(
            recent.contains(ROUTE_FIRST_PROMPT),
            "the first turn, whole: {second}"
        );
        assert_eq!(root_task_names(at), [task.clone()], "one task");
        let log = std::fs::read_to_string(
            at.home()
                .join(".agent/tasks/active")
                .join(&task)
                .join("llm-turns.jsonl"),
        )
        .expect("the task's turn log");
        assert!(
            log.contains(ROUTE_FIRST_PROMPT) && log.contains(ROUTE_SECOND_PROMPT),
            "{log}"
        );

        peer.embed_digests_apart();
        client.turn(ROOT_MAILBOX, ROUTE_THIRD_PROMPT).await;
        let context = client.context_with_turns(Agent::Root, 3).await;
        let created = wait_home_events(at, "task.created", 2).await;
        let other = created[1]["payload"]["task_id"]
            .as_str()
            .expect("a task id")
            .to_string();
        assert!(is_minted_task_id(&other) && other != task, "{created:#?}");
        assert_eq!(
            home_events(at, "task.routed").len(),
            1,
            "no second routing into a task"
        );
        assert_eq!(
            context.pointer("/latest/task_id"),
            Some(&json!(other)),
            "{context}"
        );
        // No task matched it, and the light model judged it a new topic.
        assert_eq!(
            context.pointer("/latest/routing/method"),
            Some(&json!("llm")),
            "{context}"
        );
        let judged = peer.judgements();
        assert_eq!(judged.len(), 1, "{judged:#?}");
        assert!(
            contents(&judged[0].body).contains(&format!("New message: {ROUTE_THIRD_PROMPT}\n")),
            "{judged:#?}"
        );
        let third = peer.turn_prompt(ROUTE_THIRD_PROMPT);
        let recalled = recalled_turns(&third);
        assert_eq!(recalled.len(), 2, "the first task's two turns: {third}");
        assert!(recalled.iter().all(|turn| turn.contains(&task)), "{third}");
        let (_, briefs) = third
            .split_once("# Related Task Briefs\n")
            .unwrap_or_else(|| panic!("the related task briefs: {third}"));
        let briefs = briefs.split("\n# ").next().unwrap_or_default();
        assert!(
            briefs.contains(ROUTE_FIRST_DIGEST),
            "the first task's brief: {third}"
        );
        assert_eq!(
            context.pointer("/latest/history/l5_related_briefs"),
            Some(&json!(1)),
            "{context}"
        );
        let history = &context["latest"]["history"];
        assert_eq!(
            history["related_turns"].as_u64().unwrap_or(0)
                + history["related_turn_digests"].as_u64().unwrap_or(0),
            2,
            "{context}"
        );

        peer.refuse_embeddings();
        client.turn(ROOT_MAILBOX, ROUTE_FOURTH_PROMPT).await;
        let context = client.context_with_turns(Agent::Root, 4).await;
        assert_eq!(
            context.pointer("/latest/task_id"),
            Some(&json!(other)),
            "{context}"
        );
        assert_eq!(
            context.pointer("/latest/routing/method"),
            Some(&json!("current")),
            "{context}"
        );
        assert_eq!(
            context.pointer("/latest/routing/is_new_task"),
            Some(&json!(false)),
            "{context}"
        );
        assert_eq!(home_events(at, "task.created").len(), 2, "no new task");
        assert_eq!(home_events(at, "task.routed").len(), 1, "no routing");
        let log = std::fs::read_to_string(
            at.home()
                .join(".agent/tasks/active")
                .join(&other)
                .join("llm-turns.jsonl"),
        )
        .expect("the current task's turn log");
        assert!(log.contains(ROUTE_FOURTH_PROMPT), "{log}");
        *noted.lock().unwrap() = Some((task, other));
    })
    .await;

    let (task, other) = tasks.lock().unwrap().clone().expect("noted");
    let mut both = vec![task, other];
    both.sort();
    assert_eq!(root_task_names(&home), both);
}

const FOLLOW_WHY_PROMPT: &str = "why nine?";
const FOLLOW_WHY_DIGEST: &str = "The user asked why the vents open at nine.";
const FOLLOW_ROOF_PROMPT: &str = "check that the van has a roof rack for the crates";
const FOLLOW_ROOF_DIGEST: &str = "The user asked whether the van has a roof rack.";

/// PRD §11.3.1 step 3 on the production composition. Once the peer embeds digests apart, no
/// message matches a task's brief. A short follow-up then stays in the task of the agent's
/// latest turn, with no model call (`routing_method` `follow-up`, `task.routed` with a
/// confidence of 0), and its prompt carries the turn it follows. A longer message goes to the
/// light model, on the agent's own entry, with that turn: judged a new topic, it starts a task
/// of its own (`llm`); judged a follow-up, it stays in the task of the latest turn (`llm`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_follow_up_no_task_matches_stays_in_the_task_of_the_previous_turn() {
    let home = memory_home(
        &[],
        &[(
            MAIN,
            entry(
                MAIN,
                MAIN_HOST,
                &[
                    "embedding-model: main-embed",
                    "model-context-windows: { main-chat: 1048576 }",
                ],
            ),
        )],
        &["provider: main"],
    );
    let peer = &Peer::judging(
        &[
            (ROUTE_FIRST_PROMPT, ROUTE_FIRST_DIGEST),
            (FOLLOW_WHY_PROMPT, FOLLOW_WHY_DIGEST),
            (ROUTE_THIRD_PROMPT, ROUTE_THIRD_DIGEST),
            (FOLLOW_ROOF_PROMPT, FOLLOW_ROOF_DIGEST),
        ],
        &[FOLLOW_ROOF_PROMPT],
    );
    let at = &home;
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, ROUTE_FIRST_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        let created = wait_home_events(at, "task.created", 1).await;
        let first = created[0]["payload"]["task_id"]
            .as_str()
            .expect("a task id")
            .to_string();

        // A short follow-up matches no brief, and stays in the task of the latest turn.
        peer.embed_digests_apart();
        client.turn(ROOT_MAILBOX, FOLLOW_WHY_PROMPT).await;
        let context = client.context_with_turns(Agent::Root, 2).await;
        assert_eq!(
            context.pointer("/latest/task_id"),
            Some(&json!(first)),
            "{context}"
        );
        assert_eq!(
            context.pointer("/latest/routing/method"),
            Some(&json!("follow-up")),
            "{context}"
        );
        assert_eq!(
            context.pointer("/latest/routing/is_new_task"),
            Some(&json!(false)),
            "{context}"
        );
        let routed = wait_home_events(at, "task.routed", 1).await;
        assert_eq!(routed[0]["payload"]["task_id"], json!(first), "{routed:#?}");
        assert_eq!(
            routed[0]["payload"]["confidence"].as_f64(),
            Some(0.0),
            "{routed:#?}"
        );
        assert!(peer.judgements().is_empty(), "no model call");
        let why = peer.turn_prompt(FOLLOW_WHY_PROMPT);
        let (_, recent) = why
            .split_once("# Recent Turns")
            .unwrap_or_else(|| panic!("the recent window: {why}"));
        assert!(
            recent.contains(ROUTE_FIRST_PROMPT),
            "the turn it follows: {why}"
        );

        // A longer message the light model judges a new topic starts a task of its own.
        client.turn(ROOT_MAILBOX, ROUTE_THIRD_PROMPT).await;
        let context = client.context_with_turns(Agent::Root, 3).await;
        let created = wait_home_events(at, "task.created", 2).await;
        let van = created[1]["payload"]["task_id"]
            .as_str()
            .expect("a task id")
            .to_string();
        assert!(is_minted_task_id(&van) && van != first, "{created:#?}");
        assert_eq!(
            context.pointer("/latest/task_id"),
            Some(&json!(van)),
            "{context}"
        );
        assert_eq!(
            context.pointer("/latest/routing/method"),
            Some(&json!("llm")),
            "{context}"
        );
        assert_eq!(
            context.pointer("/latest/routing/is_new_task"),
            Some(&json!(true)),
            "{context}"
        );
        // It was judged, on the agent's own entry, by the latest turn: the short follow-up.
        let judged = peer.judgements();
        assert_eq!(judged.len(), 1, "{judged:#?}");
        assert_eq!(judged[0].host, MAIN_HOST);
        // The judgement leaves room for the reasoning a model spends before its one word:
        // measured on the managed model, up to 56 tokens with the word.
        let budget = judged[0].body["max_tokens"].as_u64().unwrap_or(0);
        assert!(budget >= 2 * 56, "max_tokens {budget}");
        let asked = contents(&judged[0].body);
        let request = asked
            .lines()
            .find(|line| line.starts_with("Request: "))
            .unwrap_or_else(|| panic!("the latest turn's request: {asked}"));
        assert!(request.contains(FOLLOW_WHY_PROMPT), "{asked}");
        assert!(
            asked.contains(&format!("New message: {ROUTE_THIRD_PROMPT}\n")),
            "{asked}"
        );

        // A longer message the light model judges a follow-up stays in the latest turn's task.
        client.turn(ROOT_MAILBOX, FOLLOW_ROOF_PROMPT).await;
        let context = client.context_with_turns(Agent::Root, 4).await;
        assert_eq!(
            context.pointer("/latest/task_id"),
            Some(&json!(van)),
            "{context}"
        );
        assert_eq!(
            context.pointer("/latest/routing/method"),
            Some(&json!("llm")),
            "{context}"
        );
        assert_eq!(
            context.pointer("/latest/routing/is_new_task"),
            Some(&json!(false)),
            "{context}"
        );
        let routed = wait_home_events(at, "task.routed", 2).await;
        assert_eq!(routed[1]["payload"]["task_id"], json!(van), "{routed:#?}");
        let judged = peer.judgements();
        assert_eq!(judged.len(), 2, "{judged:#?}");
        let asked = contents(&judged[1].body);
        let request = asked
            .lines()
            .find(|line| line.starts_with("Request: "))
            .unwrap_or_else(|| panic!("the latest turn's request: {asked}"));
        assert!(request.contains(ROUTE_THIRD_PROMPT), "{asked}");
        let roof = peer.turn_prompt(FOLLOW_ROOF_PROMPT);
        let (_, recent) = roof
            .split_once("# Recent Turns")
            .unwrap_or_else(|| panic!("the recent window: {roof}"));
        assert!(
            recent.contains(ROUTE_THIRD_PROMPT),
            "the turn it follows: {roof}"
        );
        assert_eq!(home_events(at, "task.created").len(), 2, "no third task");
    })
    .await;

    assert_eq!(root_task_names(&home).len(), 2);
}

// ---------------------------------------------------------------------------
// The last turns are carried whole until a file they read changes
// ---------------------------------------------------------------------------

const STEPS_PROMPT: &str = "how many steps does the plan have?";
const STEPS_DIGEST: &str = "The user asked how many steps the plan has.";
const LABEL_PROMPT: &str = "who labels the trays?";
const LABEL_DIGEST: &str = "The user asked who labels the trays.";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_turns_are_carried_whole_until_a_file_they_read_changes() {
    // A window the turns fit in whole (an undeclared `main-chat` gets the 8_192 fallback,
    // whose budget loads digests only).
    let home = memory_home(
        &[],
        &[(
            MAIN,
            entry(
                MAIN,
                MAIN_HOST,
                &["model-context-windows: { main-chat: 1048576 }"],
            ),
        )],
        &["provider: main"],
    );
    let plan = home.home().join(PLAN_PATH);
    std::fs::create_dir_all(plan.parent().expect("a parent")).expect("the notes directory");
    std::fs::write(&plan, PLAN_TEXT).expect("the plan");
    let peer = &Peer::with_reads(
        &[
            (PLAN_PROMPT, PLAN_DIGEST),
            (STEPS_PROMPT, STEPS_DIGEST),
            (LABEL_PROMPT, LABEL_DIGEST),
        ],
        &[(PLAN_PROMPT, PLAN_PATH, PLAN_CONCLUSION)],
    );
    let plan_path = plan.clone();
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, PLAN_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;

        // The next turn carries turn 1 whole: the prompt, the read and its result, the reply.
        client.turn(ROOT_MAILBOX, STEPS_PROMPT).await;
        let latest = latest_assembly(&client, 2).await;
        let second = peer.turn_prompt(STEPS_PROMPT);
        let recent = second
            .split_once("# Recent Turns")
            .map(|(_, rest)| rest)
            .unwrap_or_else(|| panic!("no recent turns: {second}"));
        assert!(recent.contains("## Turn 1 · "), "{recent}");
        assert!(recent.contains(&format!("user: {PLAN_PROMPT}")), "{recent}");
        assert!(
            recent.contains(&format!("assistant → read({{\"path\":\"{PLAN_PATH}\"}})")),
            "{recent}"
        );
        assert!(
            recent.contains("water the seedlings"),
            "the result: {recent}"
        );
        assert!(
            recent.contains(&format!("assistant: {PLAN_CONCLUSION}")),
            "{recent}"
        );
        assert!(
            second.find("# Recent Turns") < second.find(STEPS_PROMPT),
            "the history comes before the prompt"
        );
        assert_eq!(latest["history"]["recent_turns"], json!(1), "{latest}");
        assert_eq!(
            latest["history"]["recent_turn_digests"],
            json!(0),
            "{latest}"
        );

        // The plan changes: turn 1 read a version that is gone, so it is carried as its
        // digest; turn 2 read nothing and is carried whole.
        std::fs::write(&plan_path, "Step one: repot the seedlings.\n").expect("edit the plan");
        client.turn(ROOT_MAILBOX, LABEL_PROMPT).await;
        let latest = latest_assembly(&client, 3).await;
        let third = peer.turn_prompt(LABEL_PROMPT);
        let recent = third
            .split_once("# Recent Turns")
            .map(|(_, rest)| rest)
            .unwrap_or_else(|| panic!("no recent turns: {third}"));
        assert!(
            !recent.contains("## Turn 1 · "),
            "turn 1 is stale: {recent}"
        );
        assert!(!third.contains("water the seedlings"), "{third}");
        assert!(recent.contains("## Turn 2 · "), "{recent}");
        assert!(
            recent.contains(&format!("user: {STEPS_PROMPT}")),
            "{recent}"
        );
        let digests = third
            .split_once("# Recent Turn Digests")
            .map(|(_, rest)| rest)
            .unwrap_or_else(|| panic!("no digests: {third}"));
        assert!(digests.contains(PLAN_DIGEST), "{digests}");
        assert_eq!(latest["history"]["recent_turns"], json!(1), "{latest}");
        assert_eq!(
            latest["history"]["recent_turn_digests"],
            json!(1),
            "{latest}"
        );
    })
    .await;
}

// ---------------------------------------------------------------------------
// S6: a turn's later requests carry its reads L0-processed and fit the window
// ---------------------------------------------------------------------------

/// How NEAR AI refuses an input past the model's window (witnessed 2026-11-21 on its vLLM
/// stack): a 400 `invalid_request_error` with no code, the overflow said in the message.
const NEAR_TOO_LONG: &str = r#"{"error":{"message":"This model's maximum context length is 32768 tokens. However, your prompt contains at least 32769 input tokens, which exceeds this limit even without any output tokens. Please reduce the length of the input prompt. (parameter=input_tokens, value=32769)","type":"invalid_request_error","param":null,"code":null}}"#;
const TWICE_PROMPT: &str = "read the greenhouse plan twice to be sure";
const TWICE_DIGEST: &str = "The user asked to read the plan twice.";
const TWICE_CONCLUSION: &str = "Both reads agree. Watering comes first.";

/// The contents of the tool results of a chat body, in order.
fn tool_results(body: &Value) -> Vec<String> {
    messages_of(body)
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
}

/// MODULE-010 S6 — within a turn, a file read again reaches the model once: the next request
/// carries the older result as superseded (PRD §11.3.3 L0), while the turn log keeps both as
/// they were; a request the provider refuses as too long is sent once more without the
/// history, and the turn completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tool_loop_sends_collapsed_reads_and_survives_one_overflow() {
    // A window the first turn fits in whole, so the second turn's seed carries it.
    let home = memory_home(
        &[],
        &[(
            MAIN,
            entry(
                MAIN,
                MAIN_HOST,
                &["model-context-windows: { main-chat: 1048576 }"],
            ),
        )],
        &["provider: main"],
    );
    let plan = home.home().join(PLAN_PATH);
    std::fs::create_dir_all(plan.parent().expect("a parent")).expect("the notes directory");
    std::fs::write(&plan, PLAN_TEXT).expect("the plan");
    let peer = &Peer::with_read_loops(
        &[(PLAN_PROMPT, PLAN_DIGEST), (TWICE_PROMPT, TWICE_DIGEST)],
        &[(PLAN_PROMPT, PLAN_PATH, PLAN_CONCLUSION)],
        &[(TWICE_PROMPT, &[PLAN_PATH, PLAN_PATH], TWICE_CONCLUSION)],
        &[TWICE_PROMPT],
    );
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, PLAN_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        client.turn(ROOT_MAILBOX, TWICE_PROMPT).await;
        client.context_with_turns(Agent::Root, 2).await;
    })
    .await;

    let requests: Vec<Value> = peer
        .chats()
        .into_iter()
        .filter(|sent| !is_extraction(&sent.body) && last_user(&sent.body).contains(TWICE_PROMPT))
        .map(|sent| sent.body)
        .collect();
    // The read, the read again, the request refused as too long, and its retry.
    assert_eq!(requests.len(), 4, "{requests:#?}");
    assert!(tool_results(&requests[0]).is_empty());
    let second = tool_results(&requests[1]);
    assert!(
        second.len() == 1 && second[0].contains("water the seedlings"),
        "{second:?}"
    );
    // The second read supersedes the first: the plan reaches the model once.
    let refused = tool_results(&requests[2]);
    assert_eq!(
        refused,
        vec![
            format!("[superseded: a later read of {PLAN_PATH} replaces this result]"),
            second[0].clone()
        ]
    );
    assert!(
        contents(&requests[2]).contains("# Recent Turns"),
        "the refused request carried the history"
    );
    // The retry is the same turn, without the history.
    assert!(
        !contents(&requests[3]).contains("# Recent Turns"),
        "{}",
        contents(&requests[3])
    );
    assert_eq!(tool_results(&requests[3]), refused);

    // The turn completed: its log keeps both reads whole, marks the older one, and ends with
    // the conclusion.
    let log = turn_log(&root_task_dir(&home));
    let turn: Vec<&Value> = log.iter().filter(|line| line["turn"] == json!(2)).collect();
    let reads: Vec<&&Value> = turn
        .iter()
        .filter(|line| line["role"] == json!("tool"))
        .collect();
    assert_eq!(reads.len(), 2, "{turn:#?}");
    for line in &reads {
        assert!(
            line["content"]
                .as_str()
                .is_some_and(|content| content.contains("water the seedlings")),
            "{line}"
        );
    }
    assert_eq!(reads[0]["l0"]["action"], json!("superseded"), "{turn:#?}");
    assert_eq!(
        turn.last().expect("a line")["content"],
        json!(TWICE_CONCLUSION),
        "{turn:#?}"
    );
}

// ---------------------------------------------------------------------------
// D4: a deleted agent's task history is archived to its parent
// ---------------------------------------------------------------------------

/// The one directory in `dir`.
fn only_dir(dir: &Path) -> PathBuf {
    let dirs: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{dir:?}: {e}"))
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.is_dir())
        .collect();
    assert_eq!(dirs.len(), 1, "one directory in {dir:?}: {dirs:?}");
    dirs[0].clone()
}

/// MODULE-010 D4 (owner decision 2026-11-17) — on the production terminate path, a deleted
/// Child hands its task history to its parent. The helper's turn is logged in its own
/// `.agent/tasks/active/<task>/`. After the delete, that log is in the root's
/// `.agent/tasks/archived-agents/<the helper's id>/active/<task>/`, whole, and the helper's directory
/// holds no history.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_childs_task_history_is_archived_to_its_parent() {
    let home = memory_home(
        &["messaging"],
        &[(
            MAIN,
            entry(
                MAIN,
                MAIN_HOST,
                &["embedding-model: main-embed", "private-inference: true"],
            ),
        )],
        &["provider: main"],
    );
    let peer = &Peer::new(&[(HELPER_FIRST_PROMPT, HELPER_FIRST_DIGEST)]);
    serve(&home, peer, |client| async move {
        client
            .create_unpinned_child(HELPER, &["fs", "llm", "memory"])
            .await;
    })
    .await;
    give_child_the_default_driver(&home, HELPER);
    let helper_tasks = home.home().join(HELPER).join(".agent/tasks");

    let noted = Arc::new(Mutex::new(None));
    let note = noted.clone();
    let tasks = helper_tasks.clone();
    serve(&home, peer, |client| async move {
        client.child_turn(HELPER_MAILBOX, HELPER_FIRST_PROMPT).await;
        client.context_with_turns(Agent::Child(HELPER), 1).await;
        let helper_id = client
            .listed_id(Agent::Child(HELPER))
            .await
            .expect("the helper");
        // Before the delete: the helper's turn is logged in its own task directory.
        let task = only_dir(&tasks.join("active"));
        let log =
            std::fs::read_to_string(task.join("llm-turns.jsonl")).expect("the helper's turn log");
        assert!(log.contains(HELPER_FIRST_PROMPT), "{log}");
        // A task where an older release kept it, put there after the helper's wiring moved what
        // it found: the delete's archiver moves it over before it archives the history.
        let older = tasks
            .parent()
            .expect("the helper's .agent")
            .join("memory/tasks/task-older");
        std::fs::create_dir_all(&older).expect("the older task");
        std::fs::write(older.join("llm-turns.jsonl"), OLDER_TASK_LOG).expect("its turn log");

        client.delete_child(HELPER).await;
        assert_eq!(client.listed_id(Agent::Child(HELPER)).await, None);
        let task = task
            .file_name()
            .expect("a task directory name")
            .to_os_string();
        *note.lock().unwrap() = Some((helper_id, task, log));
    })
    .await;

    let (helper_id, task, log) = noted.lock().unwrap().clone().expect("noted");
    let archived = home.home().join(".agent/tasks/archived-agents");
    assert_eq!(
        only_dir(&archived).file_name(),
        Some(std::ffi::OsStr::new(&helper_id)),
        "the history is archived under the helper's id"
    );
    let kept = std::fs::read_to_string(
        archived
            .join(&helper_id)
            .join("active")
            .join(&task)
            .join("llm-turns.jsonl"),
    )
    .expect("the archived turn log");
    assert_eq!(kept, log, "the turn log is archived whole");
    let older = std::fs::read_to_string(
        archived
            .join(&helper_id)
            .join("active/task-older/llm-turns.jsonl"),
    )
    .expect("the older release's task, archived");
    assert_eq!(older, OLDER_TASK_LOG);
    assert!(
        !helper_tasks.exists(),
        "the helper's directory holds no history after the delete"
    );
    assert!(
        !helper_tasks
            .parent()
            .expect("the helper's .agent")
            .join("memory/tasks")
            .exists(),
        "nor where an older release kept it"
    );
}

/// The turn log of the task an older release left in the helper's `.agent/memory/tasks/`.
const OLDER_TASK_LOG: &str = "{\"turn\":1}\n";

/// MODULE-010 D4 — a Child whose history could not be archived keeps it. The root's
/// `.agent/tasks/archived-agents` is a file, so the archive fails; after the delete the
/// helper's turn log is still in its own `.agent/tasks/active/<task>/`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_childs_history_stays_when_its_archive_fails() {
    let home = memory_home(
        &["messaging"],
        &[(
            MAIN,
            entry(
                MAIN,
                MAIN_HOST,
                &["embedding-model: main-embed", "private-inference: true"],
            ),
        )],
        &["provider: main"],
    );
    let peer = &Peer::new(&[(HELPER_FIRST_PROMPT, HELPER_FIRST_DIGEST)]);
    serve(&home, peer, |client| async move {
        client
            .create_unpinned_child(HELPER, &["fs", "llm", "memory"])
            .await;
    })
    .await;
    give_child_the_default_driver(&home, HELPER);
    let helper_tasks = home.home().join(HELPER).join(".agent/tasks");
    let blocked = home.home().join(".agent/tasks/archived-agents");

    let tasks = helper_tasks.clone();
    let block = blocked.clone();
    serve(&home, peer, |client| async move {
        client.child_turn(HELPER_MAILBOX, HELPER_FIRST_PROMPT).await;
        client.context_with_turns(Agent::Child(HELPER), 1).await;
        let task = only_dir(&tasks.join("active"));
        let log =
            std::fs::read_to_string(task.join("llm-turns.jsonl")).expect("the helper's turn log");
        assert!(log.contains(HELPER_FIRST_PROMPT), "{log}");
        std::fs::create_dir_all(block.parent().expect("the root's tasks")).unwrap();
        std::fs::write(&block, b"not a directory").unwrap();

        client.delete_child(HELPER).await;
        assert_eq!(client.listed_id(Agent::Child(HELPER)).await, None);
    })
    .await;

    assert!(blocked.is_file(), "nothing was archived");
    let task = only_dir(&helper_tasks.join("active"));
    let log =
        std::fs::read_to_string(task.join("llm-turns.jsonl")).expect("the helper's turn log stays");
    assert!(log.contains(HELPER_FIRST_PROMPT), "{log}");
}

// ---------------------------------------------------------------------------
// What a turn adds to knowledge is classed and traced to it
// ---------------------------------------------------------------------------

const JUDGED_PROMPT: &str = "from now on, write the weekly report in YAML";
const JUDGED_DIGEST: &str = "The user asked for the weekly report in YAML.";
const JUDGED_FACT: &str = "The weekly report goes to the planning group every Friday.";
const JUDGED_FINDING: &str = "The current report draft has three sections.";
const JUDGED_PREFERENCE: &str = "The user wants reports written in YAML.";
const JUDGED_DECISION: &str = "Weekly reports are written in YAML.";
const REMEMBERED: &str = "The planning group meets in room 4.";

/// PRD §11.1.2, §11.2.1, §11.4 step 6: the turn-end extraction judges the turn and classes
/// what it brought. A fact and a preference become knowledge entries traced to the turn
/// (its task and its turn), a finding and a decision go to the task's summary, and the
/// turn's index entry carries the judgement. What the turn wrote with `remember()` is
/// traced to the turn too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_turn_adds_to_knowledge_is_classed_and_traced_to_it() {
    // An embedding model, so that routing settles the turn into a task of its own: a turn in
    // the agent's default partition has no task to trace its entries to.
    let home = memory_home(
        &[],
        &[(
            MAIN,
            entry(MAIN, MAIN_HOST, &["embedding-model: main-embed"]),
        )],
        &["provider: main"],
    );
    let peer = &Peer::judged(
        &[(JUDGED_PROMPT, JUDGED_DIGEST)],
        &[(
            JUDGED_PROMPT,
            json!({
                "importance": "critical",
                "has_user_correction": true,
                "has_decision": true,
                "key_decisions": [JUDGED_DECISION],
                "knowledge": [
                    { "content": JUDGED_FACT, "class": "cross_task" },
                    { "content": JUDGED_FINDING, "class": "task_specific" },
                    { "content": JUDGED_PREFERENCE, "class": "preference" },
                ],
            }),
        )],
        &[(JUDGED_PROMPT, REMEMBERED)],
    );
    let root = Arc::new(Mutex::new(None));
    let noted = root.clone();
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, JUDGED_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        *noted.lock().unwrap() = client.listed_id(Agent::Root).await;
    })
    .await;
    let root_id = root.lock().unwrap().clone().expect("the root's id");

    // The turn's index entry and its task's summary.
    let dir = root_task_dir(&home);
    let task = dir
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the task's id")
        .to_string();
    assert!(is_minted_task_id(&task), "the turn ran in a task: {task}");
    let entries = turn_entries(&dir);
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["importance"], json!("critical"));
    assert_eq!(entries[0]["has_user_correction"], json!(true));
    assert_eq!(entries[0]["has_decision"], json!(true));
    let summary: Value = serde_yml::from_str(
        &std::fs::read_to_string(dir.join("summary.yaml")).expect("the summary"),
    )
    .expect("the summary parses");
    assert_eq!(
        summary["key_decisions"],
        json!([{ "turn": 1, "content": JUDGED_DECISION }])
    );
    assert_eq!(
        summary["findings"],
        json!([{ "content": JUDGED_FINDING, "confidence": "medium", "turn": 1 }])
    );

    // The knowledge, as it is on disk.
    let store = cap_memory::MemoryStore::open(
        home.home().join(".agent/memory"),
        cap_memory::DEFAULT_MAX_ACTIVE_PER_AGENT,
    )
    .expect("the home's knowledge");
    let held = store.list(&root_id);
    let find = |content: &str| {
        held.iter()
            .find(|entry| entry.content == content)
            .unwrap_or_else(|| panic!("{content:?} is not held: {held:?}"))
            .clone()
    };
    let traced = vec![cap_memory::MemorySource::TaskTurn {
        task_id: task.clone(),
        turn: 1,
    }];
    let fact = find(JUDGED_FACT);
    assert_eq!(fact.entry_type, cap_memory::MemoryType::Fact);
    assert_eq!(fact.task_origin.as_deref(), Some(task.as_str()));
    assert_eq!(fact.sources, traced);
    let preference = find(JUDGED_PREFERENCE);
    assert_eq!(
        preference.entry_type,
        cap_memory::MemoryType::UserPreference
    );
    assert_eq!(preference.sources, traced);
    let remembered = find(REMEMBERED);
    assert_eq!(remembered.task_origin.as_deref(), Some(task.as_str()));
    assert_eq!(
        remembered.sources, traced,
        "remember() wrote it during the turn"
    );
    assert!(
        held.iter().all(|entry| entry.content != JUDGED_FINDING),
        "a finding is no knowledge entry: {held:?}"
    );
}

const RECONCILE_TURNS: [(&str, &str); 5] = [
    (
        "note the plot plan for the season",
        "The user described the plot plan.",
    ),
    (
        "say the plot plan again",
        "The user repeated the plot plan.",
    ),
    ("the plot plan changed", "The user changed the plot plan."),
    ("add to the plot plan", "The user added to the plot plan."),
    (
        "one more thing about the plot",
        "The user mentioned the plot again.",
    ),
];
const BUDGET_FACT: &str = "The garden budget is 4200 euros.";
const BUDGET_AGAIN: &str = "The budget for the garden is 4200 euros.";
const BUDGET_CHANGED: &str = "The garden budget is now 5000 euros.";
const BUDGET_MORE: &str = "The garden budget also covers the tools.";
const BUDGET_MERGED: &str = "The garden budget is 5000 euros and covers the tools.";
const FENCE_FILE: &str = "notes/fence.md";
const FENCE_FACT: &str = "The fence is painted green.";
const PLOT_PREFERENCE: &str = "The user wants plot plans as tables.";
/// The vector of every text about the budget: apart from [`DIGEST_VECTOR`] (and from
/// [`FENCE_VECTOR`]), so no file holds a budget fact and routing never sees one.
const BUDGET_VECTOR: [f32; 2] = [0.8, -0.6];
/// The vector of every text about the fence: the fence note's and the fence fact's.
const FENCE_VECTOR: [f32; 2] = [-0.6, -0.8];

/// PRD §11.4 steps 4–5 and §11.5 through the production builder: a new fact the agent holds
/// already in other words is judged a duplicate and skipped, one that contradicts a stored
/// fact supersedes it, one that adds to a stored fact supersedes it with the merged text (and
/// the sources of both), a fact a workspace file holds is not stored, and a preference or a
/// fact in the same words as a stored one is skipped without a model call. Each judgement
/// names the stored fact and the new one, and Step 8 stores a new fact's row with the vector
/// Step 4 asked for, without asking again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_turn_end_skips_supersedes_and_merges_what_its_facts_repeat() {
    let home = memory_home(
        &[],
        &[(
            MAIN,
            entry(MAIN, MAIN_HOST, &["embedding-model: main-embed"]),
        )],
        &["provider: main"],
    );
    let note = home.home().join(FENCE_FILE);
    std::fs::create_dir_all(note.parent().expect("a directory")).expect("notes");
    std::fs::write(&note, format!("{FENCE_FACT}\n")).expect("the note");
    let fact = |content: &str| json!({ "content": content, "class": "cross_task" });
    let preference = json!({ "content": PLOT_PREFERENCE, "class": "preference" });
    let peer = &Peer::reconciling(
        &RECONCILE_TURNS,
        &[
            (
                RECONCILE_TURNS[0].0,
                json!({ "knowledge": [fact(BUDGET_FACT), preference.clone()] }),
            ),
            (
                RECONCILE_TURNS[1].0,
                json!({ "knowledge": [fact(BUDGET_AGAIN)] }),
            ),
            (
                RECONCILE_TURNS[2].0,
                json!({ "knowledge": [fact(BUDGET_CHANGED)] }),
            ),
            (
                RECONCILE_TURNS[3].0,
                json!({ "knowledge": [fact(BUDGET_MORE)] }),
            ),
            (
                RECONCILE_TURNS[4].0,
                json!({ "knowledge": [fact(FENCE_FACT), preference, fact(BUDGET_MERGED)] }),
            ),
        ],
        &[("budget", BUDGET_VECTOR), ("painted green", FENCE_VECTOR)],
        &[
            (BUDGET_AGAIN, json!({ "relation": "duplicate" })),
            (BUDGET_CHANGED, json!({ "relation": "contradiction" })),
            (
                BUDGET_MORE,
                json!({ "relation": "supplement", "merged": BUDGET_MERGED }),
            ),
        ],
    );
    let root = Arc::new(Mutex::new(None));
    let noted = root.clone();
    serve(&home, peer, |client| async move {
        for (turn, (prompt, _)) in (1u64..).zip(RECONCILE_TURNS.iter()) {
            client.turn(ROOT_MAILBOX, prompt).await;
            client.context_with_turns(Agent::Root, turn).await;
        }
        *noted.lock().unwrap() = client.listed_id(Agent::Root).await;
    })
    .await;
    let root_id = root.lock().unwrap().clone().expect("the root's id");
    let task = root_task_dir(&home)
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the task's id")
        .to_string();

    // One judgement per turn end that found a stored fact like a new one: turns 2–4.
    let asked: Vec<String> = peer
        .reconciles()
        .iter()
        .map(|sent| last_user(&sent.body))
        .collect();
    let pairs = [
        (BUDGET_FACT, BUDGET_AGAIN),
        (BUDGET_FACT, BUDGET_CHANGED),
        (BUDGET_CHANGED, BUDGET_MORE),
    ];
    assert_eq!(asked.len(), pairs.len(), "{asked:#?}");
    for (prompt, (existing, new)) in asked.iter().zip(pairs) {
        assert_eq!(
            asked_pairs(prompt),
            vec![(existing.to_string(), new.to_string())],
            "{prompt}"
        );
    }

    // The knowledge, as it is on disk.
    let store = cap_memory::MemoryStore::open(
        home.home().join(".agent/memory"),
        cap_memory::DEFAULT_MAX_ACTIVE_PER_AGENT,
    )
    .expect("the home's knowledge");
    let held = store.list(&root_id);
    let with = |content: &str| -> Vec<cap_memory::MemoryEntry> {
        held.iter()
            .filter(|entry| entry.content == content)
            .cloned()
            .collect()
    };
    let one = |content: &str| {
        let found = with(content);
        assert_eq!(found.len(), 1, "one entry says {content:?}: {held:#?}");
        found[0].clone()
    };
    for never in [BUDGET_AGAIN, BUDGET_MORE, FENCE_FACT] {
        assert!(with(never).is_empty(), "{never:?} is not stored: {held:#?}");
    }
    let first = one(BUDGET_FACT);
    let changed = one(BUDGET_CHANGED);
    let merged = one(BUDGET_MERGED);
    assert_eq!(first.status, cap_memory::MemoryStatus::Superseded);
    assert_eq!(
        first.supersession_reason,
        Some(cap_memory::SupersessionReason::Contradiction)
    );
    assert_eq!(first.superseded_by.as_deref(), Some(changed.id.as_str()));
    assert_eq!(changed.status, cap_memory::MemoryStatus::Superseded);
    assert_eq!(
        changed.supersession_reason,
        Some(cap_memory::SupersessionReason::Merge)
    );
    assert_eq!(changed.superseded_by.as_deref(), Some(merged.id.as_str()));
    assert_eq!(merged.status, cap_memory::MemoryStatus::Active);
    let turn = |turn: u32| cap_memory::MemorySource::TaskTurn {
        task_id: task.clone(),
        turn,
    };
    assert_eq!(merged.sources, vec![turn(3), turn(4)], "{merged:?}");
    assert_eq!(merged.task_origin.as_deref(), Some(task.as_str()));
    let active_facts: Vec<&cap_memory::MemoryEntry> = held
        .iter()
        .filter(|entry| entry.is_active && entry.entry_type == cap_memory::MemoryType::Fact)
        .collect();
    assert_eq!(active_facts.len(), 1, "{active_facts:#?}");
    let preference = one(PLOT_PREFERENCE);
    assert_eq!(
        preference.entry_type,
        cap_memory::MemoryType::UserPreference
    );

    // Step 8 stored each new fact's row with the vector Step 4 asked for.
    let asked_for = |text: &str| {
        peer.embeddings()
            .iter()
            .filter(|sent| text_of(&sent.body, "input").contains(text))
            .count()
    };
    assert_eq!(asked_for(BUDGET_FACT), 1, "turn 1's fact was embedded once");
    assert_eq!(
        asked_for(BUDGET_CHANGED),
        1,
        "turn 3's fact was embedded once"
    );
    assert_eq!(
        asked_for(FENCE_FACT),
        2,
        "the note's row, and turn 5's fact"
    );
}

const PREFERRING_PROMPT: &str = "use tables when you compare things";
const PREFERRING_DIGEST: &str = "The user asked for tables in comparisons.";
const LATER_PROMPT: &str = "compare the two seed suppliers";
const LATER_DIGEST: &str = "The user asked to compare seed suppliers.";
const RESTARTED_PROMPT: &str = "compare the two watering plans";
const RESTARTED_DIGEST: &str = "The user asked to compare watering plans.";
const TABLE_PREFERENCE: &str = "The user wants comparisons written as tables.";

/// PRD §11.3.2 ⑧ through the production builder: a preference a turn end learnt is in the
/// next turn's system prompt — read at that assembly, so without a restart — under its own
/// header; after a restart it is still there, and not among ⑨'s knowledge topics.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_learnt_preference_is_in_the_next_turns_system_prompt() {
    let home = memory_home(
        &[],
        &[(MAIN, entry(MAIN, MAIN_HOST, &[]))],
        &["provider: main"],
    );
    let peer = &Peer::judged(
        &[
            (PREFERRING_PROMPT, PREFERRING_DIGEST),
            (LATER_PROMPT, LATER_DIGEST),
            (RESTARTED_PROMPT, RESTARTED_DIGEST),
        ],
        &[(
            PREFERRING_PROMPT,
            json!({ "knowledge": [{ "content": TABLE_PREFERENCE, "class": "preference" }] }),
        )],
        &[],
    );
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, PREFERRING_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        client.turn(ROOT_MAILBOX, LATER_PROMPT).await;
        client.context_with_turns(Agent::Root, 2).await;
    })
    .await;
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, RESTARTED_PROMPT).await;
        client.context_with_turns(Agent::Root, 3).await;
    })
    .await;

    let first = peer.turn_prompt(PREFERRING_PROMPT);
    assert!(
        !first.contains("# User Preferences"),
        "nothing learnt yet: {first}"
    );
    for prompt in [LATER_PROMPT, RESTARTED_PROMPT] {
        let sent = peer.turn_prompt(prompt);
        let section = sent
            .split("# User Preferences\n")
            .nth(1)
            .unwrap_or_else(|| panic!("⑧ is in the turn of {prompt:?}: {sent}"));
        assert!(
            section.contains(&format!("- {TABLE_PREFERENCE}\n")),
            "{section}"
        );
        assert!(
            !sent.contains(&format!(": {TABLE_PREFERENCE}")),
            "not a ⑨ topic as well: {sent}"
        );
    }
}

// ---------------------------------------------------------------------------
// L3: an epoch of every twenty turns of a task
// ---------------------------------------------------------------------------

/// What the scripted epoch says of the harvest task's first twenty turns.
const HARVEST_EPOCH: &str =
    "The user logged twenty harvest entries; the crate count rose from 4 to 31.";

/// Turn `n` of the harvest task, `(prompt, digest)`: no prompt holds another.
fn harvest_turn(n: u32) -> (&'static str, &'static str) {
    let prompt = format!("harvest log entry {n:02}: crates counted");
    let digest = format!("The user logged harvest entry {n:02}.");
    (
        Box::leak(prompt.into_boxed_str()),
        Box::leak(digest.into_boxed_str()),
    )
}

/// The task's turn index, parsed.
fn turn_index_of(dir: &Path) -> Value {
    let yaml = std::fs::read_to_string(dir.join("turn-index.yaml")).expect("the turn index");
    serde_yml::from_str(&yaml).expect("the turn index parses")
}

/// The text of `prompt`'s section under `heading`, up to the next top-level heading.
fn section_text<'a>(prompt: &'a str, heading: &str) -> Option<&'a str> {
    let (_, rest) = prompt.split_once(heading)?;
    Some(rest.split_once("\n# ").map_or(rest, |(section, _)| section))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tasks_twentieth_turn_makes_an_epoch_that_later_prompts_load() {
    let turns: Vec<(&'static str, &'static str)> = (1..=22).map(harvest_turn).collect();
    let home = &memory_home(
        &[],
        &[(
            MAIN,
            entry(
                MAIN,
                MAIN_HOST,
                &["model-context-windows: { main-chat: 1048576 }"],
            ),
        )],
        &["provider: main"],
    );
    let peer = &Peer::epochs(
        &turns,
        &[],
        Some(json!({
            "summary": HARVEST_EPOCH,
            "key_turns": [3, 17, 99],
            "recurring_patterns": [{ "pattern": "count, then log", "occurrences": [2, 9] }]
        })),
    );
    let turns = &turns;
    serve(home, peer, |client| async move {
        for (prompt, _) in &turns[..19] {
            client.turn(ROOT_MAILBOX, prompt).await;
        }
        let dir = root_task_dir(home);
        assert!(
            peer.epoch_asks().is_empty(),
            "no epoch before the twentieth turn"
        );
        assert!(turn_index_of(&dir)["epochs"]
            .as_array()
            .is_none_or(Vec::is_empty));

        // The twentieth turn: one request, made as the agent on its own entry, that carries
        // the twenty turns.
        client.turn(ROOT_MAILBOX, turns[19].0).await;
        let asks = peer.epoch_asks();
        assert_eq!(asks.len(), 1, "one epoch request at the twentieth turn");
        assert_eq!(asks[0].host, MAIN_HOST);
        let asked = contents(&asks[0].body);
        for (_, digest) in &turns[..20] {
            assert!(asked.contains(digest), "{digest:?} in {asked}");
        }
        assert!(!asked.contains(turns[20].1), "{asked}");
        let index = turn_index_of(&dir);
        let epochs = index["epochs"].as_array().expect("the epochs");
        assert_eq!(epochs.len(), 1, "{index}");
        assert_eq!(epochs[0]["id"], json!("epoch-001"));
        assert_eq!(epochs[0]["turns"], json!([1, 20]));
        assert_eq!(epochs[0]["summary"], json!(HARVEST_EPOCH));
        assert_eq!(
            epochs[0]["key_turns"],
            json!([3, 17]),
            "a turn it was not asked about is dropped"
        );
        assert_eq!(
            epochs[0]["recurring_patterns"][0]["occurrences"],
            json!([2, 9])
        );
        assert_eq!(index["_meta"]["last_epoch_turn"], json!(20), "{index}");
        assert!(
            index["_meta"]["last_epoch_at"]
                .as_str()
                .is_some_and(|at| !at.is_empty()),
            "{index}"
        );

        // The next turn's prompt loads it, and no epoch is due again.
        client.turn(ROOT_MAILBOX, turns[20].0).await;
        assert_eq!(
            peer.epoch_asks().len(),
            1,
            "the twenty-first turn makes none"
        );
        let prompt = peer.turn_prompt(turns[20].0);
        let epochs = section_text(&prompt, "# Epoch Summary\n").expect("the epochs load");
        assert!(
            epochs.contains(&format!("- Turns 1–20: {HARVEST_EPOCH}")),
            "{prompt}"
        );
        let latest = latest_assembly(&client, 21).await;
        assert_eq!(latest["progressive_mode"], json!("wide"), "{latest}");
        assert_eq!(latest["history"]["l3_epoch"], json!(true), "{latest}");

        // In the compact mode the epoch is the main history source: it stands for the turns
        // it covers, whose digests no longer load; the later turn's does. The window is set
        // for a remaining budget of about 7_500 tokens, in the middle of the compact mode.
        let used = latest["used_tokens"].as_u64().expect("the used tokens");
        let window = ((used + 7_500) * 100).div_ceil(85);
        client
            .update_provider(
                MAIN,
                json!({ "model_context_windows": { "main-chat": window } }),
            )
            .await;
        wait_for_root_window(&client, Some(u32::try_from(window).expect("a window"))).await;
        client.turn(ROOT_MAILBOX, turns[21].0).await;
        let latest = latest_assembly(&client, 22).await;
        assert_eq!(latest["progressive_mode"], json!("compact"), "{latest}");
        assert_eq!(latest["history"]["l3_epoch"], json!(true), "{latest}");
        let prompt = peer.turn_prompt(turns[21].0);
        assert!(
            section_text(&prompt, "# Epoch Summary\n")
                .is_some_and(|epochs| epochs.contains(&format!("- Turns 1–20: {HARVEST_EPOCH}"))),
            "{prompt}"
        );
        let digests = section_text(&prompt, "# Recent Turn Digests\n").expect("the recent digests");
        assert!(digests.contains(turns[20].1), "the later turn's: {prompt}");
        for (_, digest) in &turns[..20] {
            assert!(
                !digests.contains(digest),
                "{digest:?} under the epoch: {prompt}"
            );
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_epoch_the_model_does_not_make_is_made_of_the_turns_digests() {
    let turns: Vec<(&'static str, &'static str)> = (1..=20).map(harvest_turn).collect();
    let home = &memory_home(
        &[],
        &[(MAIN, entry(MAIN, MAIN_HOST, &[]))],
        &["provider: main"],
    );
    // The extraction weighs four turns: a critical one, a notable one, a decision and a
    // correction.
    let judged = [
        (turns[4].0, json!({ "importance": "critical" })),
        (turns[11].0, json!({ "importance": "notable" })),
        (
            turns[7].0,
            json!({ "has_decision": true, "key_decisions": ["Crates are counted at dusk."] }),
        ),
        (turns[14].0, json!({ "has_user_correction": true })),
    ];
    // The model answers the epoch request outside its schema.
    let peer = &Peer::epochs(&turns, &judged, None);
    let turns = &turns;
    serve(home, peer, |client| async move {
        for (prompt, _) in turns {
            client.turn(ROOT_MAILBOX, prompt).await;
        }
    })
    .await;

    assert_eq!(peer.epoch_asks().len(), 1, "the model was asked once");
    let index = turn_index_of(&root_task_dir(home));
    assert_eq!(
        index["turns"].as_array().map(Vec::len),
        Some(20),
        "the twentieth turn is indexed: {index}"
    );
    let epochs = index["epochs"].as_array().expect("the epochs");
    assert_eq!(epochs.len(), 1, "{index}");
    assert_eq!(epochs[0]["turns"], json!([1, 20]));
    let summary = epochs[0]["summary"].as_str().expect("a summary");
    assert!(
        summary.starts_with(
            "Turns 1–20, by their digests — 1: The user logged harvest entry 01.; 2: "
        ),
        "{summary}"
    );
    for (n, (_, digest)) in turns.iter().enumerate() {
        assert!(
            summary.contains(&format!("{}: {digest}", n + 1)),
            "{summary}"
        );
    }
    assert_eq!(
        epochs[0]["key_turns"],
        json!([5, 8, 12, 15]),
        "the weightiest turns, in order: {index}"
    );
    assert!(epochs[0]["preference_signals"]
        .as_array()
        .is_none_or(Vec::is_empty));
    assert_eq!(index["_meta"]["last_epoch_turn"], json!(20), "{index}");
}

// ---------------------------------------------------------------------------
// L6: the consolidation a turn end starts when it is due, and the map ⑨ reads
// ---------------------------------------------------------------------------

const HEATER_PROMPT: &str = "the greenhouse heater runs at eighteen degrees";
const HEATER_DIGEST: &str = "The user gave the greenhouse heater setting.";
const HEATER_NIGHT_PROMPT: &str = "keep the greenhouse heater at eighteen overnight";
const HEATER_NIGHT_DIGEST: &str = "The user asked to keep the heater setting overnight.";
const HEATER_CHECK_PROMPT: &str = "is the greenhouse heater still on?";
const HEATER_CHECK_DIGEST: &str = "The user asked whether the heater is on.";
const HEATER_LATER_PROMPT: &str = "what does the greenhouse heater run at?";
const HEATER_LATER_DIGEST: &str = "The user asked for the heater setting.";
/// Two facts close enough for L6 to put in one cluster (a word apart), under one tag.
const HEATER_FACT: &str = "The greenhouse heater runs at 18 degrees";
const HEATER_FACT_NIGHT: &str = "The greenhouse heater runs at 18 degrees overnight";

/// The root agent's memory folder (`.agent/memory`).
fn root_memory_dir(home: &FixtureHome) -> PathBuf {
    let memory = home.home().join(".agent/memory");
    assert!(
        memory.join("knowledge.jsonl").is_file(),
        "root knowledge.jsonl persisted in {memory:?}"
    );
    memory
}

/// The `[l6]` commits of the home's history, newest first (none before its first commit).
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

/// Wait (at most [`WAIT`]) until `ready` holds.
async fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !ready() {
        assert!(Instant::now() < deadline, "{what} within {WAIT:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// PRD §11.3.3 L6 through the production composition. A home's first turn end starts the
/// agent's L6 clock (its cursor is written; nothing runs), and a restart reads it back: no
/// run. Once the cursor is a day old, the next turn end starts a run OFF the turn — the turn
/// ends while the run's model request is still unanswered — and the run writes the map, in
/// the PRD's layout, commits it as `[l6]` and moves the cursor on. The next turn's ⑨ lists
/// the topic the run compiled from the agent's two close facts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_due_l6_run_leaves_the_turn_and_its_map_reaches_the_next() {
    let home = memory_home(
        &[],
        &[(MAIN, entry(MAIN, MAIN_HOST, &[]))],
        &["provider: main"],
    );
    let peer = &Peer::judged(
        &[
            (HEATER_PROMPT, HEATER_DIGEST),
            (HEATER_NIGHT_PROMPT, HEATER_NIGHT_DIGEST),
            (HEATER_CHECK_PROMPT, HEATER_CHECK_DIGEST),
            (HEATER_LATER_PROMPT, HEATER_LATER_DIGEST),
        ],
        &[
            (
                HEATER_PROMPT,
                json!({ "knowledge": [
                    { "content": HEATER_FACT, "class": "cross_task", "tags": ["heating"] }
                ] }),
            ),
            (
                HEATER_NIGHT_PROMPT,
                json!({ "knowledge": [
                    { "content": HEATER_FACT_NIGHT, "class": "cross_task", "tags": ["heating"] }
                ] }),
            ),
        ],
        &[],
    );

    // The first turn end starts the clock.
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, HEATER_PROMPT).await;
    })
    .await;
    let folder = root_memory_dir(&home);
    let cursor_file = folder.join("_knowledge_cursor.yaml");
    let cursor =
        std::fs::read_to_string(&cursor_file).expect("the first turn end writes the cursor");
    assert!(!cursor.contains("1970-01-01"), "{cursor}");
    assert!(peer.l6_asks().is_empty(), "no run at the first turn end");

    // A restart reads the cursor back: not due.
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, HEATER_NIGHT_PROMPT).await;
    })
    .await;
    assert!(peer.l6_asks().is_empty(), "no run after a restart");

    // A day has gone by since the last run.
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

    peer.hold_l6();
    let map_file = folder.join("_knowledge_map.yaml");
    let (home_ref, map_ref) = (&home, &map_file);
    serve(&home, peer, |client| async move {
        // The turn ends while the run's classification is held unanswered.
        client.turn(ROOT_MAILBOX, HEATER_CHECK_PROMPT).await;
        wait_until("the run's classification request", || {
            peer.l6_asks().len() == 1
        })
        .await;
        assert!(!map_ref.exists(), "no map before the run ends");
        peer.release_l6();
        wait_until("the run's [l6] commit", || !l6_commits(home_ref).is_empty()).await;

        client.turn(ROOT_MAILBOX, HEATER_LATER_PROMPT).await;
    })
    .await;

    let map: Value =
        serde_yml::from_str(&std::fs::read_to_string(&map_file).expect("the map")).expect("YAML");
    assert!(map["generated_at"].is_string(), "{map:#?}");
    let topics = map["topics"].as_array().expect("topics");
    assert_eq!(topics.len(), 1, "{map:#?}");
    assert_eq!(topics[0]["slug"], json!("heating"));
    assert_eq!(topics[0]["entries"], json!(2));
    assert_eq!(topics[0]["issues"], Value::Null);
    assert_eq!(
        topics[0]["path"],
        Value::Null,
        "no synthesis is generated yet"
    );
    assert_eq!(
        topics[0]["summary"],
        json!(HEATER_FACT_NIGHT),
        "the newest entry"
    );
    let commits = l6_commits(&home);
    assert_eq!(commits.len(), 1, "{commits:?}");
    assert!(commits[0].starts_with("[l6] [runtime:l6] "), "{commits:?}");
    let cursor = std::fs::read_to_string(&cursor_file).expect("the cursor");
    assert!(
        !cursor.contains("1970-01-01"),
        "the run moved the cursor on: {cursor}"
    );
    assert!(cursor.contains("pending_batch_id: null"), "{cursor}");
    assert!(cursor.contains("consecutive_failures: 0"), "{cursor}");
    assert_eq!(peer.l6_asks().len(), 1, "one run");

    let before = peer.turn_prompt(HEATER_CHECK_PROMPT);
    assert!(!before.contains("- heating ("), "{before}");
    let after = peer.turn_prompt(HEATER_LATER_PROMPT);
    let section = section_text(&after, "# Knowledge Map\n").unwrap_or_else(|| panic!("⑨: {after}"));
    assert!(
        section.contains(&format!(
            "- heating (2 entries, fresh): {HEATER_FACT_NIGHT}\n"
        )),
        "{section}"
    );
}

const FRAME_PROMPT: &str = "the cold frame opens at noon";
const FRAME_DIGEST: &str = "The user said when the cold frame opens.";
const FRAME_FACT: &str = "The cold frame opens at noon.";
const FRAME_MAP_PROMPT: &str = "when does the cold frame open?";
const FRAME_MAP_DIGEST: &str = "The user asked when the cold frame opens.";
const FRAME_BROKEN_PROMPT: &str = "and when does the cold frame close?";
const FRAME_BROKEN_DIGEST: &str = "The user asked when the cold frame closes.";
const FRAME_AGAIN_PROMPT: &str = "is the cold frame open now?";
const FRAME_AGAIN_DIGEST: &str = "The user asked whether the cold frame is open.";

/// A map in the PRD's layout: a clean topic with a synthesis, and a contested one whose
/// synthesis path must not be shown.
const FRAME_MAP: &str = "generated_at: \"2026-12-01T00:00:00Z\"
topics:
  - slug: heating
    path: syntheses/heating.md
    summary: The heater runs at 18 degrees.
    entries: 3
    freshness: fresh
    issues: null
  - slug: watering
    path: syntheses/watering.md
    summary: Two watering days were given.
    entries: 2
    freshness: aging
    issues: contested
task_syntheses: []
";

/// Write `text` as the agent's map the way L6 does: aside, then renamed over it.
fn put_map(folder: &Path, text: &str) {
    let aside = folder.join("_knowledge_map.yaml.tmp");
    std::fs::write(&aside, text).expect("the map is written");
    std::fs::rename(&aside, folder.join("_knowledge_map.yaml")).expect("the map is renamed");
}

/// PRD §11.3.2 ⑨ through the production builder: the map is read at each assembly — a map
/// written between two turns is in the second's system prompt, its contested topic first and
/// without a path, its clean topic with the path the agent opens its synthesis at. A file
/// that is not a map is reported once (`component.error`, without its text) and the section
/// falls back to the agent's newest facts until a map is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_map_is_read_at_each_assembly_and_a_broken_one_is_reported_once() {
    let home = memory_home(
        &[],
        &[(MAIN, entry(MAIN, MAIN_HOST, &[]))],
        &["provider: main"],
    );
    let peer = &Peer::with_facts(
        &[
            (FRAME_PROMPT, FRAME_DIGEST),
            (FRAME_MAP_PROMPT, FRAME_MAP_DIGEST),
            (FRAME_BROKEN_PROMPT, FRAME_BROKEN_DIGEST),
            (FRAME_AGAIN_PROMPT, FRAME_AGAIN_DIGEST),
        ],
        &[(FRAME_PROMPT, FRAME_FACT)],
    );
    let home_ref = &home;
    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, FRAME_PROMPT).await;
        let folder = root_memory_dir(home_ref);
        put_map(&folder, FRAME_MAP);
        client.turn(ROOT_MAILBOX, FRAME_MAP_PROMPT).await;
        put_map(&folder, "topics: [ this is not a map\n");
        client.turn(ROOT_MAILBOX, FRAME_BROKEN_PROMPT).await;
        client.turn(ROOT_MAILBOX, FRAME_AGAIN_PROMPT).await;
    })
    .await;

    let slug_dir = root_memory_dir(&home)
        .strip_prefix(home.home())
        .expect("in the home")
        .to_string_lossy()
        .to_string();
    let with_map = peer.turn_prompt(FRAME_MAP_PROMPT);
    let section =
        section_text(&with_map, "# Knowledge Map\n").unwrap_or_else(|| panic!("⑨: {with_map}"));
    let contested = "- watering (2 entries, aging, contested): Two watering days were given.\n";
    let clean = format!(
        "- heating (3 entries, fresh): The heater runs at 18 degrees. → {slug_dir}/syntheses/heating.md\n"
    );
    let (at_contested, at_clean) = (
        section
            .find(contested)
            .unwrap_or_else(|| panic!("{section}")),
        section.find(&clean).unwrap_or_else(|| panic!("{section}")),
    );
    assert!(
        at_contested < at_clean,
        "the topic with an issue first: {section}"
    );
    assert!(!section.contains("syntheses/watering.md"), "{section}");
    assert!(
        !section.contains(FRAME_FACT),
        "a map, not the facts: {section}"
    );

    for prompt in [FRAME_BROKEN_PROMPT, FRAME_AGAIN_PROMPT] {
        let sent = peer.turn_prompt(prompt);
        let section =
            section_text(&sent, "# Knowledge Map\n").unwrap_or_else(|| panic!("⑨: {sent}"));
        assert!(
            section.contains(&format!("- {FRAME_FACT}\n")),
            "the facts: {section}"
        );
        assert!(!section.contains("heating"), "{section}");
    }
    let errors: Vec<Value> = home_events(&home, "component.error")
        .into_iter()
        .filter(|event| event["payload"]["id"] == json!("memory.knowledge_map"))
        .collect();
    assert_eq!(errors.len(), 1, "once for the file: {errors:#?}");
    assert_eq!(errors[0]["payload"]["error_type"], json!("invalid-file"));
    assert_eq!(
        errors[0]["payload"]["component_type"],
        json!("knowledge-map")
    );
    let message = errors[0]["payload"]["message"].as_str().expect("a message");
    assert!(!message.contains("this is not a map"), "{message}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handed_over_knowledge_is_withheld_on_non_private_route_and_deepseek_judgement_disables_thinking(
) {
    let home = memory_home(
        &["messaging"],
        &[(
            MAIN,
            entry(MAIN, MAIN_HOST, &["embedding-model: main-embed"]),
        )],
        &[
            "provider: main",
            "model: deepseek-ai/DeepSeek-V4.1-Flash-1017",
        ],
    );
    let peer = &Peer::with_facts(
        &[
            (HELPER_FIRST_PROMPT, HELPER_FIRST_DIGEST),
            (ROOT_PROMPT, ROOT_DIGEST),
            (ROUTE_FIRST_PROMPT, ROUTE_FIRST_DIGEST),
            (FOLLOW_WHY_PROMPT, FOLLOW_WHY_DIGEST),
            (ROUTE_THIRD_PROMPT, ROUTE_THIRD_DIGEST),
        ],
        &[(HELPER_FIRST_PROMPT, HELPER_FACT)],
    );
    serve(&home, peer, |client| async move {
        client
            .create_unpinned_child(HELPER, &["fs", "llm", "memory"])
            .await;
    })
    .await;
    give_child_the_default_driver(&home, HELPER);
    let memory_root = home.home().join(".agent/memory");
    let noted = Arc::new(Mutex::new(None));
    let ids = noted.clone();
    let knowledge_dir = memory_root.clone();

    serve(&home, peer, |client| async move {
        client.child_turn(HELPER_MAILBOX, HELPER_FIRST_PROMPT).await;
        client.context_with_turns(Agent::Child(HELPER), 1).await;
        let root_id = client.listed_id(Agent::Root).await.expect("root");
        let helper_id = client
            .listed_id(Agent::Child(HELPER))
            .await
            .expect("helper");

        let index = RusqliteSqliteIndex::open(knowledge_dir.join("index.sqlite")).expect("index");
        let deadline = Instant::now() + WAIT;
        while !index
            .list_memory_for_agent(&helper_id)
            .iter()
            .any(|row| row.content.contains(HELPER_FACT) && row.embedding.is_some())
        {
            assert!(Instant::now() < deadline, "helper fact vector");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        drop(index);

        client.delete_child(HELPER).await;
        // Root chats on an unmarked cloud-http (non-private) entry: the handed-over fact stays
        // out of both ⑨ and ⑮ on root's turn.
        client.turn(ROOT_MAILBOX, ROOT_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
        let root_prompt = peer.turn_prompt(ROOT_PROMPT);
        assert!(
            !root_prompt.contains(HELPER_FACT),
            "non-private route must withhold handed-over fact from assembled prompt: {root_prompt}"
        );

        // Exercise DeepSeek V4 follow-up routing judgement on the same root entry.
        client.turn(ROOT_MAILBOX, ROUTE_FIRST_PROMPT).await;
        client.context_with_turns(Agent::Root, 2).await;
        peer.embed_digests_apart();
        client.turn(ROOT_MAILBOX, FOLLOW_WHY_PROMPT).await;
        client.context_with_turns(Agent::Root, 3).await;
        client.turn(ROOT_MAILBOX, ROUTE_THIRD_PROMPT).await;
        client.context_with_turns(Agent::Root, 4).await;

        let judged = peer.judgements();
        assert!(!judged.is_empty(), "expected follow-up judgement");
        assert_eq!(
            judged[0].body["chat_template_kwargs"],
            json!({"thinking": false}),
            "DeepSeek V4 routing judgement must disable thinking: {}",
            judged[0].body
        );
        *ids.lock().unwrap() = Some(root_id);
    })
    .await;

    let root_id = noted.lock().unwrap().clone().expect("root id");
    let store =
        cap_memory::MemoryStore::open(&memory_root, cap_memory::DEFAULT_MAX_ACTIVE_PER_AGENT)
            .expect("store");
    assert!(
        store
            .list(&root_id)
            .iter()
            .any(|e| e.content.contains(HELPER_FACT) && cap_memory::handed_over_from(e).is_some()),
        "handed-over fact is still preserved on disk under root's bucket"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn complete_task_callable_closes_task_and_l6_synthesizes_topic_in_composed_home() {
    let home = context_home::memory_home(
        true,
        &[],
        &[(
            MAIN,
            entry(MAIN, MAIN_HOST, &["embedding-model: main-embed"]),
            "test-key".to_string(),
        )],
        &["provider: main"],
    );
    std::fs::create_dir_all(home.home().join("notes")).expect("notes");
    std::fs::write(
        home.home().join("notes/battery.md"),
        "Nominal voltage: 48V\n",
    )
    .expect("write battery.md");

    let mut peer = Peer::with_reads(
        &[
            ("check battery voltage", "Checked battery voltage."),
            ("finish battery check", "Closed battery check."),
        ],
        &[(
            "check battery voltage",
            "notes/battery.md",
            "Voltage is 48V.",
        )],
    );
    Arc::get_mut(&mut peer)
        .expect("unique")
        .completes
        .push("finish battery check");

    let named = Arc::new(Mutex::new(String::new()));
    let naming = named.clone();
    serve(&home, &peer, |client| async move {
        let root = client.listed_id(Agent::Root).await.expect("root");
        client.turn(ROOT_MAILBOX, "check battery voltage").await;
        client.context_with_turns(Agent::Root, 1).await;
        client.turn(ROOT_MAILBOX, "finish battery check").await;
        client.context_with_turns(Agent::Root, 2).await;
        *naming.lock().unwrap() = root;
    })
    .await;

    let _root_id = named.lock().unwrap().clone();
    let folder = home.home().join(".agent/memory");
    assert!(
        folder.join("_completed_tasks.jsonl").is_file(),
        "complete-task callable must persist _completed_tasks.jsonl"
    );
    let task_dir = root_task_dir(&home);
    let summary: Value = serde_yml::from_str(
        &std::fs::read_to_string(task_dir.join("summary.yaml")).expect("summary"),
    )
    .expect("parse summary");
    assert_eq!(summary["_meta"]["status"], json!("completed"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_adopts_legacy_slug_memory_into_agent_workspaces_and_commits_once() {
    let home = memory_home(
        &["messaging"],
        &[(
            MAIN,
            entry(
                MAIN,
                MAIN_HOST,
                &["embedding-model: main-embed", "private-inference: true"],
            ),
        )],
        &["provider: main"],
    );
    let peer = &Peer::new(&[(ROOT_PROMPT, ROOT_DIGEST)]);
    let ids = Arc::new(Mutex::new((String::new(), String::new())));
    let ids_slot = ids.clone();
    serve(&home, peer, |client| async move {
        client
            .create_unpinned_child(HELPER, &["fs", "llm", "memory"])
            .await;
        let root_id = client.listed_id(Agent::Root).await.expect("root");
        let helper_id = client
            .listed_id(Agent::Child(HELPER))
            .await
            .expect("helper");
        *ids_slot.lock().unwrap() = (root_id, helper_id);
    })
    .await;
    give_child_the_default_driver(&home, HELPER);

    let (root_id, helper_id) = ids.lock().unwrap().clone();
    let root_legacy = home
        .home()
        .join(".agent/memory")
        .join(cap_memory::agent_dir_slug(&root_id));
    let helper_legacy = home
        .home()
        .join(".agent/memory")
        .join(cap_memory::agent_dir_slug(&helper_id));
    let orphan_legacy = home
        .home()
        .join(".agent/memory")
        .join(cap_memory::agent_dir_slug("old-terminated-agent"));
    std::fs::create_dir_all(root_legacy.join("syntheses")).unwrap();
    std::fs::create_dir_all(&helper_legacy).unwrap();
    std::fs::create_dir_all(&orphan_legacy).unwrap();

    let root_entry = format!(
        "{{\"id\":\"leg-root\",\"agent_id\":\"{root_id}\",\"type\":\"fact\",\"content\":\"Legacy root solar fact\",\"tags\":[\"solar\"],\"created_at\":\"2026-10-01T00:00:00Z\",\"task_origin\":null,\"is_active\":true,\"superseded_by\":null,\"status\":\"active\",\"supersession_reason\":null,\"cluster_id\":null,\"sources\":[]}}\n"
    );
    let helper_entry = format!(
        "{{\"id\":\"leg-helper\",\"agent_id\":\"{helper_id}\",\"type\":\"fact\",\"content\":\"Legacy helper orchard fact\",\"tags\":[\"orchard\"],\"created_at\":\"2026-10-01T00:00:00Z\",\"task_origin\":null,\"is_active\":true,\"superseded_by\":null,\"status\":\"active\",\"supersession_reason\":null,\"cluster_id\":null,\"sources\":[]}}\n"
    );
    let orphan_entry = "{\"id\":\"leg-orphan\",\"agent_id\":\"old-terminated-agent\",\"type\":\"fact\",\"content\":\"Orphan retired fact\",\"tags\":[],\"created_at\":\"2026-10-01T00:00:00Z\",\"task_origin\":null,\"is_active\":true,\"superseded_by\":null,\"status\":\"active\",\"supersession_reason\":null,\"cluster_id\":null,\"sources\":[]}\n";

    std::fs::write(root_legacy.join("knowledge.jsonl"), &root_entry).unwrap();
    std::fs::write(
        root_legacy.join("_knowledge_map.yaml"),
        "generated_at: \"2026-10-01T00:00:00Z\"\ntopics:\n- slug: solar\n  path: syntheses/solar.md\n  summary: Solar summary.\n  entries: 1\n  freshness: fresh\n  issues: null\ntask_syntheses: []\n",
    )
    .unwrap();
    std::fs::write(
        root_legacy.join("syntheses/solar.md"),
        "---\ntopic: \"solar\"\n---\n\nSolar body.\n",
    )
    .unwrap();
    std::fs::write(helper_legacy.join("knowledge.jsonl"), &helper_entry).unwrap();
    std::fs::write(orphan_legacy.join("knowledge.jsonl"), orphan_entry).unwrap();

    // Stage the pre-move legacy files into HEAD so startup records the migration commit.
    {
        let repo = git2::Repository::open(home.home()).unwrap();
        let mut index = repo.index().unwrap();
        index
            .add_all(["*"].iter(), git2::IndexAddOption::DEFAULT, None)
            .unwrap();
        index.write().unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let sig = git2::Signature::now("test", "test@local").unwrap();
        let parents: Vec<git2::Commit> = repo
            .head()
            .ok()
            .and_then(|h| h.peel_to_commit().ok())
            .into_iter()
            .collect();
        let parent_refs: Vec<&git2::Commit> = parents.iter().collect();
        repo.commit(
            Some("HEAD"),
            &sig,
            &sig,
            "seed legacy buckets",
            &tree,
            &parent_refs,
        )
        .unwrap();
    }

    serve(&home, peer, |client| async move {
        client.turn(ROOT_MAILBOX, ROOT_PROMPT).await;
        client.context_with_turns(Agent::Root, 1).await;
    })
    .await;

    assert!(!root_legacy.exists(), "root legacy dir removed");
    assert!(!helper_legacy.exists(), "helper legacy dir removed");
    assert!(!orphan_legacy.exists(), "orphan legacy dir moved out");
    assert!(
        home.home()
            .join(".agent/memory/_legacy_orphans")
            .join(cap_memory::agent_dir_slug("old-terminated-agent"))
            .join("knowledge.jsonl")
            .is_file(),
        "orphan preserved under _legacy_orphans"
    );
    assert!(
        std::fs::read_to_string(home.home().join(".agent/memory/knowledge.jsonl"))
            .unwrap()
            .contains("Legacy root solar fact")
    );
    assert!(std::fs::read_to_string(
        home.home()
            .join(HELPER)
            .join(".agent/memory/knowledge.jsonl")
    )
    .unwrap()
    .contains("Legacy helper orchard fact"));
    let prompt = peer.turn_prompt(ROOT_PROMPT);
    assert!(
        prompt.contains(".agent/memory/syntheses/solar.md"),
        "migrated synthesis path exposed in root prompt: {prompt}"
    );
    assert!(
        !prompt.contains("Orphan retired fact"),
        "orphan legacy entries must not hydrate into active memory"
    );

    let repo = git2::Repository::open(home.home()).unwrap();
    let mut walk = repo.revwalk().unwrap();
    walk.push_head().unwrap();
    let messages: Vec<String> = walk
        .flatten()
        .filter_map(|oid| repo.find_commit(oid).ok())
        .filter_map(|c| c.message().map(str::to_string))
        .collect();
    let migration_commits: Vec<&String> = messages
        .iter()
        .filter(|m| m.contains("[l6] [runtime:l6] move memory into agent workspaces"))
        .collect();
    assert_eq!(
        migration_commits.len(),
        1,
        "exactly one migration commit: {messages:?}"
    );
}
