//! A dep-light `KnowledgeMapReader` over records the caller holds.
//!
//! [`ProjectingKnowledgeMap`] implements the crate-local [`crate::ports::KnowledgeMapReader`]
//! port over caller-supplied per-agent [`KnowledgeRecord`]s, projected into the
//! [`crate::ports::KnowledgeMap`] carrier: topics, task syntheses and the facts ⑨ lists while
//! the map shows nothing. It needs no `advance-cap-memory` dependency: the caller loads the
//! records (from a map file it parsed, or facts it read), and the reader keys them by the
//! agent ids it answers to.
//!
//! **The reader returns the map raw; the render path does the rest.** Hiding outdated task
//! syntheses, the sort, the PRD §11.3.2 ⑨ caps (500 tokens, 10 topics, 5 task syntheses) and
//! the sanitizing of the untrusted (model-written) text all belong to
//! [`crate::knowledge_map::build_knowledge_map_section`], as for any other reader (cf.
//! `crate::tier1::build_tier1b`).

use std::collections::HashMap;

use async_trait::async_trait;

use crate::ports::{
    KnowledgeFact, KnowledgeMap, KnowledgeMapReader, KnowledgeTopic, TaskSynthesis,
};

/// One caller-supplied record, projected into the [`KnowledgeMap`] carrier by
/// [`ProjectingKnowledgeMap`]. Its text is untrusted (model-written): sanitized at render
/// time, not here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KnowledgeRecord {
    /// A topic of the map (→ [`KnowledgeMap::topics`]).
    Topic(KnowledgeTopic),
    /// A finished task's synthesis (→ [`KnowledgeMap::task_syntheses`]).
    Synthesis(TaskSynthesis),
    /// A fact listed while the map shows nothing (→ [`KnowledgeMap::recent_facts`]), the
    /// newest first.
    Fact(KnowledgeFact),
}

/// A real `KnowledgeMapReader` over caller-supplied records keyed by `agent_id`.
pub struct ProjectingKnowledgeMap {
    records: HashMap<String, Vec<KnowledgeRecord>>,
}

impl ProjectingKnowledgeMap {
    pub fn new(records: HashMap<String, Vec<KnowledgeRecord>>) -> Self {
        Self { records }
    }
}

#[async_trait]
impl KnowledgeMapReader for ProjectingKnowledgeMap {
    /// Project the agent's records into a [`KnowledgeMap`]. An unknown agent, or one with no
    /// records, has no map (`None`); the render path also shows no section for a map with
    /// nothing to show. The records keep their order within each kind.
    async fn read_knowledge_map(&self, agent_id: &str) -> Option<KnowledgeMap> {
        let records = self.records.get(agent_id)?;
        if records.is_empty() {
            return None;
        }
        let mut km = KnowledgeMap::default();
        for record in records {
            match record {
                KnowledgeRecord::Topic(topic) => km.topics.push(topic.clone()),
                KnowledgeRecord::Synthesis(synthesis) => km.task_syntheses.push(synthesis.clone()),
                KnowledgeRecord::Fact(fact) => km.recent_facts.push(fact.clone()),
            }
        }
        Some(km)
    }
}
