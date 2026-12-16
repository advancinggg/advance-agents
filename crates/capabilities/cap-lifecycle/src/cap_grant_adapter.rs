//! Production adapter wiring cap-lifecycle's enforcement seams to cap-grant's
//! CONTRACT-122 subset rules (MODULE-005-AC-06 + MODULE-013-AC-15).

use advance_shared_types::agent_tree::Capability;
use cap_grant::{validate_capability_subset, CapGrantError};

use crate::error::SpawnError;
use crate::spawn::SpawnerSubsetGate;

/// Production [`SpawnerSubsetGate`] impl backed by cap-grant's Capability-first
/// `validate_capability_subset` entry. Surfaces `SpawnError::SubsetViolation`
/// for every fail path — including the defensive catch-all on non-`SubsetViolation`
/// `CapGrantError` variants.
pub struct CapGrantSubsetAdapter;

impl CapGrantSubsetAdapter {
    pub fn new() -> Self {
        Self
    }
}

impl Default for CapGrantSubsetAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl SpawnerSubsetGate for CapGrantSubsetAdapter {
    fn check(&self, parent: &[Capability], child: &[Capability]) -> Result<(), SpawnError> {
        match validate_capability_subset(parent, child) {
            Ok(()) => Ok(()),
            Err(CapGrantError::SubsetViolation(msg)) => Err(SpawnError::SubsetViolation(msg)),
            Err(other) => Err(SpawnError::SubsetViolation(format!(
                "cap-grant projection error: {other}"
            ))),
        }
    }
}
