//! Truthful outcomes for `task/cancel`.
//!
//! A cancellation request is not the same as a completed cancellation. The durable
//! request (`cancel_requested_at_ms`) and the terminal `cancelled` state are two
//! separate facts, written by two separate transactions, and either may be
//! unavailable to the daemon at the moment it answers. This enum is the wire
//! vocabulary that keeps those facts distinguishable: a client must never turn a
//! request, a refusal, or an unknown result into a claim that cancellation
//! completed.
//!
//! The outcome is derived from durable state by the daemon; it is never a client's
//! guess and never a local UI state. `task/cancel` carries it in the
//! `cancellation_outcome` field alongside a current task snapshot where one could
//! be read.

use serde::{Deserialize, Serialize};

/// What the daemon can actually establish about a `task/cancel` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CancellationOutcome {
    /// The persisted task state is `cancelled`, proven by the response
    /// snapshot. (Phase C.1 F-12C: for a historical task cancelled without a
    /// recorded request timestamp, `cancel_requested` in the response is
    /// derived from the snapshot and may be `false`; completion rests on the
    /// persisted state, not on the fence.)
    #[serde(rename = "cancellation-completed")]
    Completed,

    /// The durable request is committed, but the task has not reached `cancelled`.
    ///
    /// The snapshot in the response is current: it carries the request and not the
    /// terminal state. It must be shown as "requested", never as "cancelled".
    #[serde(rename = "cancellation-requested")]
    Requested,

    /// The daemon could not confirm the final persisted outcome.
    ///
    /// No task snapshot is fabricated. `cancel_requested` is only present when the
    /// commit of the request itself is known; task identity is retained so the
    /// caller can inspect the task through `task/list` before any deliberate retry.
    /// `state_before_cancel_attempt`, when present, is the state observed
    /// *before* the attempt — never a current-state claim.
    #[serde(rename = "cancellation-outcome-unknown")]
    Unknown,

    /// In-band refusal for an already-terminal task that is not `cancelled`,
    /// carried in a successful response whose snapshot proves the actual
    /// state. (Phase C.1 F-09: genuine pre-transaction refusals — unknown
    /// task, unresolved effect, stopped service — are *not* this outcome;
    /// they remain structured JSON-RPC errors with their existing codes and
    /// reasons, and carry no outcome field. Clients must branch on both
    /// shapes and must not turn the error shape into a success.)
    #[serde(rename = "cancellation-refused")]
    Refused,
}

impl CancellationOutcome {
    /// The stable wire word for this outcome.
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Completed => "cancellation-completed",
            Self::Requested => "cancellation-requested",
            Self::Unknown => "cancellation-outcome-unknown",
            Self::Refused => "cancellation-refused",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_outcome_has_a_distinct_stable_wire_word() {
        let all = [
            CancellationOutcome::Completed,
            CancellationOutcome::Requested,
            CancellationOutcome::Unknown,
            CancellationOutcome::Refused,
        ];
        let mut words = std::collections::BTreeSet::new();
        for outcome in all {
            assert!(words.insert(outcome.as_wire_str()));
            assert_eq!(
                serde_json::to_value(outcome)
                    .expect("serialize")
                    .as_str()
                    .expect("string"),
                outcome.as_wire_str()
            );
        }
        assert_eq!(words.len(), 4);
    }
}
