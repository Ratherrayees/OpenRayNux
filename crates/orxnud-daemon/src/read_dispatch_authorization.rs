//! Daemon-controlled authorization for `filesystem/read-text` dispatch.
//!
//! # Why this exists
//!
//! An approval digest proves that an approval was issued **for this operation, by this
//! approver, for this actor, at this step, and that it has not been used**. It does
//! *not* prove that the daemon issued that approval through a path a human reviewed.
//! The digest is not secret, and the standalone approval route hands one out on
//! request. Without this registry, a caller could obtain a digest-valid approval by
//! asking for one and then dispatch a read whose contents are disclosed to the model
//! provider -- with no proposal, no preview and no confirmation anywhere in the path.
//!
//! So a read dispatch needs **two** things: the existing digest validation, *and* proof
//! that this daemon registered the digest after creating the approval through a
//! permitted server-side proposal-approval path.
//!
//! # Shape
//!
//! * **Bounded**: 256 outstanding authorizations. When the bound is reached, a new read
//!   approval is **refused** -- before the approval is created and before any durable
//!   state changes. A live authorization is never evicted to make room.
//! * **Reserved, then activated**: capacity is reserved *before* the approval is
//!   created, and the entry is activated only *after* the approval row and the
//!   proposal decision have both succeeded. A failure in between releases the
//!   reservation and leaves no dispatchable entry.
//! * **Claimed once**: dispatch claims the entry atomically, so two concurrent
//!   dispatches cannot both use one authorization.
//! * **Ephemeral**: it lives in the daemon's memory. A restart discards it, and an
//!   approval persisted before the restart therefore cannot dispatch a read afterwards.
//!   That is the fail-closed direction, and it is deliberate.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};

use orxnud_domain::TaskId;
use orxnud_domain::task_state::TaskState;
use orxnud_store::task_repo::TaskRow;

use crate::read_approval_challenge::{
    ChallengeBinding, ChallengeError, ChallengeState, MonotonicClock,
};

pub(crate) const READ_TEXT_CAPABILITY: &str = "filesystem/read-text";

/// How many read authorizations may be outstanding at once.
pub(crate) const MAX_READ_AUTHORIZATIONS: usize = 256;

/// Why a read dispatch authorization operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthorizationError {
    /// The registry is full. No live authorization was evicted.
    AtCapacity,
    /// One of the required binding or deadline inputs was invalid.
    InvalidInput(&'static str),
    /// The reservation is missing, already consumed, revoked, or belongs to another registry.
    InvalidReservation,
    /// The activation or checkout binding did not match the reservation or live authorization.
    BindingMismatch,
    /// The authorization deadline is already expired.
    Expired,
    /// A live or pending entry already exists for this digest.
    AlreadyAuthorized,
    /// Another execution attempt currently holds an in-flight spend guard for this digest.
    InFlight,
    /// No valid live read authorization exists for this digest.
    NotAuthorized,
}

impl std::fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::AtCapacity => "too many outstanding read authorizations; try again shortly",
            Self::InvalidInput(msg) => msg,
            Self::InvalidReservation => {
                "the read authorization reservation is missing, revoked, or already used"
            }
            Self::BindingMismatch => {
                "the read authorization binding does not match the proposal or digest"
            }
            Self::Expired => "the read authorization has expired",
            Self::AlreadyAuthorized => {
                "an active read authorization already exists for this digest"
            }
            Self::InFlight => {
                "the read authorization is currently held by another execution attempt"
            }
            Self::NotAuthorized => "no live read authorization exists for this digest",
        })
    }
}

impl std::error::Error for AuthorizationError {}

/// Proposal and task identity bound to a read dispatch authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReadAuthorizationBinding {
    pub task_id: TaskId,
    pub proposal_id: String,
    pub step_no: u32,
    pub attempt_no: u32,
    pub capability: String,
    pub target: Option<String>,
}

impl ReadAuthorizationBinding {
    fn validate(&self) -> Result<(), AuthorizationError> {
        if self.task_id.as_str().trim().is_empty() {
            return Err(AuthorizationError::InvalidInput(
                "task_id must not be empty",
            ));
        }
        if self.proposal_id.trim().is_empty() {
            return Err(AuthorizationError::InvalidInput(
                "proposal_id must not be empty",
            ));
        }
        if self.step_no == 0 {
            return Err(AuthorizationError::InvalidInput("step_no must be positive"));
        }
        if self.attempt_no == 0 {
            return Err(AuthorizationError::InvalidInput(
                "attempt_no must be positive",
            ));
        }
        if self.capability != READ_TEXT_CAPABILITY {
            return Err(AuthorizationError::InvalidInput(
                "capability must be filesystem/read-text",
            ));
        }
        Ok(())
    }
}

/// Affine RAII reservation for one upcoming read authorization.
///
/// Neither `Copy` nor `Clone`: dropping without calling [`ReadDispatchAuthorizations::activate`]
/// releases only this reservation slot so capacity cannot leak on errors, cancellation,
/// early returns, or panics.
#[must_use = "a read-authorization reservation must be activated or released"]
pub(crate) struct Reservation {
    inner: Weak<Mutex<RegistryInner>>,
    id: u64,
    binding: ReadAuthorizationBinding,
    digest: String,
    active: bool,
}

impl std::fmt::Debug for Reservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reservation")
            .field("id", &self.id)
            .field("task_id", &self.binding.task_id)
            .field("proposal_id", &self.binding.proposal_id)
            .field("active", &self.active)
            .finish()
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        if let Some(inner_arc) = self.inner.upgrade() {
            let mut inner = inner_arc
                .lock()
                .expect("read dispatch authorization registry poisoned");
            inner.pending.remove(&self.id);
        }
    }
}

/// Proof that a task's cancellation was durably committed, required before
/// any in-memory read authorizations or preview challenges for that task are
/// revoked.
///
/// Construction is restricted to two evidence checks: a durable row carrying
/// the fence/state ([`Self::verify_durable_cancellation`], which reads the
/// row's own fields), or a
/// [`crate::task_service::CommittedCancelRequestEvidence`] minted by the task
/// service from a store disposition that positively establishes the commit.
/// The field is private and there is no boolean constructor (Phase C.2
/// AUD-02): no caller can mint this proof from an assertion. `Clone` is
/// retained deliberately — a clone stays bound to the same task, and
/// revocation is idempotent, so duplication cannot widen authority or
/// retarget it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DurableCancelProof {
    task_id: TaskId,
}

impl DurableCancelProof {
    /// Verifies that `row` carries a durable cancellation fence (`cancel_requested_at_ms`
    /// committed or `state == Cancelled`).
    pub(crate) fn verify_durable_cancellation(row: &TaskRow) -> Result<Self, AuthorizationError> {
        if row.cancel_requested_at_ms.is_some() || row.state == TaskState::Cancelled {
            Ok(Self {
                task_id: row.id.clone(),
            })
        } else {
            Err(AuthorizationError::NotAuthorized)
        }
    }

    pub(crate) fn task_id(&self) -> &TaskId {
        &self.task_id
    }

    /// Consumes task-service evidence of a known committed cancellation
    /// request. Private to this module: the only path here is
    /// `revoke_committed_cancel_request`, and the evidence type itself can
    /// be minted only inside `task_service`.
    fn from_evidence(evidence: &crate::task_service::CommittedCancelRequestEvidence) -> Self {
        Self {
            task_id: evidence.task_id().clone(),
        }
    }
}

/// Exclusive in-flight guard held between non-consuming pre-validation and
/// post-commit consumption of the read authorization.
///
/// Borrowing `&'a mut ReadDispatchAuthorizations` makes it impossible at compile time
/// for task revocation, duplicate execution consumption, or dropping the owning
/// `governed` mutex guard to interleave between [`ReadDispatchAuthorizations::begin_consume`]
/// and [`Self::commit`]. Dropping without calling [`Self::commit`] rolls back only
/// the in-flight mark, keeping the underlying live authorization available.
#[must_use = "a read-authorization spend hold must be committed after durable spend or dropped"]
pub(crate) struct SpendHold<'a> {
    registry: &'a mut ReadDispatchAuthorizations,
    digest: String,
    hold_id: u64,
    active: bool,
}

impl std::fmt::Debug for SpendHold<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpendHold")
            .field("hold_id", &self.hold_id)
            .field("active", &self.active)
            .finish()
    }
}

impl SpendHold<'_> {
    /// Consumes the held live authorization after the durable approval spend commits.
    ///
    /// Infallible by construction: holding `&mut ReadDispatchAuthorizations` excludes
    /// revocation and concurrent consumption for the entire critical section.
    pub(crate) fn commit(mut self) {
        self.active = false;
        let mut inner = self
            .registry
            .inner
            .lock()
            .expect("read dispatch authorization registry poisoned");
        let is_same_hold = inner
            .live
            .get(&self.digest)
            .is_some_and(|entry| entry.in_flight == Some(self.hold_id));
        assert!(
            is_same_hold,
            "in-flight spend hold invariant violated while exclusive registry borrow was held"
        );
        inner.live.remove(&self.digest);
    }

    /// Explicitly releases the hold without consuming the underlying live authorization.
    #[allow(dead_code)]
    pub(crate) fn rollback(self) {
        drop(self);
    }
}

impl Drop for SpendHold<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let mut inner = self
            .registry
            .inner
            .lock()
            .expect("read dispatch authorization registry poisoned");
        if let Some(entry) = inner.live.get_mut(&self.digest)
            && entry.in_flight == Some(self.hold_id)
        {
            entry.in_flight = None;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingReservation {
    binding: ReadAuthorizationBinding,
    digest: String,
    expires_at_ms: i64,
}

/// One live read authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReadAuthorization {
    /// The hex digest of the approval this authorizes.
    pub digest: String,
    /// Task and proposal scope bound to this authorization.
    pub binding: ReadAuthorizationBinding,
    /// When the authorization stops being usable -- monotonic registry expiry.
    pub expires_at_ms: i64,
    in_flight: Option<u64>,
}

#[derive(Debug, Default)]
struct RegistryInner {
    live: BTreeMap<String, ReadAuthorization>,
    pending: BTreeMap<u64, PendingReservation>,
    next_id: u64,
}

impl RegistryInner {
    fn expire_locked(&mut self, now_ms: i64) {
        self.live
            .retain(|_, a| a.in_flight.is_some() || a.expires_at_ms > now_ms);
    }

    /// Defense-in-depth revocation inside the inner map: never removes a live entry
    /// whose `in_flight` guard is active.
    fn revoke_task_inner(&mut self, task_id: &TaskId) -> usize {
        let before_live = self.live.len();
        self.live
            .retain(|_, a| a.in_flight.is_some() || &a.binding.task_id != task_id);
        let removed_live = before_live - self.live.len();
        let before_pending = self.pending.len();
        self.pending.retain(|_, p| &p.binding.task_id != task_id);
        removed_live + (before_pending - self.pending.len())
    }
}

/// Bounded registry of ephemeral in-memory `filesystem/read-text` authorizations.
///
/// All state-mutating operations require `&mut self`, tying lifecycle serialization
/// to the daemon's single `governed` mutex rather than allowing unsynchronized `&self`
/// mutations across tasks.
#[derive(Debug, Default)]
pub(crate) struct ReadDispatchAuthorizations {
    inner: Arc<Mutex<RegistryInner>>,
}

impl ReadDispatchAuthorizations {
    /// Validates all inputs first and reserves capacity for one authorization.
    pub(crate) fn reserve(
        &mut self,
        binding: ReadAuthorizationBinding,
        digest: &str,
        now_ms: i64,
        expires_at_ms: i64,
    ) -> Result<Reservation, AuthorizationError> {
        binding.validate()?;
        if digest.trim().is_empty() {
            return Err(AuthorizationError::InvalidInput("digest must not be empty"));
        }
        if expires_at_ms <= now_ms {
            return Err(AuthorizationError::Expired);
        }

        let mut inner = self
            .inner
            .lock()
            .expect("read dispatch authorization registry poisoned");
        inner.expire_locked(now_ms);
        if inner.live.contains_key(digest) || inner.pending.values().any(|p| p.digest == digest) {
            return Err(AuthorizationError::AlreadyAuthorized);
        }
        if inner.live.len() + inner.pending.len() >= MAX_READ_AUTHORIZATIONS {
            return Err(AuthorizationError::AtCapacity);
        }
        let id = inner
            .next_id
            .checked_add(1)
            .ok_or(AuthorizationError::InvalidInput("reservation id exhausted"))?;
        inner.next_id = id;
        let digest_owned = digest.to_owned();
        inner.pending.insert(
            id,
            PendingReservation {
                binding: binding.clone(),
                digest: digest_owned.clone(),
                expires_at_ms,
            },
        );
        Ok(Reservation {
            inner: Arc::downgrade(&self.inner),
            id,
            binding,
            digest: digest_owned,
            active: true,
        })
    }

    /// Consumes a valid pending `reservation` from this registry and transfers ownership
    /// into a live entry if still pending, bound to `expected_binding`/`expected_digest`,
    /// unrevoked, and unexpired at `now_ms`.
    pub(crate) fn activate(
        &mut self,
        mut reservation: Reservation,
        expected_binding: &ReadAuthorizationBinding,
        expected_digest: &str,
        now_ms: i64,
    ) -> Result<(), AuthorizationError> {
        expected_binding.validate()?;
        if expected_digest.trim().is_empty() {
            return Err(AuthorizationError::InvalidInput("digest must not be empty"));
        }
        let Some(res_inner) = reservation.inner.upgrade() else {
            return Err(AuthorizationError::InvalidReservation);
        };
        if !Arc::ptr_eq(&self.inner, &res_inner) {
            return Err(AuthorizationError::InvalidReservation);
        }
        if !reservation.active {
            return Err(AuthorizationError::InvalidReservation);
        }

        let mut inner = self
            .inner
            .lock()
            .expect("read dispatch authorization registry poisoned");
        inner.expire_locked(now_ms);
        reservation.active = false;
        let Some(pending) = inner.pending.remove(&reservation.id) else {
            return Err(AuthorizationError::InvalidReservation);
        };
        if &pending.binding != expected_binding
            || pending.binding != reservation.binding
            || pending.digest != expected_digest
            || pending.digest != reservation.digest
        {
            return Err(AuthorizationError::BindingMismatch);
        }
        if pending.expires_at_ms <= now_ms {
            return Err(AuthorizationError::Expired);
        }
        if inner.live.contains_key(&pending.digest) {
            return Err(AuthorizationError::AlreadyAuthorized);
        }
        inner.live.insert(
            pending.digest.clone(),
            ReadAuthorization {
                digest: pending.digest,
                binding: pending.binding,
                expires_at_ms: pending.expires_at_ms,
                in_flight: None,
            },
        );
        Ok(())
    }

    /// Releases a reservation without creating an authorization.
    pub(crate) fn release(&mut self, reservation: Reservation) {
        drop(reservation);
    }

    /// Non-consumingly checks binding, liveness, and expiry, returning an exclusive
    /// [`SpendHold`] that borrows `&mut self` until committed or dropped.
    pub(crate) fn begin_consume(
        &mut self,
        digest: &str,
        binding: &ReadAuthorizationBinding,
        now_ms: i64,
    ) -> Result<SpendHold<'_>, AuthorizationError> {
        binding.validate()?;
        if digest.trim().is_empty() {
            return Err(AuthorizationError::NotAuthorized);
        }
        let hold_id = {
            let mut inner = self
                .inner
                .lock()
                .expect("read dispatch authorization registry poisoned");
            inner.expire_locked(now_ms);
            let entry_issue = match inner.live.get(digest) {
                None => Some(AuthorizationError::NotAuthorized),
                Some(entry) if &entry.binding != binding => {
                    Some(AuthorizationError::BindingMismatch)
                }
                Some(entry) if entry.in_flight.is_some() => Some(AuthorizationError::InFlight),
                Some(entry) if entry.expires_at_ms <= now_ms => None, // expired, handled below
                Some(_) => None,
            };
            if let Some(err) = entry_issue {
                return Err(err);
            }
            let expired = inner
                .live
                .get(digest)
                .is_some_and(|entry| entry.expires_at_ms <= now_ms);
            if expired {
                inner.live.remove(digest);
                return Err(AuthorizationError::Expired);
            }
            let hold_id = inner
                .next_id
                .checked_add(1)
                .ok_or(AuthorizationError::InvalidInput("hold id exhausted"))?;
            inner.next_id = hold_id;
            if let Some(entry) = inner.live.get_mut(digest) {
                entry.in_flight = Some(hold_id);
            } else {
                return Err(AuthorizationError::NotAuthorized);
            }
            hold_id
        };
        Ok(SpendHold {
            registry: self,
            digest: digest.to_owned(),
            hold_id,
            active: true,
        })
    }

    /// Returns true if a live (unexpired) authorization matching `(digest, binding)` exists.
    pub(crate) fn has_live_for_proposal(
        &mut self,
        digest: &str,
        binding: &ReadAuthorizationBinding,
        now_ms: i64,
    ) -> bool {
        let mut inner = self
            .inner
            .lock()
            .expect("read dispatch authorization registry poisoned");
        inner.expire_locked(now_ms);
        inner
            .live
            .get(digest)
            .is_some_and(|entry| &entry.binding == binding && entry.expires_at_ms > now_ms)
    }

    /// Returns true if an active `SpendHold` currently marks `(digest, binding)` in flight.
    pub(crate) fn is_in_flight_for_proposal(
        &self,
        digest: &str,
        binding: &ReadAuthorizationBinding,
    ) -> bool {
        let inner = self
            .inner
            .lock()
            .expect("read dispatch authorization registry poisoned");
        inner
            .live
            .get(digest)
            .is_some_and(|entry| &entry.binding == binding && entry.in_flight.is_some())
    }

    /// Retires only the exact authorization matching `(digest, binding)` when its durable
    /// approval has expired in wall-clock time while monotonic lifetime remained.
    ///
    /// Refuses binding mismatches and any in-flight authorization; preserves all other
    /// authorizations on the same or other tasks.
    pub(crate) fn retire_wall_expired(
        &mut self,
        digest: &str,
        binding: &ReadAuthorizationBinding,
    ) -> Result<bool, AuthorizationError> {
        binding.validate()?;
        let mut inner = self
            .inner
            .lock()
            .expect("read dispatch authorization registry poisoned");
        let Some(entry) = inner.live.get(digest) else {
            return Ok(false);
        };
        if &entry.binding != binding {
            return Err(AuthorizationError::BindingMismatch);
        }
        if entry.in_flight.is_some() {
            return Err(AuthorizationError::InFlight);
        }
        inner.live.remove(digest);
        Ok(true)
    }

    /// Claims and consumes the authorization for `digest` directly (standalone `capability/dispatch`).
    pub(crate) fn claim(&mut self, digest: &str, now_ms: i64) -> bool {
        let mut inner = self
            .inner
            .lock()
            .expect("read dispatch authorization registry poisoned");
        inner.expire_locked(now_ms);
        if inner
            .live
            .get(digest)
            .is_some_and(|entry| entry.in_flight.is_some())
        {
            return false;
        }
        matches!(inner.live.remove(digest), Some(a) if a.expires_at_ms > now_ms)
    }

    /// Revokes every non-in-flight live authorization and pending reservation bound to a
    /// task proven durably cancelled.
    ///
    /// Leaves entries for all other tasks untouched. Idempotent.
    pub(crate) fn revoke_task(&mut self, proof: &DurableCancelProof) -> usize {
        let mut inner = self
            .inner
            .lock()
            .expect("read dispatch authorization registry poisoned");
        inner.revoke_task_inner(proof.task_id())
    }

    /// Drops live/pending entries for a task strictly to simulate daemon restart loss in tests.
    #[cfg(test)]
    pub(crate) fn drop_live_for_restart_test(&mut self, task_id: &TaskId) {
        let mut inner = self
            .inner
            .lock()
            .expect("read dispatch authorization registry poisoned");
        inner
            .live
            .retain(|_, a| a.in_flight.is_some() || &a.binding.task_id != task_id);
        inner.pending.retain(|_, p| &p.binding.task_id != task_id);
    }

    /// How many authorizations are live. Test-only.
    #[cfg(test)]
    pub(crate) fn live(&self) -> usize {
        self.inner
            .lock()
            .expect("read dispatch authorization registry poisoned")
            .live
            .len()
    }

    /// How many reservations are outstanding. Test-only.
    #[cfg(test)]
    pub(crate) fn reserved(&self) -> usize {
        self.inner
            .lock()
            .expect("read dispatch authorization registry poisoned")
            .pending
            .len()
    }
}

/// Encapsulates all ephemeral read-authorization and preview-challenge state behind
/// governed `&mut` ownership so callers outside this module cannot mutate registry
/// state or bypass durable cancellation verification.
#[derive(Debug, Default)]
pub(crate) struct GovernedReadState {
    challenges: ChallengeState,
    authorizations: ReadDispatchAuthorizations,
    clock: MonotonicClock,
    #[cfg(test)]
    test_mono_offset_ms: i64,
}

impl GovernedReadState {
    pub(crate) fn clock_now_ms(&self) -> i64 {
        #[cfg(test)]
        {
            self.clock.now_ms().saturating_add(self.test_mono_offset_ms)
        }
        #[cfg(not(test))]
        {
            self.clock.now_ms()
        }
    }

    #[cfg(test)]
    pub(crate) fn advance_test_mono_clock_ms(&mut self, delta_ms: i64) {
        self.test_mono_offset_ms = self.test_mono_offset_ms.saturating_add(delta_ms);
    }

    pub(crate) fn allocate_challenge(
        &mut self,
        binding: ChallengeBinding,
    ) -> Result<String, ChallengeError> {
        self.challenges.allocate(binding)
    }

    pub(crate) fn redeem_challenge(
        &mut self,
        id: &str,
        expected: &ChallengeBinding,
    ) -> Result<(), ChallengeError> {
        self.challenges.redeem(id, expected)
    }

    pub(crate) fn reserve_authorization(
        &mut self,
        binding: ReadAuthorizationBinding,
        digest: &str,
        now_ms: i64,
        expires_at_ms: i64,
    ) -> Result<Reservation, AuthorizationError> {
        self.authorizations
            .reserve(binding, digest, now_ms, expires_at_ms)
    }

    pub(crate) fn activate_authorization(
        &mut self,
        reservation: Reservation,
        expected_binding: &ReadAuthorizationBinding,
        expected_digest: &str,
        now_ms: i64,
    ) -> Result<(), AuthorizationError> {
        self.authorizations
            .activate(reservation, expected_binding, expected_digest, now_ms)
    }

    pub(crate) fn release_reservation(&mut self, reservation: Reservation) {
        self.authorizations.release(reservation);
    }

    pub(crate) fn has_live_authorization(
        &mut self,
        digest: &str,
        binding: &ReadAuthorizationBinding,
        now_ms: i64,
    ) -> bool {
        self.authorizations
            .has_live_for_proposal(digest, binding, now_ms)
    }

    pub(crate) fn is_in_flight_authorization(
        &self,
        digest: &str,
        binding: &ReadAuthorizationBinding,
    ) -> bool {
        self.authorizations
            .is_in_flight_for_proposal(digest, binding)
    }

    pub(crate) fn retire_wall_expired_authorization(
        &mut self,
        digest: &str,
        binding: &ReadAuthorizationBinding,
    ) -> Result<bool, AuthorizationError> {
        self.authorizations.retire_wall_expired(digest, binding)
    }

    pub(crate) fn begin_execution_hold(
        &mut self,
        digest: &str,
        binding: &ReadAuthorizationBinding,
        now_ms: i64,
    ) -> Result<SpendHold<'_>, AuthorizationError> {
        self.authorizations.begin_consume(digest, binding, now_ms)
    }

    pub(crate) fn claim_standalone_authorization(&mut self, digest: &str, now_ms: i64) -> bool {
        self.authorizations.claim(digest, now_ms)
    }

    /// Revokes both live/pending read authorizations and preview challenges for a task
    /// proven to hold a durable cancellation request or terminal `Cancelled` state.
    pub(crate) fn revoke_cancelled_task(
        &mut self,
        task_row: &TaskRow,
    ) -> Result<(usize, usize), AuthorizationError> {
        let proof = DurableCancelProof::verify_durable_cancellation(task_row)?;
        let auths = self.authorizations.revoke_task(&proof);
        let challs = self.challenges.revoke_task(proof.task_id());
        Ok((auths, challs))
    }

    /// Phase C.1 F-03 / C.2 AUD-02: like [`Self::revoke_cancelled_task`] but
    /// backed by typed known-commit evidence instead of a task snapshot, for
    /// the case where transaction 1 committed and the follow-up snapshot read
    /// failed. The durable SQL fence already blocks governed execution; this
    /// removes the stale in-memory authority (authorizations and challenges)
    /// for exactly the evidence's task, leaving every other task untouched.
    /// Idempotent. Callable only through `Daemon::read_state_mut()` under the
    /// governed mutex, so it cannot interleave with a `SpendHold`.
    pub(crate) fn revoke_committed_cancel_request(
        &mut self,
        evidence: &crate::task_service::CommittedCancelRequestEvidence,
    ) -> (usize, usize) {
        let proof = DurableCancelProof::from_evidence(evidence);
        let auths = self.authorizations.revoke_task(&proof);
        let challs = self.challenges.revoke_task(proof.task_id());
        (auths, challs)
    }

    #[cfg(test)]
    pub(crate) fn live_authorization_count(&self) -> usize {
        self.authorizations.live()
    }

    #[cfg(test)]
    pub(crate) fn reserved_authorization_count(&self) -> usize {
        self.authorizations.reserved()
    }

    #[cfg(test)]
    pub(crate) fn drop_live_for_restart_test(&mut self, task_id: &TaskId) {
        self.authorizations.drop_live_for_restart_test(task_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_000_000;

    fn digest(n: usize) -> String {
        format!("{n:064x}")
    }

    fn binding_for(task: &str, proposal: &str) -> ReadAuthorizationBinding {
        ReadAuthorizationBinding {
            task_id: TaskId::new(task),
            proposal_id: proposal.to_owned(),
            step_no: 1,
            attempt_no: 1,
            capability: READ_TEXT_CAPABILITY.to_owned(),
            target: Some("a.txt".to_owned()),
        }
    }

    fn task_row(id: &str, state: TaskState, cancel_requested_at_ms: Option<i64>) -> TaskRow {
        TaskRow {
            id: TaskId::new(id),
            kind: orxnud_domain::task_state::TaskKind::Workflow,
            state,
            priority: 0,
            payload: None,
            attempts: 0,
            claim_generation: 0,
            max_attempts: 3,
            lease_expires_at_ms: None,
            lease_holder: None,
            idempotent: true,
            effect_observed: false,
            run_after_ms: NOW,
            catch_up: false,
            last_error: None,
            cancel_requested_at_ms,
            schedule_id: None,
            fire_time_ms: None,
            created_at_ms: NOW,
            updated_at_ms: NOW,
            dead_lettered_at_ms: None,
            terminal_at_ms: None,
            max_steps: 1,
            steps_completed: 0,
        }
    }

    fn cancel_proof_for(id: &str) -> DurableCancelProof {
        DurableCancelProof::verify_durable_cancellation(&task_row(
            id,
            TaskState::Cancelled,
            Some(NOW),
        ))
        .expect("cancelled row yields proof")
    }

    #[test]
    fn a_reservation_can_be_activated_and_then_claimed_once() {
        let mut registry = ReadDispatchAuthorizations::default();
        let b = binding_for("t-1", "p-1");
        let d = digest(1);
        let r = registry
            .reserve(b.clone(), &d, NOW, NOW + 60_000)
            .expect("reserve");
        assert_eq!(registry.reserved(), 1);
        registry.activate(r, &b, &d, NOW).expect("activate");
        assert_eq!(registry.reserved(), 0);
        assert_eq!(registry.live(), 1);
        assert!(registry.claim(&d, NOW + 1), "the first claim wins");
        assert!(!registry.claim(&d, NOW + 2), "the second claim must fail");
        assert_eq!(registry.live(), 0);
    }

    #[test]
    fn a_reservation_that_is_released_leaves_no_authorization_and_frees_capacity() {
        let mut registry = ReadDispatchAuthorizations::default();
        let b = binding_for("t-1", "p-1");
        let d = digest(1);
        let r = registry.reserve(b, &d, NOW, NOW + 60_000).expect("reserve");
        registry.release(r);
        assert_eq!(registry.reserved(), 0);
        assert_eq!(registry.live(), 0);
        assert!(
            !registry.claim(&d, NOW),
            "a released reservation authorizes nothing"
        );
    }

    #[test]
    fn dropped_reservation_releases_only_its_slot_without_disturbing_peers() {
        let mut registry = ReadDispatchAuthorizations::default();
        let b1 = binding_for("t-1", "p-1");
        let b2 = binding_for("t-2", "p-2");
        let d1 = digest(1);
        let d2 = digest(2);

        let r1 = registry
            .reserve(b1.clone(), &d1, NOW, NOW + 60_000)
            .expect("reserve r1");
        {
            let _dropped = registry
                .reserve(b2, &d2, NOW, NOW + 60_000)
                .expect("reserve dropped");
            assert_eq!(registry.reserved(), 2);
        }
        assert_eq!(
            registry.reserved(),
            1,
            "dropping one reservation must free only that slot"
        );
        assert!(
            !registry.claim(&d2, NOW),
            "dropped reservation must never become live"
        );
        registry
            .activate(r1, &b1, &d1, NOW)
            .expect("r1 stays intact");
        assert_eq!(registry.live(), 1);
    }

    #[test]
    fn invalid_inputs_cross_registry_stale_and_revoked_activations_are_rejected() {
        let mut reg_a = ReadDispatchAuthorizations::default();
        let mut reg_b = ReadDispatchAuthorizations::default();
        let b = binding_for("t-1", "p-1");
        let d = digest(1);

        // Pre-reservation input validation never reserves capacity.
        let mut bad_task = b.clone();
        bad_task.task_id = TaskId::new("  ");
        assert!(matches!(
            reg_a.reserve(bad_task, &d, NOW, NOW + 60_000),
            Err(AuthorizationError::InvalidInput(_))
        ));
        let mut bad_cap = b.clone();
        bad_cap.capability = "filesystem/write-text".to_owned();
        assert!(matches!(
            reg_a.reserve(bad_cap, &d, NOW, NOW + 60_000),
            Err(AuthorizationError::InvalidInput(_))
        ));
        assert_eq!(
            reg_a
                .reserve(b.clone(), " ", NOW, NOW + 60_000)
                .unwrap_err(),
            AuthorizationError::InvalidInput("digest must not be empty")
        );
        assert_eq!(
            reg_a.reserve(b.clone(), &d, NOW, NOW).unwrap_err(),
            AuthorizationError::Expired
        );
        assert_eq!(reg_a.reserved(), 0);
        assert_eq!(reg_a.live(), 0);

        // Cross-registry activation fails without stealing capacity from either registry.
        let r_from_a = reg_a
            .reserve(b.clone(), &d, NOW, NOW + 60_000)
            .expect("reserve in A");
        let err = reg_b
            .activate(r_from_a, &b, &d, NOW)
            .expect_err("wrong registry must fail");
        assert_eq!(err, AuthorizationError::InvalidReservation);
        assert_eq!(reg_a.reserved(), 0, "dropped handle still cleaned up A");
        assert_eq!(reg_b.live(), 0);

        // Revoked pending reservation fails activation without creating live auth.
        let r_rev = reg_a
            .reserve(b.clone(), &d, NOW, NOW + 60_000)
            .expect("reserve");
        let proof_a = cancel_proof_for(b.task_id.as_str());
        assert_eq!(reg_a.revoke_task(&proof_a), 1);
        assert_eq!(
            reg_a.activate(r_rev, &b, &d, NOW),
            Err(AuthorizationError::InvalidReservation)
        );
        assert_eq!(reg_a.live(), 0);

        // Already-used (stale id) reservation rejection.
        let r_ok = reg_a
            .reserve(b.clone(), &d, NOW, NOW + 60_000)
            .expect("reserve");
        let stale_copy = Reservation {
            inner: Weak::clone(&r_ok.inner),
            id: r_ok.id,
            binding: b.clone(),
            digest: d.clone(),
            active: true,
        };
        reg_a.activate(r_ok, &b, &d, NOW).expect("first activate");
        assert_eq!(
            reg_a.activate(stale_copy, &b, &d, NOW),
            Err(AuthorizationError::InvalidReservation)
        );

        // Binding mismatch on activate cleans up pending slot and refuses live entry.
        let b2 = binding_for("t-2", "p-2");
        let d2 = digest(2);
        let r_mis = reg_a
            .reserve(b2.clone(), &d2, NOW, NOW + 60_000)
            .expect("reserve b2");
        let wrong = binding_for("t-other", "p-2");
        assert_eq!(
            reg_a.activate(r_mis, &wrong, &d2, NOW),
            Err(AuthorizationError::BindingMismatch)
        );
        assert_eq!(reg_a.reserved(), 0);
        assert!(!reg_a.claim(&d2, NOW));
    }

    #[test]
    fn an_expired_authorization_is_removed_and_cannot_be_claimed() {
        let mut registry = ReadDispatchAuthorizations::default();
        let b1 = binding_for("t-1", "p-1");
        let r = registry
            .reserve(b1.clone(), &digest(1), NOW, NOW + 1_000)
            .expect("reserve");
        registry
            .activate(r, &b1, &digest(1), NOW)
            .expect("activate");
        assert!(
            registry.claim(&digest(1), NOW + 999),
            "live before the expiry"
        );
        let b2 = binding_for("t-2", "p-2");
        let r = registry
            .reserve(b2.clone(), &digest(2), NOW, NOW + 1_000)
            .expect("reserve");
        registry
            .activate(r, &b2, &digest(2), NOW)
            .expect("activate");
        assert!(
            !registry.claim(&digest(2), NOW + 1_000),
            "an authorization is expired at exactly its expiry"
        );
        assert_eq!(registry.live(), 0, "an expired authorization is removed");
    }

    #[test]
    fn the_capacity_bound_is_enforced_at_two_hundred_and_fifty_six() {
        let mut registry = ReadDispatchAuthorizations::default();
        for i in 0..MAX_READ_AUTHORIZATIONS {
            let b = binding_for(&format!("t-{i}"), &format!("p-{i}"));
            let d = digest(i);
            let r = registry
                .reserve(b.clone(), &d, NOW, NOW + 60_000)
                .expect("reserve");
            registry.activate(r, &b, &d, NOW).expect("activate");
        }
        assert_eq!(registry.live(), MAX_READ_AUTHORIZATIONS);
        let extra = binding_for("t-over", "p-over");
        assert_eq!(
            registry
                .reserve(extra, &digest(MAX_READ_AUTHORIZATIONS), NOW, NOW + 60_000)
                .unwrap_err(),
            AuthorizationError::AtCapacity,
            "the two-hundred-and-fifty-seventh reservation must be refused"
        );
    }

    #[test]
    fn capacity_exhaustion_never_evicts_a_live_authorization() {
        let mut registry = ReadDispatchAuthorizations::default();
        for i in 0..MAX_READ_AUTHORIZATIONS {
            let b = binding_for(&format!("t-{i}"), &format!("p-{i}"));
            let d = digest(i);
            let r = registry
                .reserve(b.clone(), &d, NOW, NOW + 60_000)
                .expect("reserve");
            registry.activate(r, &b, &d, NOW).expect("activate");
        }
        let extra = binding_for("t-over", "p-over");
        assert!(
            registry
                .reserve(extra, &digest(MAX_READ_AUTHORIZATIONS), NOW, NOW + 60_000)
                .is_err()
        );
        assert_eq!(
            registry.live(),
            MAX_READ_AUTHORIZATIONS,
            "nothing was evicted"
        );
        // The first authorization is still claimable: it was not sacrificed to make room.
        assert!(
            registry.claim(&digest(0), NOW),
            "a live authorization must survive"
        );
    }

    #[test]
    fn a_failed_persistence_path_leaves_no_live_authorization() {
        let mut registry = ReadDispatchAuthorizations::default();
        let b = binding_for("t-1", "p-1");
        let r = registry
            .reserve(b, &digest(1), NOW, NOW + 60_000)
            .expect("reserve");
        // The approval creation failed, so the reservation is released rather than
        // activated.
        registry.release(r);
        assert_eq!(
            registry.live(),
            0,
            "a failed creation must leave nothing dispatchable"
        );
        assert!(!registry.claim(&digest(1), NOW));
    }

    #[test]
    fn a_new_registry_does_not_accept_old_digests() {
        let mut first = ReadDispatchAuthorizations::default();
        let b = binding_for("t-1", "p-1");
        let r = first
            .reserve(b.clone(), &digest(7), NOW, NOW + 60_000)
            .expect("reserve");
        first.activate(r, &b, &digest(7), NOW).expect("activate");
        assert!(
            first.claim(&digest(7), NOW),
            "the first registry authorizes it"
        );

        // A restarted daemon has an empty registry.
        let mut restarted = ReadDispatchAuthorizations::default();
        assert!(
            !restarted.claim(&digest(7), NOW),
            "a restart must invalidate the authorization"
        );
    }

    /// Capacity is refused rather than paid for by evicting a live authorisation.
    #[test]
    fn the_registry_refuses_to_issue_beyond_its_capacity() {
        let mut registry = ReadDispatchAuthorizations::default();
        for i in 0..MAX_READ_AUTHORIZATIONS {
            let b = binding_for(&format!("t-{i}"), &format!("p-{i}"));
            let d = digest(i);
            let r = registry
                .reserve(b.clone(), &d, NOW, NOW + 60_000)
                .expect("reserve");
            registry.activate(r, &b, &d, NOW).expect("activate");
        }
        assert_eq!(registry.live(), MAX_READ_AUTHORIZATIONS);
        // The next one is refused, and nothing already live is disturbed.
        let extra = binding_for("t-over", "p-over");
        assert_eq!(
            registry
                .reserve(extra, &digest(MAX_READ_AUTHORIZATIONS), NOW, NOW + 60_000)
                .unwrap_err(),
            AuthorizationError::AtCapacity,
            "the registry must refuse rather than evict"
        );
        assert_eq!(
            registry.live(),
            MAX_READ_AUTHORIZATIONS,
            "a refused reservation must evict nothing"
        );
        assert!(
            registry.claim(&digest(0), NOW),
            "an authorisation that was already live must survive a refused reservation"
        );
    }

    #[test]
    fn an_unregistered_digest_is_never_authorized() {
        let mut registry = ReadDispatchAuthorizations::default();
        assert!(!registry.claim(&digest(99), NOW));
    }

    #[test]
    fn spend_hold_serializes_concurrent_consumers_supports_rollback_and_consumes_once() {
        let registry = Arc::new(Mutex::new(ReadDispatchAuthorizations::default()));
        let b = binding_for("t-race", "p-race");
        let d = digest(42);
        {
            let mut reg = registry.lock().expect("lock");
            let r = reg
                .reserve(b.clone(), &d, NOW, NOW + 60_000)
                .expect("reserve");
            reg.activate(r, &b, &d, NOW).expect("activate");

            // Rollback path preserves live authorization while exclusive hold prevents re-entry.
            {
                let hold = reg.begin_consume(&d, &b, NOW + 1).expect("initial hold");
                // While `hold` borrows `&mut reg`, calling `reg.begin_consume` or
                // `reg.revoke_task` cannot even compile. Dropping/rolling back releases `in_flight`.
                hold.rollback();
            }
            assert!(reg.has_live_for_proposal(&d, &b, NOW + 1));

            // Wrong binding does not consume and is rejected.
            let mut wrong_task = b.clone();
            wrong_task.task_id = TaskId::new("t-other");
            assert_eq!(
                reg.begin_consume(&d, &wrong_task, NOW + 2).unwrap_err(),
                AuthorizationError::BindingMismatch
            );
        }

        // Real concurrent race through a shared mutex boundary (`governed` model):
        // multiple threads attempt begin_consume + commit.
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let reg1 = Arc::clone(&registry);
        let reg2 = Arc::clone(&registry);
        let bar1 = Arc::clone(&barrier);
        let bar2 = Arc::clone(&barrier);
        let b1 = b.clone();
        let b2 = b.clone();
        let d1 = d.clone();
        let d2 = d.clone();
        let t1 = std::thread::spawn(move || {
            bar1.wait();
            let mut reg = reg1.lock().expect("lock");
            reg.begin_consume(&d1, &b1, NOW + 3).map(|hold| {
                std::thread::sleep(std::time::Duration::from_millis(10));
                hold.commit();
            })
        });
        let t2 = std::thread::spawn(move || {
            bar2.wait();
            let mut reg = reg2.lock().expect("lock");
            reg.begin_consume(&d2, &b2, NOW + 3).map(|hold| {
                std::thread::sleep(std::time::Duration::from_millis(10));
                hold.commit();
            })
        });
        let r1 = t1.join().expect("thread 1");
        let r2 = t2.join().expect("thread 2");
        let ok_count = [r1.is_ok(), r2.is_ok()]
            .into_iter()
            .filter(|ok| *ok)
            .count();
        assert_eq!(ok_count, 1, "exactly one consumer wins: {r1:?} / {r2:?}");
        let mut reg = registry.lock().expect("lock");
        assert_eq!(reg.live(), 0);
        assert_eq!(
            reg.begin_consume(&d, &b, NOW + 4).unwrap_err(),
            AuthorizationError::NotAuthorized
        );
    }

    #[test]
    fn durable_cancel_proof_and_in_flight_defense_enforce_synchronization_invariants() {
        // 1. Non-cancelled task rows cannot mint DurableCancelProof.
        let uncancelled = task_row("task-live", TaskState::WaitingForUser, None);
        assert_eq!(
            DurableCancelProof::verify_durable_cancellation(&uncancelled).unwrap_err(),
            AuthorizationError::NotAuthorized
        );
        let cancel_requested = task_row("task-live", TaskState::WaitingForUser, Some(NOW + 5));
        assert!(DurableCancelProof::verify_durable_cancellation(&cancel_requested).is_ok());
        let cancelled = task_row("task-live", TaskState::Cancelled, None);
        assert!(DurableCancelProof::verify_durable_cancellation(&cancelled).is_ok());

        // 2. Inner defense-in-depth never deletes a live entry marked `in_flight`,
        // and `retire_wall_expired` refuses binding mismatches and in-flight entries.
        let mut registry = ReadDispatchAuthorizations::default();
        let b_in_flight = binding_for("task-flight", "p-flight");
        let d_in_flight = digest(71);
        let b_other = binding_for("task-flight", "p-other");
        let d_other = digest(72);

        let r1 = registry
            .reserve(b_in_flight.clone(), &d_in_flight, NOW, NOW + 60_000)
            .expect("reserve 1");
        registry
            .activate(r1, &b_in_flight, &d_in_flight, NOW)
            .expect("activate 1");
        let r2 = registry
            .reserve(b_other.clone(), &d_other, NOW, NOW + 60_000)
            .expect("reserve 2");
        registry
            .activate(r2, &b_other, &d_other, NOW)
            .expect("activate 2");

        // `retire_wall_expired` rejects wrong binding without deleting either authorization.
        assert_eq!(
            registry
                .retire_wall_expired(&d_in_flight, &b_other)
                .unwrap_err(),
            AuthorizationError::BindingMismatch
        );
        assert!(registry.has_live_for_proposal(&d_in_flight, &b_in_flight, NOW));

        {
            let hold = registry
                .begin_consume(&d_in_flight, &b_in_flight, NOW + 1)
                .expect("hold");
            // Even attempting `retire_wall_expired` on an in-flight entry is refused without removing it.
            {
                let mut inner = hold.registry.inner.lock().expect("lock inner");
                assert!(
                    inner
                        .live
                        .get(&d_in_flight)
                        .is_some_and(|e| e.in_flight.is_some())
                );
                // Even calling the inner map revocation directly preserves the in-flight entry
                // while removing non-in-flight entries for the same task.
                let removed = inner.revoke_task_inner(&TaskId::new("task-flight"));
                assert_eq!(removed, 1, "only non-in-flight entry removed");
            }
            hold.commit();
        }
        // Check `retire_wall_expired` refuses `AuthorizationError::InFlight` directly when `in_flight` is set.
        let r3 = registry
            .reserve(b_in_flight.clone(), &digest(73), NOW, NOW + 60_000)
            .expect("reserve 3");
        registry
            .activate(r3, &b_in_flight, &digest(73), NOW)
            .expect("activate 3");
        {
            let mut inner = registry.inner.lock().expect("lock inner");
            inner.live.get_mut(&digest(73)).expect("entry").in_flight = Some(999);
        }
        assert_eq!(
            registry
                .retire_wall_expired(&digest(73), &b_in_flight)
                .unwrap_err(),
            AuthorizationError::InFlight
        );
        assert!(registry.has_live_for_proposal(&digest(73), &b_in_flight, NOW));
        assert_eq!(registry.live(), 1);
    }

    #[test]
    fn revoke_task_invalidates_only_target_task_and_is_idempotent() {
        let mut registry = ReadDispatchAuthorizations::default();
        let t_target = TaskId::new("task-a");
        let t_other = TaskId::new("task-b");
        let proof_a = cancel_proof_for(t_target.as_str());

        let ba_live = binding_for("task-a", "p-a1");
        let ba_pend = binding_for("task-a", "p-a2");
        let bb_live = binding_for("task-b", "p-b1");
        let bb_pend = binding_for("task-b", "p-b2");

        let r_al = registry
            .reserve(ba_live.clone(), &digest(10), NOW, NOW + 60_000)
            .expect("reserve al");
        registry
            .activate(r_al, &ba_live, &digest(10), NOW)
            .expect("activate al");
        let r_ap = registry
            .reserve(ba_pend.clone(), &digest(11), NOW, NOW + 60_000)
            .expect("reserve ap");

        let r_bl = registry
            .reserve(bb_live.clone(), &digest(20), NOW, NOW + 60_000)
            .expect("reserve bl");
        registry
            .activate(r_bl, &bb_live, &digest(20), NOW)
            .expect("activate bl");
        let r_bp = registry
            .reserve(bb_pend.clone(), &digest(21), NOW, NOW + 60_000)
            .expect("reserve bp");

        assert_eq!(registry.revoke_task(&proof_a), 2);
        assert_eq!(registry.revoke_task(&proof_a), 0);
        assert_eq!(
            registry.activate(r_ap, &ba_pend, &digest(11), NOW),
            Err(AuthorizationError::InvalidReservation)
        );
        assert!(!registry.has_live_for_proposal(&digest(10), &ba_live, NOW));

        // Task B live and pending entries remain intact.
        assert!(registry.has_live_for_proposal(&digest(20), &bb_live, NOW));
        registry
            .activate(r_bp, &bb_pend, &digest(21), NOW)
            .expect("task B pending reservation survives");
        assert!(registry.has_live_for_proposal(&digest(21), &bb_pend, NOW));
        assert_ne!(t_target, t_other);
    }
}
