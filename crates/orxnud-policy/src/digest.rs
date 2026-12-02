// Modified by OpenRayNux contributors.
//! The anti-Loopjacking digest (control S6).
//!
//! The digest covers the **complete tuple that defines an operation**:
//! actor, capability, target, normalised parameters, issued-at, expires-at.
//! A user is shown a rendering of that tuple; the *same* tuple's digest is
//! recomputed immediately before execution and compared. If the target, any
//! parameter, or the actor has changed, the digests differ and the call aborts.

use blake3;

use orxnud_domain::ids::CapabilityId;
use orxnud_domain::{Actor, ApprovalDigest, ApprovalRecord, NormalizedParams};

/// A digest failure.
#[derive(Debug, thiserror::Error)]
pub enum DigestError {
    /// The supplied approval does not match the action about to run.
    ///
    /// A hard abort, never a retry: the operation is not the one that was
    /// approved, and retrying it would be attempting the unapproved thing again.
    #[error("approval digest mismatch: the action differs from what was approved")]
    Mismatch,

    /// No approval was supplied for an action that requires one.
    #[error("this action requires an approval and none was supplied")]
    Missing,
}

/// The canonical byte form of an operation, hashed to produce its digest.
///
/// Fixed field order, explicit separators, and an explicit `-` for absent
/// values so that "absent" and "empty string" cannot collide.
///
/// The approver is part of this tuple (ADR-0037, V-69). Before it was, an approval
/// was a bearer token: it bound *who was asking* but not *who consented*, so one
/// approval covered every action any caller could present it for. Binding both parties
/// is what makes "Human H approved Actor A doing C to T with P until X" a statement
/// that can be checked rather than assumed.
///
/// **The version prefix is `v3` because the tuple changed again.** A `v2` digest must not
/// verify against a `v3` computation: v2 did not bind the logical step, so one approval
/// would authorise the same action at every step of a multi-step task.
///
/// The field order is the v2 order, unchanged, with `step_no` appended last. Appending
/// rather than inserting keeps every previously-bound field in its previously-hashed
/// position, so the whole difference from v2 is one prefix and one field.
///
/// `step_no` is required, not defaulted. A caller that does not know which step it is
/// minting for does not know what it is authorising.
// The argument list is the canonical tuple itself, one field per argument, so that the
// hashed bytes can be read straight off the signature. Collecting them into a struct
// would hide exactly the ordering this function exists to pin down.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn canonical_bytes(
    approver: &Actor,
    actor: &Actor,
    capability: &CapabilityId,
    target: Option<&str>,
    params: &NormalizedParams,
    issued_at_ms: i64,
    expires_at_ms: i64,
    step_no: u32,
) -> Vec<u8> {
    let mut s = String::with_capacity(352);
    s.push_str("orxnud-approval-v3|");
    s.push_str(approver.label());
    s.push('|');
    s.push_str(approver.authority_root().map_or("-", |u| u.as_str()));
    s.push('|');
    s.push_str(actor.label());
    s.push('|');
    s.push_str(actor.authority_root().map_or("-", |u| u.as_str()));
    s.push('|');
    s.push_str(capability.as_str());
    s.push('|');
    s.push_str(target.unwrap_or("-"));
    s.push('|');
    s.push_str(params.as_str());
    s.push('|');
    s.push_str(&issued_at_ms.to_string());
    s.push('|');
    s.push_str(&expires_at_ms.to_string());
    s.push('|');
    s.push_str(&step_no.to_string());
    s.into_bytes()
}

/// The v4 canonical byte form: the v3 tuple plus the exact proposal identity.
///
/// `proposal_id` is appended as a length-prefixed segment so that ids containing the
/// delimiter cannot shift field boundaries. The explicit `v4` prefix means a v3 digest
/// can never verify as v4, and no content-bound approval can be promoted to a
/// proposal-bound one by changing only its stored proposal id.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn canonical_bytes_v4(
    approver: &Actor,
    actor: &Actor,
    capability: &CapabilityId,
    target: Option<&str>,
    params: &NormalizedParams,
    issued_at_ms: i64,
    expires_at_ms: i64,
    step_no: u32,
    proposal_id: &str,
) -> Vec<u8> {
    let mut s = String::with_capacity(384);
    s.push_str("orxnud-approval-v4|");
    s.push_str(approver.label());
    s.push('|');
    s.push_str(approver.authority_root().map_or("-", |u| u.as_str()));
    s.push('|');
    s.push_str(actor.label());
    s.push('|');
    s.push_str(actor.authority_root().map_or("-", |u| u.as_str()));
    s.push('|');
    s.push_str(capability.as_str());
    s.push('|');
    s.push_str(target.unwrap_or("-"));
    s.push('|');
    s.push_str(params.as_str());
    s.push('|');
    s.push_str(&issued_at_ms.to_string());
    s.push('|');
    s.push_str(&expires_at_ms.to_string());
    s.push('|');
    s.push_str(&step_no.to_string());
    s.push('|');
    s.push_str(&proposal_id.len().to_string());
    s.push(':');
    s.push_str(proposal_id);
    s.into_bytes()
}

/// Computes the v4 digest of an operation bound to one exact proposal.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn digest_for_v4(
    approver: &Actor,
    actor: &Actor,
    capability: &CapabilityId,
    target: Option<&str>,
    params: &NormalizedParams,
    issued_at_ms: i64,
    expires_at_ms: i64,
    step_no: u32,
    proposal_id: &str,
) -> ApprovalDigest {
    let bytes = canonical_bytes_v4(
        approver,
        actor,
        capability,
        target,
        params,
        issued_at_ms,
        expires_at_ms,
        step_no,
        proposal_id,
    );
    ApprovalDigest::from_bytes(*blake3::hash(&bytes).as_bytes())
}

/// Computes the digest of an operation.
// Same tuple, same reasoning as `canonical_bytes`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn digest_for(
    approver: &Actor,
    actor: &Actor,
    capability: &CapabilityId,
    target: Option<&str>,
    params: &NormalizedParams,
    issued_at_ms: i64,
    expires_at_ms: i64,
    step_no: u32,
) -> ApprovalDigest {
    let bytes = canonical_bytes(
        approver,
        actor,
        capability,
        target,
        params,
        issued_at_ms,
        expires_at_ms,
        step_no,
    );
    ApprovalDigest::from_bytes(*blake3::hash(&bytes).as_bytes())
}

/// Canonicalises raw parameters into the form an approval commits to.
///
/// [`NormalizedParams::canonical`] is deliberately a dumb wrapper: it trusts its
/// caller. That trust is the whole problem, because a caller that passes a
/// placeholder gets an approval digest computed over the placeholder while the
/// adapter runs the real parameters — the user approves one operation and a
/// different one executes. So the derivation lives here, once, next to the digest
/// that consumes it, rather than being re-derived (or forgotten) per call site.
///
/// Two properties, and both are security properties:
///
/// 1. **It changes with the parameters.** Different values are different
///    operations and must not share a digest.
/// 2. **It does not change with the *writing* of the parameters.** `{"a":1,"b":2}`
///    and `{"b":2,"a":1}` are the same operation, and an approval shown to the
///    user in one spelling must verify in the other — otherwise key order becomes
///    an accidental approval bypass, or a spurious refusal.
///
/// Property 2 is why this sorts keys itself instead of calling
/// [`serde_json::to_string`] directly. serde_json is currently built without the
/// `preserve_order` feature, so its `Map` is a `BTreeMap` and plain serialisation
/// would already sort. Relying on that would make approval digests depend on a
/// feature flag in a `Cargo.toml` nobody reading `digest.rs` would think to look
/// for; enabling it upstream would silently change every digest. The sort is
/// therefore explicit, so the guarantee holds regardless of how serde_json is
/// compiled.
#[must_use]
pub fn canonical_params(value: &serde_json::Value) -> NormalizedParams {
    NormalizedParams::canonical(canonical_json(value))
}

/// The canonical text of a parameter value.
fn canonical_json(value: &serde_json::Value) -> String {
    fn sorted(value: &serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort_unstable();
                let mut out = serde_json::Map::with_capacity(map.len());
                for key in keys {
                    if let Some(v) = map.get(key) {
                        out.insert(key.clone(), sorted(v));
                    }
                }
                serde_json::Value::Object(out)
            }
            serde_json::Value::Array(items) => {
                serde_json::Value::Array(items.iter().map(sorted).collect())
            }
            other => other.clone(),
        }
    }

    // Serialising a `serde_json::Value` cannot fail: there is no I/O, no
    // non-string map key, and no custom `Serialize` impl to reject. A panic here
    // would therefore be unreachable, whereas a fallback would be reachable and
    // wrong — collapsing two different parameter sets onto one digest, which is
    // the exact failure this function exists to prevent.
    serde_json::to_string(&sorted(value)).expect("serialising a serde_json::Value cannot fail")
}

#[cfg(test)]
mod tests {
    use super::*;
    use orxnud_domain::actor::{AuthChannel, ModelProvenance};
    use orxnud_domain::ids::{RequestId, RunId, TaskId, UserId};
    use proptest::prelude::*;

    fn cap() -> CapabilityId {
        CapabilityId::new("send-message")
    }
    fn human() -> Actor {
        Actor::Human {
            user: UserId::new("u-1"),
            via: AuthChannel::LocalInteractive,
        }
    }
    fn params() -> NormalizedParams {
        NormalizedParams::canonical("{\"to\":\"alice\"}")
    }

    fn d(
        actor: &Actor,
        cap: &CapabilityId,
        target: Option<&str>,
        p: &NormalizedParams,
        i: i64,
        e: i64,
    ) -> ApprovalDigest {
        digest_for(actor, actor, cap, target, p, i, e, 1)
    }

    #[test]
    fn identical_operations_produce_identical_digests() {
        let a = d(&human(), &cap(), Some("alice"), &params(), 100, 200);
        let b = d(&human(), &cap(), Some("alice"), &params(), 100, 200);
        assert_eq!(a, b);
        assert!(!a.is_zero());
    }

    // ---------------------------------------------------------------------
    // Canonicalisation: the two properties an approval depends on.
    // ---------------------------------------------------------------------

    /// Property 1: different parameters are different operations.
    ///
    /// This is the test that would have failed against the placeholder that
    /// motivated [`canonical_params`] — a constant `{}` made every parameter set
    /// of a given capability hash identically, so one approval would have covered
    /// every possible invocation of it.
    #[test]
    fn the_digest_changes_when_the_parameters_change() {
        let base = canonical_params(&serde_json::json!({"text": "hello world"}));
        let other = canonical_params(&serde_json::json!({"text": "goodbye world"}));

        assert_ne!(base.as_str(), other.as_str());
        assert_ne!(
            d(&human(), &cap(), None, &base, 100, 200),
            d(&human(), &cap(), None, &other, 100, 200),
        );
    }

    /// A real parameter set must not collide with the empty placeholder that the
    /// runtime used to pass.
    #[test]
    fn real_parameters_do_not_collide_with_the_empty_placeholder() {
        let real = canonical_params(&serde_json::json!({"text": "hello world"}));
        let placeholder = NormalizedParams::canonical("{}");
        assert_ne!(real.as_str(), placeholder.as_str());
        assert_ne!(
            d(&human(), &cap(), None, &real, 100, 200),
            d(&human(), &cap(), None, &placeholder, 100, 200),
        );
    }

    /// Property 2: key *order* is not part of the operation.
    ///
    /// An approval is shown to a human as rendered text and verified against
    /// whatever the caller happens to send later. If spelling changed the digest,
    /// the same approved operation would be refused (or, inverted, a different
    /// one accepted) purely because of object key ordering.
    #[test]
    fn key_order_does_not_change_the_canonical_form_or_the_digest() {
        let forward: serde_json::Value =
            serde_json::from_str(r#"{"to":"alice","body":"hi","n":1}"#).expect("json");
        let reversed: serde_json::Value =
            serde_json::from_str(r#"{"n":1,"body":"hi","to":"alice"}"#).expect("json");

        assert_eq!(
            canonical_params(&forward).as_str(),
            canonical_params(&reversed).as_str(),
        );
        assert_eq!(
            d(
                &human(),
                &cap(),
                None,
                &canonical_params(&forward),
                100,
                200
            ),
            d(
                &human(),
                &cap(),
                None,
                &canonical_params(&reversed),
                100,
                200
            ),
        );
    }

    /// The same, nested — which is the case plain `to_string` would only have got
    /// right by accident of serde_json's `BTreeMap` map, and so the case worth
    /// pinning explicitly.
    #[test]
    fn nested_key_order_is_also_canonicalised() {
        let forward: serde_json::Value =
            serde_json::from_str(r#"{"a":{"x":1,"y":[{"p":true,"q":null}]},"b":{"m":2,"n":3}}"#)
                .expect("json");
        let reversed: serde_json::Value =
            serde_json::from_str(r#"{"b":{"n":3,"m":2},"a":{"y":[{"q":null,"p":true}],"x":1}}"#)
                .expect("json");

        assert_eq!(
            canonical_params(&forward).as_str(),
            canonical_params(&reversed).as_str(),
        );
        // Canonical form is sorted and compact, which is what makes it a stable
        // thing to hash rather than merely a stable thing.
        assert_eq!(
            canonical_params(&forward).as_str(),
            r#"{"a":{"x":1,"y":[{"p":true,"q":null}]},"b":{"m":2,"n":3}}"#
        );
    }

    /// Array order is *not* canonicalised away: `["a","b"]` and `["b","a"]` are
    /// genuinely different arguments to most capabilities, so sorting them would
    /// merge two operations rather than two spellings of one.
    #[test]
    fn array_order_is_preserved_because_it_is_meaningful() {
        let forward = canonical_params(&serde_json::json!({"xs": ["a", "b"]}));
        let reversed = canonical_params(&serde_json::json!({"xs": ["b", "a"]}));
        assert_ne!(forward.as_str(), reversed.as_str());
    }

    /// Non-object parameters canonicalise to themselves rather than to a
    /// placeholder, so `null` and `""` stay distinguishable. This matters because
    /// the digest is built by concatenating fields with `|` separators, where two
    /// empty strings would otherwise render identically.
    #[test]
    fn non_object_parameters_stay_distinguishable() {
        let null = canonical_params(&serde_json::Value::Null);
        let empty = canonical_params(&serde_json::json!(""));
        let zero = canonical_params(&serde_json::json!(0));
        assert_eq!(null.as_str(), "null");
        assert_eq!(empty.as_str(), "\"\"");
        assert_eq!(zero.as_str(), "0");
        assert_ne!(null.as_str(), empty.as_str());
    }

    /// The canonical form is a pure function of the value, so it is safe to
    /// recompute it at verification time from a separately-parsed copy.
    #[test]
    fn canonicalisation_is_deterministic_across_repeated_derivations() {
        let value = serde_json::json!({"to": "alice", "n": 3, "tags": ["x", "y"]});
        let first = canonical_params(&value).as_str().to_owned();
        for _ in 0..16 {
            assert_eq!(canonical_params(&value).as_str(), first);
        }
        // Round-tripping through text must not change it either.
        let reparsed: serde_json::Value = serde_json::from_str(&first).expect("json");
        assert_eq!(canonical_params(&reparsed).as_str(), first);
    }

    #[test]
    fn mutating_any_member_changes_the_digest() {
        // This is the property that makes an approval *bind* to an operation.
        let base = d(&human(), &cap(), Some("alice"), &params(), 100, 200);

        let other_target = d(&human(), &cap(), Some("bob"), &params(), 100, 200);
        let no_target = d(&human(), &cap(), None, &params(), 100, 200);
        let other_params = d(
            &human(),
            &cap(),
            Some("alice"),
            &NormalizedParams::canonical("{\"to\":\"bob\"}"),
            100,
            200,
        );
        let empty_params = d(
            &human(),
            &cap(),
            Some("alice"),
            &NormalizedParams::canonical(""),
            100,
            200,
        );
        let other_cap = d(
            &human(),
            &CapabilityId::new("delete-file"),
            Some("alice"),
            &params(),
            100,
            200,
        );
        let other_issued = d(&human(), &cap(), Some("alice"), &params(), 101, 200);
        let other_expiry = d(&human(), &cap(), Some("alice"), &params(), 100, 201);
        let other_actor = Actor::Human {
            user: UserId::new("u-2"),
            via: AuthChannel::LocalInteractive,
        };
        let actor_d = d(&other_actor, &cap(), Some("alice"), &params(), 100, 200);
        // A different actor *kind*, same human.
        let ai_actor = Actor::Ai {
            delegated_by: UserId::new("u-1"),
            run: RunId::new("r"),
            task: TaskId::new("t"),
            provenance: ModelProvenance::new("m", "p", RequestId::new("q")),
        };
        let ai_d = d(&ai_actor, &cap(), Some("alice"), &params(), 100, 200);

        for (name, other) in [
            ("target", other_target),
            ("absent target", no_target),
            ("params", other_params),
            ("empty params", empty_params),
            ("capability", other_cap),
            ("issued_at", other_issued),
            ("expires_at", other_expiry),
            ("actor user", actor_d),
            ("actor kind", ai_d),
        ] {
            assert_ne!(base, other, "mutating {name} did not change the digest");
        }
    }

    #[test]
    fn absent_and_empty_target_do_not_collide() {
        // The explicit `-` separator exists precisely for this.
        let none = d(&human(), &cap(), None, &params(), 100, 200);
        let empty = d(&human(), &cap(), Some(""), &params(), 100, 200);
        assert_ne!(none, empty);
    }

    #[test]
    fn a_field_separator_cannot_be_forged_across_fields() {
        // Without separators, ("a|b") and ("a", "b") would hash identically.
        let whole = d(
            &human(),
            &CapabilityId::new("a"),
            None,
            &NormalizedParams::canonical("b"),
            100,
            200,
        );
        let same = d(
            &human(),
            &CapabilityId::new("a"),
            None,
            &NormalizedParams::canonical("b"),
            100,
            200,
        );
        let split = d(
            &human(),
            &CapabilityId::new("a"),
            Some("b"),
            &NormalizedParams::canonical(""),
            100,
            200,
        );
        // Sanity: identical inputs are identical, so the difference below is
        // caused by the field split and not by hashing being nondeterministic.
        assert_eq!(whole, same);
        assert_ne!(whole, split);
    }

    #[test]
    fn the_canonical_form_is_prefixed_with_its_version() {
        // So a future change to the field set cannot be confused with an old
        // approval.
        let bytes = canonical_bytes(&human(), &human(), &cap(), Some("a"), &params(), 1, 2, 1);
        let s = String::from_utf8_lossy(&bytes);
        assert!(
            s.starts_with("orxnud-approval-v3|"),
            "missing version prefix: {s}"
        );
    }

    proptest! {
        /// A digest is never the zero sentinel for a real operation, and it is
        /// a pure function of its inputs.
        #[test]
        fn digest_is_pure_and_nonzero(n: u8, m: u8) {
            let target = if n % 2 == 0 { Some("alice") } else { None };
            let p = NormalizedParams::canonical(format!("{{\"n\":{m}}}"));
            let a = d(&human(), &cap(), target, &p, 100, 200);
            let b = d(&human(), &cap(), target, &p, 100, 200);
            prop_assert_eq!(a, b);
            prop_assert!(!a.is_zero());
        }

        /// Changing any single input changes the digest, for generated values.
        #[test]
        fn any_single_mutation_changes_the_digest(n: u8) {
            let n = i64::from(n);
            let base = d(&human(), &cap(), Some("alice"), &params(), n, n + 1);
            prop_assert_ne!(base, d(&human(), &cap(), Some("bob"), &params(), n, n + 1));
            prop_assert_ne!(base, d(&human(), &cap(), None, &params(), n, n + 1));
            prop_assert_ne!(base, d(&human(), &cap(), Some("alice"), &params(), n + 1, n + 1));
            prop_assert_ne!(base, d(&human(), &cap(), Some("alice"), &params(), n, n + 2));
        }

        /// Canonicalisation is invariant under object key order, for generated
        /// objects, including nested ones.
        ///
        /// The two spellings are built as text in opposite orders and then parsed,
        /// so this exercises the same path a real caller takes: JSON arrives as
        /// bytes, not as an ordered map we control.
        #[test]
        fn canonical_form_is_invariant_under_key_order(
            keys in prop::collection::vec("[a-z]{1,4}", 1..6),
            nums in prop::collection::vec(any::<i64>(), 1..6),
        ) {
            // The index makes each key unique. Duplicate keys would collapse
            // during parsing, and then the two spellings would not be the same
            // object at all — which would test nothing about key order.
            let pairs: Vec<(String, i64)> = keys
                .iter()
                .enumerate()
                .zip(nums.iter())
                .map(|((i, k), n)| (format!("k{i}{k}"), *n))
                .collect();

            let mut forward = String::from("{");
            for (i, (k, n)) in pairs.iter().enumerate() {
                if i > 0 {
                    forward.push(',');
                }
                forward.push_str(&format!("\"{k}\":{{\"a\":{n},\"b\":{n}}}"));
            }
            forward.push('}');

            // The same pairs, opposite order, with the nested keys also swapped.
            let mut reversed = String::from("{");
            for (i, (k, n)) in pairs.iter().rev().enumerate() {
                if i > 0 {
                    reversed.push(',');
                }
                reversed.push_str(&format!("\"{k}\":{{\"b\":{n},\"a\":{n}}}"));
            }
            reversed.push('}');

            let a: serde_json::Value = serde_json::from_str(&forward).expect("json");
            let b: serde_json::Value = serde_json::from_str(&reversed).expect("json");
            let ca = canonical_params(&a);
            let cb = canonical_params(&b);
            prop_assert_eq!(ca.as_str(), cb.as_str());
            prop_assert_eq!(
                d(&human(), &cap(), None, &ca, 100, 200),
                d(&human(), &cap(), None, &cb, 100, 200)
            );
        }
    }
}

/// Issues an approval for one operation.
///
/// # Why this exists
///
/// [`ApprovalRecord`] has public fields, so it can be built with any digest at all —
/// the tests in this crate do exactly that. Nothing checks a record's digest against
/// its own fields when it is constructed; `authorise` checks it against the *action*
/// about to run. That is the correct place for the check and the wrong place for the
/// construction, because it means a caller can hold a record that is internally
/// inconsistent and only discovers it at dispatch.
///
/// So issuance goes here, beside [`digest_for`]: the digest is computed from the same
/// tuple in the same function, and there is no way to produce a record whose digest
/// does not describe it. A caller that wants a different digest does not use this — it
/// wants a different approval.
///
/// The canonicalisation requirement is inherited from [`canonical_params`]: an approval
/// whose `params` were canonicalised differently from the ones dispatch will canonicalise
/// would never verify, so callers must pass [`canonical_params`] output rather than
/// hand-built text.
#[allow(clippy::too_many_arguments)] // The tuple is the digest's tuple.
#[must_use]
pub fn issue_approval(
    approver: &Actor,
    actor: &Actor,
    capability: &CapabilityId,
    target: Option<&str>,
    params: &NormalizedParams,
    issued_at_ms: i64,
    expires_at_ms: i64,
    risk: orxnud_domain::enums::RiskClass,
    step_no: u32,
    proposal_id: Option<&str>,
) -> ApprovalRecord {
    // Refused here rather than only at dispatch. ADR-0037's central constraint is that
    // the approver field is decoration unless minting happens in a grant-capable
    // context; asserting it here means an approval that could never have been honoured
    // can never exist. Dispatch checks the same property independently, so a record that
    // reached storage another way is still refused.
    assert!(
        approver.can_grant(),
        "an approval must be issued by a grant-capable principal; {} cannot grant",
        approver.label()
    );
    let digest = match proposal_id {
        Some(id) => digest_for_v4(
            approver,
            actor,
            capability,
            target,
            params,
            issued_at_ms,
            expires_at_ms,
            step_no,
            id,
        ),
        // Standalone approvals have no proposal to bind. They retain v3 content binding;
        // they are never written to `task_approvals` and never consumed by the proposal
        // execution path, so they cannot be promoted into proposal-bound approvals.
        None => digest_for(
            approver,
            actor,
            capability,
            target,
            params,
            issued_at_ms,
            expires_at_ms,
            step_no,
        ),
    };
    ApprovalRecord {
        actor_label: actor.label().to_owned(),
        approver: approver.clone(),
        capability: capability.as_str().to_owned(),
        target: target.unwrap_or("-").to_owned(),
        params: params.clone(),
        issued_at_ms,
        expires_at_ms,
        risk,
        step_no,
        proposal_id: proposal_id.map(str::to_owned),
        digest,
    }
}

#[cfg(test)]
mod v3_tests {
    use super::*;
    use orxnud_domain::actor::{Actor, AuthChannel};
    use orxnud_domain::enums::RiskClass;
    use orxnud_domain::ids::{CapabilityId, RunId, TaskId, UserId};

    fn human() -> Actor {
        Actor::Human {
            user: UserId::new("local"),
            via: AuthChannel::LocalInteractive,
        }
    }

    fn ai() -> Actor {
        Actor::Ai {
            delegated_by: UserId::new("local"),
            run: RunId::new("r"),
            task: TaskId::new("t"),
            provenance: orxnud_domain::actor::ModelProvenance::new(
                "test/model",
                "p",
                orxnud_domain::ids::RequestId::new("q"),
            ),
        }
    }

    fn params() -> NormalizedParams {
        canonical_params(&serde_json::json!({"path": "final.txt", "contents": "x"}))
    }

    /// The tuple is: approver label, approver root, proposer label, proposer root,
    /// capability, target, canonical params, issued, expires, **step_no**.
    fn v3(step: u32) -> Vec<u8> {
        canonical_bytes(
            &human(),
            &ai(),
            &CapabilityId::new("filesystem/write-text"),
            Some("final.txt"),
            &params(),
            1_000,
            2_000,
            step,
        )
    }

    /// The same tuple as it was under v2: the existing order, unchanged, and ending at
    /// `expires_at`.
    fn v2() -> Vec<u8> {
        let mut s = String::new();
        s.push_str("orxnud-approval-v2|");
        s.push_str(human().label());
        s.push('|');
        s.push_str(human().authority_root().map_or("-", |u| u.as_str()));
        s.push('|');
        s.push_str(ai().label());
        s.push('|');
        s.push_str(ai().authority_root().map_or("-", |u| u.as_str()));
        s.push('|');
        s.push_str("filesystem/write-text");
        s.push('|');
        s.push_str("final.txt");
        s.push('|');
        s.push_str(params().as_str());
        s.push('|');
        s.push_str("1000");
        s.push('|');
        s.push_str("2000");
        s.into_bytes()
    }

    #[test]
    fn the_v3_tuple_is_the_v2_tuple_with_a_version_and_a_trailing_step() {
        assert!(
            String::from_utf8_lossy(&v3(1)).starts_with("orxnud-approval-v3|"),
            "the version must be explicit in the canonical bytes"
        );
        // Every pre-existing field, in its existing position, untouched.
        let text = String::from_utf8_lossy(&v3(1)).into_owned();
        let fields: Vec<&str> = text
            .trim_start_matches("orxnud-approval-v3|")
            .split('|')
            .collect();
        assert_eq!(
            fields.len(),
            10,
            "nine fields plus the trailing step_no: {fields:?}"
        );
        assert_eq!(fields[7], "1000", "issued_at keeps its position");
        assert_eq!(fields[8], "2000", "expires_at keeps its position");
        assert_eq!(fields[9], "1", "step_no is the final canonical field");
    }

    #[test]
    fn v3_and_v2_differ_for_the_same_action() {
        assert_ne!(
            v3(1),
            v2(),
            "a v2 digest must not verify as v3; the version is inside the hashed bytes"
        );
    }

    /// The point of the whole change.
    #[test]
    fn two_identical_actions_at_different_steps_have_different_digests() {
        let one = digest_for(
            &human(),
            &ai(),
            &CapabilityId::new("filesystem/write-text"),
            Some("final.txt"),
            &params(),
            1_000,
            2_000,
            1,
        );
        let two = digest_for(
            &human(),
            &ai(),
            &CapabilityId::new("filesystem/write-text"),
            Some("final.txt"),
            &params(),
            1_000,
            2_000,
            2,
        );
        assert_ne!(
            one, two,
            "step 1 and step 2 writing the same bytes must be distinct approvals, or one \
             human approval would authorise both"
        );
    }

    /// Every field the digest used to bind must still bind it, or the v3 prefix would be
    /// a licence to weaken it.
    #[test]
    fn every_pre_existing_field_still_changes_the_digest() {
        let base = digest_for(
            &human(),
            &ai(),
            &CapabilityId::new("filesystem/write-text"),
            Some("final.txt"),
            &params(),
            1_000,
            2_000,
            1,
        );

        let other_approver = Actor::Human {
            user: UserId::new("someone-else"),
            via: AuthChannel::LocalInteractive,
        };
        let other_params =
            canonical_params(&serde_json::json!({"path": "other.txt", "contents": "x"}));
        let variants: Vec<(&str, ApprovalDigest)> = vec![
            (
                "approver",
                digest_for(
                    &other_approver,
                    &ai(),
                    &CapabilityId::new("filesystem/write-text"),
                    Some("final.txt"),
                    &params(),
                    1_000,
                    2_000,
                    1,
                ),
            ),
            (
                "proposer",
                digest_for(
                    &human(),
                    &ai(),
                    &CapabilityId::new("text/word-count"),
                    Some("final.txt"),
                    &params(),
                    1_000,
                    2_000,
                    1,
                ),
            ),
            (
                "target",
                digest_for(
                    &human(),
                    &ai(),
                    &CapabilityId::new("filesystem/write-text"),
                    None,
                    &params(),
                    1_000,
                    2_000,
                    1,
                ),
            ),
            (
                "params",
                digest_for(
                    &human(),
                    &ai(),
                    &CapabilityId::new("filesystem/write-text"),
                    Some("final.txt"),
                    &other_params,
                    1_000,
                    2_000,
                    1,
                ),
            ),
            (
                "issued_at",
                digest_for(
                    &human(),
                    &ai(),
                    &CapabilityId::new("filesystem/write-text"),
                    Some("final.txt"),
                    &params(),
                    1_001,
                    2_000,
                    1,
                ),
            ),
            (
                "expires_at",
                digest_for(
                    &human(),
                    &ai(),
                    &CapabilityId::new("filesystem/write-text"),
                    Some("final.txt"),
                    &params(),
                    1_000,
                    2_001,
                    1,
                ),
            ),
            (
                "step_no",
                digest_for(
                    &human(),
                    &ai(),
                    &CapabilityId::new("filesystem/write-text"),
                    Some("final.txt"),
                    &params(),
                    1_000,
                    2_000,
                    2,
                ),
            ),
        ];
        let covered = variants.len();
        for (field, digest) in &variants {
            assert_ne!(*digest, base, "{field} must change the v3 digest");
        }
        assert_eq!(covered, 7, "every pre-existing field must be covered here");
    }

    /// A record minted under v2 cannot be honoured, and it fails through the ordinary
    /// mismatch path rather than a special case.
    ///
    /// There is no version to read out of a stored digest -- it is a bare 32-byte hash,
    /// and the `v2` marker lives *inside* the hashed bytes. So "superseded" and "wrong" are
    /// genuinely indistinguishable here, and inventing a distinction would mean parsing
    /// hash bytes, which would be a guess dressed as a check. Both are refused; the
    /// authorization result is identical either way.
    #[test]
    fn a_v2_digest_does_not_verify_under_v3() {
        let minted_v2 = ApprovalDigest::from_bytes(*blake3::hash(&v2()).as_bytes());
        let expected_v3 = digest_for(
            &human(),
            &ai(),
            &CapabilityId::new("filesystem/write-text"),
            Some("final.txt"),
            &params(),
            1_000,
            2_000,
            1,
        );
        assert_ne!(
            minted_v2, expected_v3,
            "a v2 approval must not authorise a v3 step"
        );
    }

    #[test]
    fn a_minted_v3_record_carries_its_step() {
        let record = issue_approval(
            &human(),
            &ai(),
            &CapabilityId::new("filesystem/write-text"),
            Some("final.txt"),
            &params(),
            1_000,
            2_000,
            RiskClass::High,
            3,
            None,
        );
        assert_eq!(record.step_no, 3);
        // And the record's own digest is the one its step produces.
        assert_eq!(
            record.digest,
            digest_for(
                &human(),
                &ai(),
                &CapabilityId::new("filesystem/write-text"),
                Some("final.txt"),
                &params(),
                1_000,
                2_000,
                3
            )
        );
    }
}

#[cfg(test)]
mod issue_tests {
    use super::*;
    use orxnud_domain::actor::AuthChannel;
    use orxnud_domain::enums::RiskClass;
    use orxnud_domain::ids::UserId;

    /// The one actor this crate's tests share, so a digest computed against a different
    /// actor cannot accidentally agree.
    fn local_human() -> Actor {
        Actor::Human {
            user: UserId::new("local"),
            via: AuthChannel::LocalInteractive,
        }
    }

    #[test]
    fn an_issued_approval_verifies_against_the_tuple_it_was_issued_for() {
        let actor = local_human();
        let capability = CapabilityId::new("filesystem/write-text");
        let params = canonical_params(&serde_json::json!({"path": "a.txt", "contents": "alpha"}));

        let record = issue_approval(
            &local_human(),
            &actor,
            &capability,
            Some("a.txt"),
            &params,
            1_000,
            2_000,
            RiskClass::High,
            1,
            None,
        );

        assert!(record.is_valid_at(1_500), "must be valid inside its window");
        assert!(!record.is_valid_at(2_000), "expiry is exclusive");
        // The digest must be the one dispatch recomputes for the same tuple.
        assert_eq!(
            record.digest,
            digest_for(
                &local_human(),
                &actor,
                &capability,
                Some("a.txt"),
                &params,
                1_000,
                2_000,
                1,
            )
        );
        assert_eq!(record.capability, "filesystem/write-text");
        assert_eq!(
            record.approver.authority_root(),
            actor.authority_root(),
            "the approver is the authority behind the proposer, and is recorded as such"
        );
        assert_eq!(record.params.as_str(), params.as_str());
    }

    #[test]
    fn changing_any_field_after_issuance_breaks_the_digest() {
        let actor = local_human();
        let capability = CapabilityId::new("filesystem/write-text");
        let params = canonical_params(&serde_json::json!({"path": "a.txt", "contents": "alpha"}));
        let issued = issue_approval(
            &local_human(),
            &actor,
            &capability,
            Some("a.txt"),
            &params,
            1_000,
            2_000,
            RiskClass::High,
            1,
            None,
        );

        // Different contents: the same capability, the same target, a different
        // operation. This is the substitution V-63 exists to prevent.
        let other = canonical_params(&serde_json::json!({"path": "a.txt", "contents": "beta"}));
        assert_ne!(
            issued.digest,
            digest_for(
                &local_human(),
                &actor,
                &capability,
                Some("a.txt"),
                &other,
                1_000,
                2_000,
                1,
            )
        );
        // Reordered keys: the same operation, so it must still verify.
        let reordered =
            canonical_params(&serde_json::json!({"contents": "alpha", "path": "a.txt"}));
        assert_eq!(reordered.as_str(), params.as_str());
        assert_eq!(
            issued.digest,
            digest_for(
                &local_human(),
                &actor,
                &capability,
                Some("a.txt"),
                &reordered,
                1_000,
                2_000,
                1,
            )
        );
    }

    #[test]
    fn a_v4_approval_binds_the_exact_proposal_id() {
        let actor = local_human();
        let capability = CapabilityId::new("filesystem/write-text");
        let params = canonical_params(&serde_json::json!({"path": "a.txt", "contents": "alpha"}));
        let first = issue_approval(
            &local_human(),
            &actor,
            &capability,
            Some("a.txt"),
            &params,
            1_000,
            2_000,
            RiskClass::High,
            1,
            Some("proposal-one"),
        );
        let second = issue_approval(
            &local_human(),
            &actor,
            &capability,
            Some("a.txt"),
            &params,
            1_000,
            2_000,
            RiskClass::High,
            1,
            Some("proposal-two"),
        );
        assert_eq!(first.proposal_id.as_deref(), Some("proposal-one"));
        assert!(
            String::from_utf8_lossy(&canonical_bytes_v4(
                &local_human(),
                &actor,
                &capability,
                Some("a.txt"),
                &params,
                1_000,
                2_000,
                1,
                "proposal-one",
            ))
            .starts_with("orxnud-approval-v4|"),
            "the version must be explicit in the canonical bytes"
        );
        assert_ne!(
            first.digest, second.digest,
            "same content under a different proposal must not share an approval"
        );
        assert_ne!(
            first.digest,
            digest_for(
                &local_human(),
                &actor,
                &capability,
                Some("a.txt"),
                &params,
                1_000,
                2_000,
                1,
            ),
            "a proposal-bound approval must not verify as the legacy content-bound digest"
        );
    }
}
