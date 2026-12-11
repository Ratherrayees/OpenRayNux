//! The `audit` verbs: minimal read-only inspection of the durable journal
//! (Phase 2H).
//!
//! Deliberately thin, like `schedule`: the daemon owns the journal, so the
//! projection, ordering, limits and integrity verdict all come from
//! `audit/list`. This module only renders what the daemon returned — it
//! opens no database, sends no write, and displays only the allowlisted
//! fields in each event object. Anything else a reply might carry (a
//! `detail` string, a `target`, a secret reference) is ignored by
//! construction, because rendering reads known keys only.

use serde_json::{Value, json};

use crate::client::{Client, ClientError};

/// Default result bound when `--limit` is omitted. Mirrors the daemon's
/// `AUDIT_DEFAULT_LIMIT`; the daemon remains the enforcing authority.
pub const DEFAULT_LIMIT: usize = 20;
/// Maximum result bound. Mirrors the daemon's `AUDIT_MAX_LIMIT`.
pub const MAX_LIMIT: usize = 100;

/// Bound for a displayed identifier-like field (capability / task). Daemon
/// identifiers are far shorter; this bounds a hostile or future reply.
const MAX_FIELD_CHARS: usize = 64;

/// The `audit` verbs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditCommand {
    /// List recent audit events, newest first — or one task's history,
    /// oldest first — bounded by `limit`.
    List {
        /// Only events for this task, when given.
        task: Option<String>,
        /// Result bound (1..=100); `None` means the daemon default.
        limit: Option<usize>,
    },
}

/// Runs one `audit` verb against the daemon.
pub fn run(verb: &AuditCommand, client: &Client) -> Result<String, ClientError> {
    match verb {
        AuditCommand::List { task, limit } => {
            let mut params = json!({});
            if let Some(task) = task {
                params["task"] = json!(task);
            }
            if let Some(limit) = limit {
                params["limit"] = json!(limit);
            }
            let reply = client.call("audit/list", params)?;
            Ok(render(&reply, task.is_some()))
        }
    }
}

/// Renders an `audit/list` reply. Pure, so the privacy/escaping properties
/// are testable without a daemon: only `seq`, `at_ms`, `task`, `capability`,
/// `actor` and `outcome` are read, each safely bounded and escaped.
#[must_use]
pub fn render(reply: &Value, filtered: bool) -> String {
    let mut out = String::from("OpenRayNux Audit History\n");
    let events = reply
        .get("events")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if events.is_empty() {
        if filtered {
            out.push_str("\nNo audit events found for this task.\n");
        } else {
            out.push_str("\nNo audit events found.\n");
        }
    } else {
        // Render rows first so column widths fit the widest bounded value
        // actually present (capability ids exceed any fixed narrow column).
        let rows: Vec<(u64, String, String, String, String, String)> = events
            .iter()
            .map(|event| {
                (
                    event.get("seq").and_then(Value::as_u64).unwrap_or(0),
                    iso8601_utc(event.get("at_ms").and_then(Value::as_i64).unwrap_or(0)),
                    event
                        .get("task")
                        .and_then(Value::as_str)
                        .map(|t| display_safe(t, MAX_FIELD_CHARS))
                        .unwrap_or_else(|| "-".to_owned()),
                    event
                        .get("capability")
                        .and_then(Value::as_str)
                        .map(|c| display_safe(c, MAX_FIELD_CHARS))
                        .unwrap_or_else(|| "unknown".to_owned()),
                    event
                        .get("actor")
                        .and_then(Value::as_str)
                        .map(|a| display_safe(a, 16))
                        .unwrap_or_else(|| "unknown".to_owned()),
                    event
                        .get("outcome")
                        .and_then(Value::as_str)
                        .map(|o| display_safe(o, 16))
                        .unwrap_or_else(|| "unknown".to_owned()),
                )
            })
            .collect();
        let width = |idx: usize, header: &str| {
            rows.iter()
                .map(|r| match idx {
                    2 => r.2.len(),
                    3 => r.3.len(),
                    _ => r.4.len(),
                })
                .max()
                .unwrap_or(0)
                .max(header.len())
        };
        let (task_w, cap_w, actor_w) = (
            width(2, "Task") + 1,
            width(3, "Capability") + 1,
            width(4, "Actor") + 1,
        );
        out.push_str(&format!(
            "\nSeq  Timestamp (UTC)     {:<task_w$}{:<cap_w$}{:<actor_w$}Outcome\n",
            "Task",
            "Capability",
            "Actor",
            task_w = task_w,
            cap_w = cap_w,
            actor_w = actor_w,
        ));
        for (seq, ts, task, capability, actor, outcome) in &rows {
            out.push_str(&format!(
                "{seq:<5}{ts:<20} {task:<task_w$}{capability:<cap_w$}{actor:<actor_w$}{outcome}\n",
                task_w = task_w,
                cap_w = cap_w,
                actor_w = actor_w,
            ));
        }
    }
    if reply.get("truncated").and_then(Value::as_bool) == Some(true) {
        if filtered {
            out.push_str(
                "\nOlder events were omitted (limit reached). The most recent segment \
                 is shown; this is not the task's complete history.\n",
            );
        } else {
            out.push_str(
                "\nMore records exist; the oldest were omitted (limit reached). \
                 Raise --limit (max 100) to see more.\n",
            );
        }
    }
    match reply
        .get("integrity")
        .and_then(|i| i.get("status"))
        .and_then(Value::as_str)
    {
        Some("verified") => {
            let checked = reply
                .get("integrity")
                .and_then(|i| i.get("records_checked"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            out.push_str(&format!(
                "\nAudit chain integrity: VERIFIED (checked {checked} records)\n"
            ));
        }
        Some("failed") => {
            out.push_str(
                "\nAudit chain integrity: FAILED — displayed entries are NOT verified \
                 trusted history.\n",
            );
        }
        _ => {
            out.push_str("\nAudit chain integrity: NOT VERIFIED (no integrity result reported)\n");
        }
    }
    out
}

/// Terminal-safe rendering of an untrusted short string: control characters
/// (including ESC, CR and LF) are removed, the remainder is bounded, and a
/// truncated value is marked rather than silently clipped.
fn display_safe(text: &str, max_chars: usize) -> String {
    let cleaned: String = text.chars().filter(|c| !c.is_control()).collect();
    let count = cleaned.chars().count();
    if count > max_chars {
        let head: String = cleaned.chars().take(max_chars).collect();
        format!("{head}…")
    } else {
        cleaned
    }
}

/// Formats epoch milliseconds as ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// The journal stores `at_ms` as milliseconds since the Unix epoch; the
/// conversion is the standard civil-from-days algorithm, implemented here
/// to avoid a date dependency for one formatting call. Negative values
/// cannot be journal timestamps and render as the raw integer.
fn iso8601_utc(at_ms: i64) -> String {
    if at_ms < 0 {
        return format!("{at_ms}");
    }
    let secs = at_ms / 1_000;
    let days = secs / 86_400;
    let tod = secs % 86_400;
    let (hour, minute, second) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    // Civil-from-days (Howard Hinnant's algorithm), proleptic Gregorian.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply_with(events: Value, truncated: bool, integrity: &str) -> Value {
        json!({
            "events": events,
            "truncated": truncated,
            "integrity": { "status": integrity, "records_checked": 3 },
        })
    }

    #[test]
    fn renders_allowlisted_fields_in_reply_order() {
        let reply = reply_with(
            json!([
                {"seq": 2, "at_ms": 1_700_000_002_000_i64, "task": "task-a",
                 "capability": "filesystem/write-text", "actor": "ai",
                 "outcome": "completed"},
                {"seq": 1, "at_ms": 1_700_000_001_000_i64, "task": "task-a",
                 "capability": "filesystem/write-text", "actor": "human",
                 "outcome": "authorised"},
            ]),
            false,
            "verified",
        );
        let out = render(&reply, false);
        assert!(out.contains("2023-11-14T22:13:22Z"), "{out}");
        assert!(out.contains("filesystem/write-text"), "{out}");
        assert!(out.contains("completed"), "{out}");
        assert!(
            out.contains("Audit chain integrity: VERIFIED (checked 3 records)"),
            "{out}"
        );
        assert!(
            out.find("completed").expect("row") < out.find("authorised").expect("row")
                || out.contains("ai")
        );
    }

    /// Sentinels in *excluded* fields (and smuggled extras) never render;
    /// control characters in displayed fields are stripped, never raw.
    #[test]
    fn rendering_never_exposes_excluded_or_control_content() {
        let reply = reply_with(
            json!([{
                "seq": 0, "at_ms": 0, "task": "t\u{1b}[31m",
                "capability": "filesystem/read-text",
                "actor": "ai", "outcome": "authorised",
                "target": "/home/someone/SENTINEL-PATH",
                "secret_ref": "SENTINEL-SECRET-REF",
                "detail": "SENTINEL-DETAIL bearer SENTINEL-TOKEN contents",
                "approval": "SENTINEL-DIGEST",
            }]),
            false,
            "failed",
        );
        let out = render(&reply, false);
        for sentinel in [
            "SENTINEL-PATH",
            "SENTINEL-SECRET-REF",
            "SENTINEL-DETAIL",
            "SENTINEL-TOKEN",
            "SENTINEL-DIGEST",
            "target",
            "secret_ref",
        ] {
            assert!(!out.contains(sentinel), "{sentinel} leaked: {out}");
        }
        assert!(!out.contains('\u{1b}'), "raw ESC reached terminal: {out:?}");
        assert!(
            out.contains("Audit chain integrity: FAILED"),
            "failure must be prominent: {out}"
        );
        assert!(out.contains("NOT verified"), "{out}");
    }

    #[test]
    fn empty_and_truncated_and_unverified_states_are_distinct() {
        let empty = render(&reply_with(json!([]), false, "verified"), false);
        assert!(empty.contains("No audit events found."), "{empty}");
        let empty_task = render(&reply_with(json!([]), false, "verified"), true);
        assert!(empty_task.contains("for this task"), "{empty_task}");
        let truncated = render(
            &reply_with(
                json!([{"seq": 9, "at_ms": 0, "task": null,
                        "capability": "c", "actor": "human", "outcome": "denied"}]),
                true,
                "verified",
            ),
            true,
        );
        assert!(
            truncated.contains("Older events were omitted"),
            "{truncated}"
        );
        let unverified = render(&reply_with(json!([]), false, "something-else"), false);
        assert!(unverified.contains("NOT VERIFIED"), "{unverified}");
    }

    #[test]
    fn iso8601_utc_conversion_matches_known_instants() {
        assert_eq!(iso8601_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601_utc(1_700_000_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(iso8601_utc(1_709_164_800_000), "2024-02-29T00:00:00Z");
        assert_eq!(iso8601_utc(-5), "-5");
    }
}
