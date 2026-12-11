//! Reusable widgets for the conversational workspace.
//!
//! These are pure text builders. They take daemon data and a [`Theme`], return styled
//! lines, and decide nothing about policy, approval or execution.

use orxnuctl::approval::{safe_recipient, safe_text};
use orxnuctl::task::safe_disclosure_prose;
use orxnuctl::workflow::{
    CancelStage, Event, EventKind, OutstandingKind, Phase, RecoveryCause, Session, WriteReview,
};
use ratatui::text::{Line, Span};
use serde_json::Value;

use super::{Conversation, theme::Theme};

/// Short onboarding shown only while the conversation is empty.
///
/// It is part of the transcript, not a permanent dashboard: the first workflow event
/// replaces it naturally, and nothing here is a claim about daemon state.
pub fn welcome_lines(theme: Theme) -> Vec<Line<'static>> {
    vec![
        Line::from(Span::styled("Welcome to OpenRayNux", theme.primary())),
        Line::from("  A personal AI assistant for local, governed actions."),
        Line::from("  Describe what you want in ordinary language, then press Enter."),
        Line::from("  OpenRayNux prepares a proposed action; consequential actions pause"),
        Line::from(
            "  for your explicit approval. You can decline with Alt+d or cancel with Alt+c.",
        ),
        Line::from("  Press ? for help, or Ctrl+D for advanced details."),
    ]
}

/// Rewrites a workflow error into a useful next step plus optional non-truncating
/// provider guidance without hiding its recovery cause or technical reason code in
/// advanced mode. Only fixed structured fields are matched; no backend prose is echoed
/// in Normal mode.
fn friendly_event_lines(event: &Event, advanced: bool) -> (String, Option<&'static str>) {
    const PROVIDER_HINTS: [(&str, &str); 10] = [
        (
            "provider-not-configured",
            "No AI provider is configured. Start the daemon with --provider-base-url and --provider-model; this cannot be changed from the TUI yet.",
        ),
        (
            "provider-credential-absent",
            "No AI provider credential is stored. Set one in a terminal with: orxnuctl provider credential set < key.txt",
        ),
        (
            "provider-credential-store-unavailable",
            "The credential store is unavailable on this host. Check the keyring service; no credential value was read or shown.",
        ),
        (
            "provider-unreachable",
            "The configured AI provider could not be reached. Check its network/URL. The earlier task may still be active; do not repeat it automatically.",
        ),
        (
            "provider-timeout",
            "The configured AI provider did not answer in time. Check its status. The earlier task may still be active; do not repeat it automatically.",
        ),
        (
            "provider-authentication-failed",
            "The provider rejected its credential. Replace it in a terminal with: orxnuctl provider credential set < key.txt",
        ),
        (
            "provider-rate-limited",
            "The provider is rate limiting requests. The earlier task may still be active; do not repeat it automatically.",
        ),
        (
            "provider-server-error",
            "The provider reported a server error. The earlier task may still be active; do not repeat it automatically.",
        ),
        (
            "provider-response-malformed",
            "The provider returned a response this build cannot read. No action was approved.",
        ),
        (
            "provider-http-framing-invalid",
            "The provider's HTTP response framing was invalid. No action was approved.",
        ),
    ];

    if advanced {
        return (event.text.clone(), None);
    }
    let provider_hint = event.reason_code().and_then(|code| {
        PROVIDER_HINTS
            .iter()
            .find(|(category, _)| *category == code)
            .map(|(_, hint)| *hint)
    });
    if event.unresolved_warning() {
        let recovery_warning = match event.recovery_cause() {
            Some(RecoveryCause::ExecutionMayHaveOccurred) => {
                "The daemon could not confirm its effect: the action may have run and was not retried or marked successful. Inspect it before acting again."
            }
            Some(RecoveryCause::ExecutionPreparationNeedsRecovery) => {
                "Execution stopped before dispatch: no action ran, but the approved task/effect state needs inspection (`orxnuctl task list`)."
            }
            Some(RecoveryCause::ApprovalMayBeCommitted) => {
                "Approval outcome could not be confirmed: the approval may already be recorded and was not retried. Inspect the task before acting again."
            }
            Some(RecoveryCause::TaskNeedsInspection) | None => {
                "The outcome could not be established. The earlier task may still be outstanding; it was not retried or marked successful. Inspect it before acting again."
            }
            Some(RecoveryCause::PreviewNeedsRecovery) => {
                "Preview could not be retrieved: no approval was submitted and no action ran. Inspect or cancel the open task (`orxnuctl task list`)."
            }
        };
        return (recovery_warning.to_owned(), provider_hint);
    }
    if let Some(hint) = provider_hint {
        return (hint.to_owned(), None);
    }
    (event.text.clone(), None)
}

/// One compact, context-sensitive hint line. Only the actions valid now are shown.
fn contextual_hint(conv: &Conversation) -> &'static str {
    let s = conv.session();
    if s.cancel_stage() == CancelStage::AwaitingConfirmation {
        return "Alt+c confirm cancellation · Esc go back";
    }
    if s.cancel_requested_pending() {
        return "Cancellation requested · Alt+i inspect · Ctrl+D advanced";
    }
    if s.review().is_some() {
        return "Alt+y approve when fully visible · Alt+d decline always";
    }
    if s.phase() == Phase::ReadyToExecute {
        return if s.cancel_in_doubt() {
            "Alt+e execute · Cancel outcome unknown · Alt+i inspect · Ctrl+D advanced"
        } else if s.cancel_non_cancellable() {
            "Alt+e execute · Cancel refused · Alt+i inspect · Ctrl+D advanced"
        } else {
            "Alt+e execute · Alt+c cancel · Ctrl+D advanced"
        };
    }
    if s.phase() == Phase::AwaitingReview {
        return "Alt+d decline · Esc close · Ctrl+D advanced";
    }
    // A latched Failed session cannot accept another request in Stage 2A/2A.1. Saying
    // "Type a new request" there would be materially false.
    if s.no_replay() {
        if s.task_id().is_some() && !s.cancel_in_doubt() && !s.cancel_non_cancellable() {
            return match s.recovery_cause() {
                Some(RecoveryCause::ExecutionMayHaveOccurred) => {
                    "Execution uncertain · Alt+c cancel twice or Alt+i inspect · Ctrl+D advanced"
                }
                Some(RecoveryCause::ExecutionPreparationNeedsRecovery) => {
                    "Stopped before dispatch · Alt+c cancel twice or Alt+i inspect · Ctrl+D advanced"
                }
                Some(RecoveryCause::ApprovalMayBeCommitted) => {
                    "Approval unconfirmed · Alt+c cancel twice or Alt+i inspect · Ctrl+D advanced"
                }
                _ => "Outcome unresolved · Alt+c cancel twice or Alt+i inspect · Ctrl+D advanced",
            };
        }
        if s.cancel_non_cancellable() {
            return "Cancel refused · Alt+i inspect · Ctrl+D advanced";
        }
        return match (s.cancel_in_doubt(), s.recovery_cause()) {
            (true, Some(RecoveryCause::ExecutionMayHaveOccurred)) => {
                "Execution & cancel uncertain · Alt+i inspect · Ctrl+D advanced"
            }
            (true, Some(RecoveryCause::ApprovalMayBeCommitted)) => {
                "Approval & cancel uncertain · Alt+i inspect · Ctrl+D advanced"
            }
            (true, _) => "Cancel outcome unconfirmed · Alt+i inspect · Ctrl+D advanced",
            (false, _) => "Outcome unresolved · Alt+i inspect · Ctrl+D advanced",
        };
    }
    match s.phase() {
        Phase::Done | Phase::Failed => "Type a new request · ? help · Ctrl+D advanced",
        _ if !conv.composer().is_empty() => {
            "Enter send · Shift+Enter newline · Esc clear · Ctrl+D advanced"
        }
        _ => "Enter send · ? help · Ctrl+D advanced",
    }
}

/// Startup and connection notices, with a safe next step for error categories.
pub fn notice_lines(
    notice: Option<&crate::app::Notice>,
    advanced: bool,
    theme: Theme,
) -> Vec<Line<'static>> {
    let Some(notice) = notice else {
        return Vec::new();
    };
    let text = safe_text(&notice.text);
    if !notice.is_error || advanced {
        return vec![Line::from(Span::styled(
            format!("  {text}"),
            if notice.is_error {
                theme.error()
            } else {
                theme.muted()
            },
        ))];
    }
    let next =
        if text.contains("daemon status") || text.contains("cannot reach the OpenRayNux daemon") {
            "  Next: start orxnud, then relaunch the TUI."
        } else if text.contains("task list") {
            "  Next: relaunch the TUI; the task list was unavailable."
        } else if text.contains("version") || text.contains("negotiate") {
            "  Next: check the daemon version and relaunch the TUI."
        } else {
            "  Next: review the message and try again."
        };
    vec![
        Line::from(Span::styled(format!("  {text}"), theme.error())),
        Line::from(Span::styled(next, theme.warning())),
    ]
}

/// The transcript as styled lines, newest last.
pub fn transcript_lines(session: &Session, theme: Theme) -> Vec<Line<'static>> {
    transcript_lines_with_mode(session, false, theme)
}

/// Transcript lines, optionally with advanced technical detail.
pub fn transcript_lines_with_mode(
    session: &Session,
    advanced: bool,
    theme: Theme,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    // Structured records about earlier, not-yet-finished work. Normal mode keeps task,
    // proposal and worker identifiers hidden; Advanced mode exposes sanitized diagnostic IDs.
    for item in session.outstanding() {
        let text = if advanced {
            let kind = match item.kind {
                OutstandingKind::StepBoundary => "step-boundary",
                OutstandingKind::Declined => "declined",
                OutstandingKind::RefusedWithOpenTask => "refused-open-task",
                OutstandingKind::PreviewNeedsRecovery => "preview-interrupted",
            };
            format!(
                "[{kind}] task={} proposal={} worker={} — {}",
                safe_text(&item.task_id),
                item.proposal_id
                    .as_deref()
                    .map_or_else(|| "(none)".to_owned(), safe_text),
                safe_text(&item.worker),
                safe_text(&item.summary),
            )
        } else {
            match item.kind {
                OutstandingKind::StepBoundary => {
                    "A step completed earlier; the next step awaits continuation.".to_owned()
                }
                OutstandingKind::Declined => {
                    "An earlier proposal was declined; that task remains waiting for a decision."
                        .to_owned()
                }
                OutstandingKind::RefusedWithOpenTask => {
                    "An earlier task stopped before completion and remains open on the daemon."
                        .to_owned()
                }
                OutstandingKind::PreviewNeedsRecovery => {
                    "An earlier preview was interrupted before approval; no approval was submitted and no action ran."
                        .to_owned()
                }
            }
        };
        lines.push(Line::from(vec![
            Span::styled("Earlier work: ", theme.event(EventKind::Error)),
            Span::raw(text),
        ]));
    }
    if session.outstanding_overflow() > 0 {
        let omitted = session.outstanding_overflow();
        lines.push(Line::from(vec![
            Span::styled("Earlier work overflow: ", theme.warning()),
            Span::raw(format!("{omitted} older open task(s) omitted.")),
        ]));
        lines.push(Line::from(
            "  Inspect with `orxnuctl task list` (`task list` does not expose worker identity; Ctrl+D shows `worker=`).",
        ));
        lines.push(Line::from(
            "  Continue: `orxnuctl task continue --task <TASK_ID> --worker <WORKER>`",
        ));
        lines.push(Line::from(
            "  Cancel:   `orxnuctl task cancel --id <TASK_ID>`",
        ));
    }
    for event in session.events() {
        let speaker = match event.kind {
            EventKind::Progress => "OpenRayNux",
            EventKind::Plan => "Proposed",
            EventKind::Approval => "Approval",
            EventKind::Result => "Result",
            EventKind::Error => "Notice",
            EventKind::Cancellation => "Cancellation",
        };
        // Category/error rewriting applies only to error notices. A genuine provider
        // summary containing a category-like word must never be substituted.
        let (text, guidance) = if event.kind == EventKind::Error {
            friendly_event_lines(event, advanced)
        } else {
            (event.text.clone(), None)
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{speaker}: "), theme.event(event.kind)),
            Span::raw(safe_text(&text)),
        ]));
        if let Some(hint) = guidance {
            lines.push(Line::from(vec![
                Span::styled("  Next: ", theme.warning()),
                Span::raw(safe_text(hint)),
            ]));
        }
    }
    lines
}

/// Display-only escaping for untrusted proposal text (Phase 2G).
///
/// Control characters become caret notation (`^I` tab, `^M` carriage return,
/// `^[` escape, `^?` DEL) so proposal content cannot manipulate the terminal
/// or disguise itself. This affects rendering only; the proposal payload
/// executed by the daemon is never altered by it.
fn escape_for_display(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\t' => out.push_str("^I"),
            '\r' => out.push_str("^M"),
            c if c.is_control() => {
                let code = c as u32;
                if code == 0x7f {
                    out.push_str("^?");
                } else {
                    out.push('^');
                    out.push(char::from_u32(code + 64).unwrap_or('?'));
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// The filesystem-write review card (Phase 2G): destination, exact contents
/// (escaped for display), byte/line counts, and completeness state.
fn write_review_lines(review: &WriteReview, displayable: bool, theme: Theme) -> Vec<Line<'static>> {
    let contents = review.contents();
    let content_lines: Vec<&str> = contents.split('\n').collect();
    let mut lines = vec![
        Line::from(Span::styled("FILESYSTEM WRITE", theme.warning())),
        Line::from(format!(
            "  Destination: {}",
            escape_for_display(review.path())
        )),
        Line::from(format!(
            "  Contents: {} bytes, {} line{}",
            contents.len(),
            content_lines.len(),
            if content_lines.len() == 1 { "" } else { "s" }
        )),
    ];
    for line in &content_lines {
        lines.push(Line::from(format!("  | {}", escape_for_display(line))));
    }
    if !displayable {
        lines.push(Line::from(Span::styled(
            "  INCOMPLETE PREVIEW — the full contents do not fit this terminal. \
             Enlarge it to approve, or decline. The CLI proposal output also shows \
             the exact parameters.",
            theme.warning(),
        )));
    }
    lines.push(Line::from(
        "  Alt+y approve only when fully visible · Alt+d decline always available",
    ));
    lines
}

/// The contextual review card. The challenge is never part of it.
pub fn review_lines(session: &Session, theme: Theme) -> Vec<Line<'static>> {
    // Phase 2G: a pending write review takes precedence — exactly one review
    // card is ever shown, and it is the one bound to the pending proposal.
    if let Some(write_review) = session.write_review() {
        return write_review_lines(write_review, session.review_displayable(), theme);
    }
    let Some(review) = session.review() else {
        return Vec::new();
    };
    let p = review.preview().get("preview");
    let text = |key: &str| {
        p.and_then(|p| p.get(key))
            .and_then(Value::as_str)
            .map(safe_text)
            .unwrap_or_else(|| "(not reported)".to_owned())
    };
    let number = |key: &str| {
        p.and_then(|p| p.get("disclosure"))
            .and_then(|d| d.get(key))
            .and_then(Value::as_u64)
            .map(|n| n.to_string())
    };
    let recipient = p
        .and_then(|p| p.get("recipient"))
        .and_then(Value::as_str)
        .and_then(safe_recipient)
        .unwrap_or_else(|| "(not identified)".to_owned());
    let mut lines = vec![
        Line::from(Span::styled("DISCLOSURE REVIEW", theme.warning())),
        Line::from(format!("  Action:    {}", text("capability"))),
        Line::from(format!("  Target:    {}", text("path"))),
        Line::from(format!("  Recipient: {recipient}")),
    ];
    if p.and_then(|p| p.get("disclosure"))
        .and_then(|d| d.get("disclosure_possible"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        lines.push(Line::from(
            "  Approving may disclose this file's contents to the provider that asked for the read.",
        ));
    }
    if let Some(summary) = p
        .and_then(|p| p.get("disclosure"))
        .and_then(|d| d.get("summary"))
        .and_then(Value::as_str)
    {
        lines.push(Line::from(format!("  {}", safe_disclosure_prose(summary))));
    }
    // Numerical ceilings are printed only when the daemon supplied them. Nothing is
    // invented, and a missing field stays missing rather than becoming a permissive zero.
    let read = number("read_ceiling_bytes");
    let disclose = number("observation_ceiling_bytes");
    let entries = number("max_entries");
    let effective = number("effective_bytes");
    if let (Some(read), Some(disclose)) = (read.as_deref(), disclose.as_deref()) {
        lines.push(Line::from(format!(
            "  Read up to {read} bytes; disclose up to {disclose} bytes to this provider."
        )));
    }
    if let (Some(entries), Some(effective)) = (entries.as_deref(), effective.as_deref()) {
        lines.push(Line::from(format!(
            "  At most {entries} observations; effective disclosure limit {effective} bytes."
        )));
    }
    lines.push(Line::from(
        "  Only the next step is eligible; approval is single-use.",
    ));
    if let Some(reason) = p
        .and_then(|p| p.get("blocked_reason"))
        .and_then(Value::as_str)
    {
        lines.push(Line::from(format!("  Blocked: {}", safe_text(reason))));
    }
    lines.push(Line::from(
        "  Alt+y approve only when fully visible · Alt+d decline always available",
    ));
    lines
}

/// Header lines: identity, connection, mode, phase and theme.
pub fn header_lines(
    phase: &str,
    connected: bool,
    advanced: bool,
    theme: Theme,
    provider: Option<&Value>,
    width: u16,
) -> Vec<Line<'static>> {
    let mode = if advanced {
        "advanced · Ctrl+D normal"
    } else {
        "normal · Ctrl+D advanced"
    };
    let mut brand = vec![Line::from(Span::styled("OpenRayNux", theme.primary()))];
    if let Some(provider) = provider {
        let label = provider
            .get("provider")
            .and_then(Value::as_str)
            .map(safe_text)
            .unwrap_or_else(|| "Unknown".to_owned());
        let model = provider
            .get("model")
            .and_then(Value::as_str)
            .map(safe_text)
            .unwrap_or_else(|| "(not reported)".to_owned());
        // The identity comes first so it survives narrow terminals; the model is added
        // only where there is room for it.
        if width >= 120 {
            brand[0]
                .spans
                .push(Span::raw(format!(" · AI {label} / {model}")));
        } else {
            brand[0].spans.push(Span::raw(format!(" · AI {label}")));
        }
    }
    let daemon = if connected {
        "connected"
    } else {
        "unavailable"
    };
    if width >= 80 {
        brand.push(Line::from(vec![
            Span::styled("  PERSONAL AI WORKSPACE", theme.muted()),
            Span::raw("  ·  "),
            Span::raw(format!("daemon: {daemon} · {mode} · {phase}")),
        ]));
    } else {
        brand.push(Line::from(Span::raw(format!("daemon: {daemon} · {phase}"))));
    }
    brand
}

/// Read-only settings/status view. No credential value, raw endpoint or challenge is
/// read from the status reply; only the fixed non-secret fields are displayed.
pub fn settings_lines(
    status: Option<&Value>,
    notice: Option<&str>,
    advanced: bool,
    theme: Theme,
) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(Span::styled("SETTINGS · READ ONLY", theme.warning())),
        Line::from("  Active configuration comes from the running daemon."),
    ];
    if let Some(notice) = notice {
        lines.push(Line::from(Span::styled(
            format!("  {notice}"),
            theme.warning(),
        )));
    }
    if let Some(status) = status {
        let field = |key: &str, fallback: &str| {
            status
                .get(key)
                .and_then(Value::as_str)
                .map(safe_text)
                .unwrap_or_else(|| fallback.to_owned())
        };
        lines.push(Line::from(format!(
            "  AI PROVIDER   {}",
            field("provider", "Unknown")
        )));
        lines.push(Line::from(format!(
            "  ACTIVE MODEL  {}",
            field("model", "(not reported)")
        )));
        lines.push(Line::from(format!(
            "  MODE          {}",
            field("mode", "unknown")
        )));
        lines.push(Line::from(format!(
            "  CREDENTIAL    {}",
            field("credential", "unknown").to_ascii_uppercase()
        )));
        lines.push(Line::from(format!(
            "  CONFIGURATION {}",
            if status.get("active").and_then(Value::as_bool) == Some(true) {
                "Active · loaded by daemon"
            } else {
                "Inactive or unavailable"
            }
        )));
    } else if notice.is_none() {
        lines.push(Line::from("  Provider status is unavailable."));
    }
    lines.push(Line::from(
        "  Change provider/model with daemon startup flags; switching in the TUI is not available.",
    ));
    if advanced {
        lines.push(Line::from(format!(
            "  Raw status category: {}",
            status
                .and_then(|s| s.get("mode"))
                .and_then(Value::as_str)
                .unwrap_or("unavailable")
        )));
    }
    lines.push(Line::from(
        "  Esc close · Alt+y/d/e/c remain governed by the review state",
    ));
    lines
}

/// Composer lines: placeholder or content, then one contextual hint.
pub fn composer_lines(conv: &Conversation, theme: Theme) -> Vec<Line<'static>> {
    let mut lines: Vec<Line<'static>> = if conv.composer().is_empty() {
        vec![Line::from(Span::styled(
            "Describe what you want OpenRayNux to accomplish…",
            theme.muted(),
        ))]
    } else {
        conv.composer()
            .lines()
            .iter()
            .map(|line| Line::from(safe_text(line)))
            .collect()
    };
    lines.push(Line::from(Span::styled(
        contextual_hint(conv),
        theme.muted(),
    )));
    lines
}
