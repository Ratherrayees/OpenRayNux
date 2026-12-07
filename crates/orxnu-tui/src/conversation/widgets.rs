//! Reusable widgets for the conversational workspace.
//!
//! These are pure text builders. They take daemon data and a [`Theme`], return styled
//! lines, and decide nothing about policy, approval or execution.

use orxnuctl::approval::{safe_recipient, safe_text};
use orxnuctl::task::safe_disclosure_prose;
use orxnuctl::workflow::{EventKind, Phase, Session};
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

/// Rewrites a workflow error into a useful next step without hiding its category in
/// advanced mode. Only fixed words are matched; no backend prose is echoed.
fn friendly_event_text(text: &str, advanced: bool) -> String {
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
        return text.to_owned();
    }
    for (category, guidance) in PROVIDER_HINTS {
        if text.contains(category) {
            return guidance.to_owned();
        }
    }
    if text.contains("the daemon is not running")
        || text.contains("the daemon could not be reached")
    {
        return "The daemon is unavailable. Start orxnud, then relaunch the TUI; nothing was sent or retried.".to_owned();
    }
    if text.contains("outcome is unknown") {
        return "The outcome could not be established. It was not retried or marked successful; inspect the task before acting again.".to_owned();
    }
    text.to_owned()
}

/// One compact, context-sensitive hint line. Only the actions valid now are shown.
fn contextual_hint(conv: &Conversation) -> &'static str {
    if conv.session().cancel_stage() == orxnuctl::workflow::CancelStage::AwaitingConfirmation {
        return "Alt+c confirm cancellation · Esc go back";
    }
    if conv.session().review().is_some() {
        return "Alt+y approve when fully visible · Alt+d decline always";
    }
    // A latched Failed session cannot accept another request in Stage 2A. Saying
    // "Type a new request" there would be materially false.
    if conv.session().phase() == Phase::Failed && conv.session().no_replay() {
        return "Outcome unresolved · no further action · ? help · Ctrl+D advanced";
    }
    match conv.session().phase() {
        Phase::ReadyToExecute => "Alt+e execute · Alt+c cancel · Ctrl+D advanced",
        Phase::AwaitingReview => "Alt+d decline · Esc close · Ctrl+D advanced",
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
    for event in session.events() {
        let speaker = match event.kind {
            EventKind::Progress => "OpenRayNux",
            EventKind::Plan => "Proposed",
            EventKind::Approval => "Approval",
            EventKind::Result => "Result",
            EventKind::Error => "Notice",
            EventKind::Cancellation => "Cancellation",
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{speaker}: "), theme.event(event.kind)),
            Span::raw(safe_text(&friendly_event_text(&event.text, advanced))),
        ]));
    }
    lines
}

/// The contextual review card. The challenge is never part of it.
pub fn review_lines(session: &Session, theme: Theme) -> Vec<Line<'static>> {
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
    brand.push(Line::from(vec![
        Span::styled("  PERSONAL AI WORKSPACE", theme.muted()),
        Span::raw("  ·  "),
        Span::raw(format!(
            "daemon: {} · {mode} · {phase}",
            if connected {
                "connected"
            } else {
                "unavailable"
            }
        )),
    ]));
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
