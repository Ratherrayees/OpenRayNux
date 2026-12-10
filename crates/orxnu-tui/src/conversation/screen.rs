//! Responsive screen layout for the conversational workspace.
//!
//! The event loop calls [`render`] only when [`super::Conversation::frame_key`] changes.
//! No timer-driven animation and no unconditional redraw are used.

use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Wrap},
};
use serde_json::Value;

use super::{Conversation, widgets};

/// Draws the conversational screen using one layout and one theme.
pub fn render(
    frame: &mut Frame<'_>,
    area: Rect,
    conv: &Conversation,
    status: Option<&Value>,
    notice: Option<&crate::app::Notice>,
) {
    let theme = conv.theme();
    if area.width < 40 || area.height < 12 {
        let paragraph = Paragraph::new("Terminal too small. Enlarge it to review actions.")
            .style(theme.warning())
            .wrap(Wrap { trim: false });
        frame.render_widget(paragraph, area);
        return;
    }

    let session = conv.session();
    let phase = match (
        session.phase(),
        session.done_outcome(),
        session.recovery_cause(),
        session.cancel_in_doubt(),
        session.cancel_requested_pending(),
        session.cancel_non_cancellable(),
    ) {
        (orxnuctl::workflow::Phase::Idle, _, _, _, _, _) => "ready",
        (orxnuctl::workflow::Phase::Creating, _, _, _, _, _) => "creating task",
        (orxnuctl::workflow::Phase::Claiming, _, _, _, _, _) => "acquiring claim",
        (orxnuctl::workflow::Phase::Proposing, _, _, _, _, _) => "preparing proposal",
        (orxnuctl::workflow::Phase::AwaitingReview, _, _, _, _, _) => "awaiting your decision",
        (orxnuctl::workflow::Phase::ReadyToExecute, _, _, true, _, _) => {
            "approved · cancel unconfirmed"
        }
        (orxnuctl::workflow::Phase::ReadyToExecute, _, _, false, _, true) => {
            "approved · cancel refused"
        }
        (orxnuctl::workflow::Phase::ReadyToExecute, _, _, false, _, _) => {
            "approved · awaiting execution"
        }
        (
            orxnuctl::workflow::Phase::Done,
            Some(orxnuctl::workflow::DoneOutcome::StepBoundary),
            _,
            _,
            _,
            _,
        ) => "step completed · next step pending",
        (
            orxnuctl::workflow::Phase::Done,
            Some(orxnuctl::workflow::DoneOutcome::Declined),
            _,
            _,
            _,
            _,
        ) => "declined · task still waiting",
        (
            orxnuctl::workflow::Phase::Done,
            Some(orxnuctl::workflow::DoneOutcome::Cancelled),
            _,
            _,
            _,
            _,
        ) => "cancelled",
        (
            orxnuctl::workflow::Phase::Done,
            Some(orxnuctl::workflow::DoneOutcome::Completed) | None,
            _,
            _,
            _,
            _,
        ) => "completed",
        (orxnuctl::workflow::Phase::Failed, _, _, true, _, _) => "stopped · cancel outcome unknown",
        // A committed request without a confirmed terminal state stays visible as
        // partial. It must never render as "cancelled".
        (orxnuctl::workflow::Phase::Failed, _, _, false, true, _) => {
            "cancellation requested · not finished"
        }
        // Phase C.1 F-11: refusal is its own visible state, distinct from
        // unknown and from generic stopped.
        (orxnuctl::workflow::Phase::Failed, _, _, false, false, true) => "stopped · cancel refused",
        (
            orxnuctl::workflow::Phase::Failed,
            _,
            Some(orxnuctl::workflow::RecoveryCause::ExecutionMayHaveOccurred),
            false,
            _,
            _,
        ) => "outcome uncertain · inspect execution",
        (
            orxnuctl::workflow::Phase::Failed,
            _,
            Some(orxnuctl::workflow::RecoveryCause::ExecutionPreparationNeedsRecovery),
            false,
            _,
            _,
        ) => "stopped before dispatch · task needs recovery",
        (
            orxnuctl::workflow::Phase::Failed,
            _,
            Some(orxnuctl::workflow::RecoveryCause::ApprovalMayBeCommitted),
            false,
            _,
            _,
        ) => "approval unconfirmed · inspect task",
        (
            orxnuctl::workflow::Phase::Failed,
            _,
            Some(orxnuctl::workflow::RecoveryCause::PreviewNeedsRecovery),
            false,
            _,
            _,
        ) => "preview interrupted · inspect or replace",
        (
            orxnuctl::workflow::Phase::Failed,
            _,
            Some(orxnuctl::workflow::RecoveryCause::TaskNeedsInspection) | None,
            false,
            _,
            _,
        ) => "stopped · inspect task",
    };
    let header_content = widgets::header_lines(
        phase,
        status.is_some(),
        conv.advanced(),
        theme,
        conv.provider_status(),
        area.width,
    );
    let wrapped_header_rows = wrapped_line_count(&header_content, area.width).saturating_add(1);
    let max_header_rows = area.height.saturating_sub(8).max(3);
    let chunks = Layout::vertical([
        Constraint::Length(wrapped_header_rows.clamp(3, max_header_rows)),
        Constraint::Min(4),
        Constraint::Length(4),
    ])
    .split(area);
    let header = Paragraph::new(header_content)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::BOTTOM));
    frame.render_widget(header, chunks[0]);

    let review_active = conv.session().review().is_some();
    let mut body = if conv.settings() {
        widgets::settings_lines(
            conv.provider_status(),
            conv.provider_notice(),
            conv.advanced(),
            theme,
        )
    } else if conv.session().events().is_empty()
        && conv.session().outstanding().is_empty()
        && conv.session().outstanding_overflow() == 0
    {
        widgets::welcome_lines(theme)
    } else {
        widgets::transcript_lines_with_mode(conv.session(), conv.advanced(), theme)
    };
    body.extend(widgets::notice_lines(notice, conv.advanced(), theme));
    if conv.advanced() {
        body.push(Line::from("  -- advanced --"));
        let session = conv.session();
        body.push(Line::from(format!(
            "  task={} worker={} claim_generation={} proposal={}",
            session.task_id().unwrap_or("(none)"),
            orxnuctl::approval::safe_text(session.worker()),
            session
                .claim_generation()
                .map(|g| g.to_string())
                .unwrap_or_else(|| "(none)".to_owned()),
            session.proposal_id().unwrap_or("(none)"),
        )));
    }
    if conv.help() {
        body.extend(
            [
                "  Enter send · Shift+Enter/Ctrl+J newline · ? help · Ctrl+D advanced",
                "  PageUp/PageDown scroll · End bottom · Alt+y approve · Alt+d decline",
                "  Alt+e execute · Alt+c cancel twice · Alt+i inspect task · Alt+s settings",
                "  Ctrl+T theme · If Alt is intercepted: Ctrl+Shift+y/d/e/x, Ctrl+Shift+i inspect.",
            ]
            .iter()
            .map(|line| Line::from((*line).to_owned())),
        );
    }
    let review = widgets::review_lines(conv.session(), theme);
    if !review.is_empty() {
        body.push(Line::from(""));
        body.extend(review);
    }
    if conv.has_new_output_below(chunks[1].height.saturating_sub(2) as usize) {
        body.push(Line::from(Span::styled(
            "  ↓ new output below · End to follow",
            theme.warning(),
        )));
    }
    let transcript = Paragraph::new(body)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(theme.border())
                .title("Conversation"),
        )
        .scroll((conv.scroll() as u16, 0));
    frame.render_widget(transcript, chunks[1]);

    let composer = Paragraph::new(widgets::composer_lines(conv, theme))
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(if review_active {
                    theme.warning()
                } else {
                    theme.focus()
                })
                .title("You"),
        );
    frame.render_widget(composer, chunks[2]);

    if !review_active {
        // Display width, not scalar count: wide glyphs and combining marks must place the
        // caret where the terminal actually draws it.
        let (line, column) = conv.composer().cursor();
        let prefix: String = conv.composer().lines()[line].chars().take(column).collect();
        let display_column = Span::raw(prefix).width();
        let inner = Rect::new(
            chunks[2].x + 1,
            chunks[2].y + 1,
            chunks[2].width.saturating_sub(2),
            chunks[2].height.saturating_sub(2),
        );
        let y = inner.y + (line as u16).min(inner.height.saturating_sub(1));
        let x = inner.x + (display_column as u16).min(inner.width.saturating_sub(1));
        frame.set_cursor_position((x, y));
    }
}

/// Conservative word-aware wrapped row count so narrow headers never truncate status.
fn wrapped_line_count(lines: &[Line<'_>], width: u16) -> u16 {
    let cols = usize::from(width.max(1));
    let mut rows: usize = 0;
    for line in lines {
        let mut current = 0usize;
        let mut line_rows = 1usize;
        for word in line.to_string().split_whitespace() {
            let word_len = Span::raw(word).width();
            if current == 0 {
                let extra = word_len.saturating_sub(1) / cols;
                line_rows += extra;
                current = word_len % cols;
                if current == 0 && word_len > 0 {
                    current = cols;
                }
            } else if current + 1 + word_len <= cols {
                current += 1 + word_len;
            } else {
                line_rows += 1;
                let extra = word_len.saturating_sub(1) / cols;
                line_rows += extra;
                current = word_len % cols;
                if current == 0 && word_len > 0 {
                    current = cols;
                }
            }
        }
        rows += line_rows;
    }
    rows.min(usize::from(u16::MAX)) as u16
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};
    use serde_json::json;

    fn rendered(conv: &Conversation, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("a test terminal");
        terminal
            .draw(|frame| render(frame, frame.area(), conv, None, None))
            .expect("a draw");
        let buffer = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..height {
            for x in 0..width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn eighty_by_twenty_four_and_one_twenty_by_forty_are_usable() {
        let conv = Conversation::new();
        let small = rendered(&conv, 80, 24);
        assert!(small.contains("OpenRayNux") && small.contains("PERSONAL AI WORKSPACE"));
        let large = rendered(&conv, 120, 40);
        assert!(large.contains("PERSONAL AI WORKSPACE"));
        assert!(large.contains("daemon: unavailable"));
    }

    #[test]
    fn narrow_terminal_shows_only_the_bounded_message() {
        let conv = Conversation::new();
        assert!(rendered(&conv, 30, 8).contains("Terminal too small"));
    }

    #[test]
    fn caret_uses_display_width_for_wide_and_combining_characters() {
        let mut conv = Conversation::new();
        conv.composer_mut().paste("東京a\u{0301}b");
        assert_eq!(conv.composer().cursor().1, 5);
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("a test terminal");
        terminal
            .draw(|frame| render(frame, frame.area(), &conv, None, None))
            .expect("a draw");
        // The caret must sit after the display width of the prefix, not after the
        // number of Unicode scalar values in it.
        let prefix: String = conv.composer().lines()[0]
            .chars()
            .take(conv.composer().cursor().1)
            .collect();
        let expected = 1 + ratatui::text::Span::raw(prefix).width() as u16;
        assert_eq!(terminal.backend().cursor_position().x, expected);
    }

    #[test]
    fn provider_identity_is_visible_and_never_leaks_sensitive_url_parts() {
        let mut conv = Conversation::new();
        conv.set_provider_status(json!({
            "available": true,
            "configured": true,
            "mode": "remote",
            "provider": "OpenRouter",
            "model": "liquid/lfm-3-1.7b:free",
            "credential": "present",
            "active": true
        }));
        let compact = rendered(&conv, 80, 24);
        assert!(compact.contains("AI OpenRouter"), "compact: {compact}");
        assert!(!compact.contains("liquid/lfm"));
        let wide = rendered(&conv, 120, 40);
        assert!(wide.contains("AI OpenRouter / liquid/lfm-3-1.7b:free"));
    }

    #[test]
    fn settings_view_is_read_only_and_shows_credential_state() {
        let mut conv = Conversation::new();
        conv.set_provider_status(json!({
            "available": true,
            "configured": true,
            "mode": "scripted",
            "provider": "Scripted test provider",
            "model": "scripted/none",
            "credential": "not-applicable",
            "active": true
        }));
        conv.toggle_settings();
        let shown = rendered(&conv, 80, 24);
        assert!(shown.contains("SETTINGS · READ ONLY"), "settings: {shown}");
        assert!(shown.contains("Scripted test provider"));
        assert!(shown.contains("NOT-APPLICABLE"));
        assert!(shown.contains("switching in the TUI"));
    }
}
