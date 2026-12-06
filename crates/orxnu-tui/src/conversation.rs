//! The conversational surface state and renderer.
//!
//! # What lives here
//!
//! Only presentation state: a multiline composer, a transcript with scroll position,
//! help/advanced toggles and the review card's measured geometry. The workflow itself
//! is `orxnuctl::workflow::Session`; this module renders it and forwards keys. No task,
//! policy, approval or execution rule is decided here.
//!
//! Every transcript entry comes from a workflow event. Nothing is added speculatively:
//! an entry exists only after a daemon reply or a local refusal, so the screen never
//! claims progress that did not happen.

use orxnuctl::approval::{safe_recipient, safe_text};
use orxnuctl::task::{disclosure_prose_complete, safe_disclosure_prose};
use orxnuctl::workflow::{EventKind, Phase, Session};
use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Wrap},
};
use serde_json::Value;

/// A multiline text editor with a visible cursor.
///
/// Terminal input is consumed by the event loop one key at a time; the editor never
/// assumes that a terminal supports an operation it did not report. Enter submits,
/// Shift+Enter and Ctrl+J insert a newline, and bracketed paste inserts a whole string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Composer {
    lines: Vec<String>,
    line: usize,
    column: usize,
}

impl Default for Composer {
    fn default() -> Self {
        Self::new()
    }
}

impl Composer {
    /// An empty composer with one empty line.
    #[must_use]
    pub fn new() -> Self {
        Self {
            lines: vec![String::new()],
            line: 0,
            column: 0,
        }
    }

    /// The whole buffer, with newline-separated lines.
    #[must_use]
    pub fn text(&self) -> String {
        self.lines.join("\n")
    }

    /// Whether the buffer holds no characters.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lines.iter().all(String::is_empty)
    }

    /// The displayed lines.
    #[must_use]
    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// Cursor as `(line, character column)`.
    #[must_use]
    pub fn cursor(&self) -> (usize, usize) {
        (self.line, self.column)
    }

    /// Inserts one character at the cursor.
    pub fn insert(&mut self, character: char) {
        let current = &mut self.lines[self.line];
        let byte = current
            .char_indices()
            .nth(self.column)
            .map_or(current.len(), |(index, _)| index);
        current.insert(byte, character);
        self.column += 1;
    }

    /// Inserts a newline at the cursor, splitting the current line.
    pub fn newline(&mut self) {
        let current = &mut self.lines[self.line];
        let byte = current
            .char_indices()
            .nth(self.column)
            .map_or(current.len(), |(index, _)| index);
        let tail = current.split_off(byte);
        self.lines.insert(self.line + 1, tail);
        self.line += 1;
        self.column = 0;
    }

    /// Inserts pasted text, honouring its internal newlines.
    pub fn paste(&mut self, text: &str) {
        for character in text.chars() {
            match character {
                '\r' => {}
                '\n' => self.newline(),
                other => self.insert(other),
            }
        }
    }

    /// Deletes the character before the cursor, joining lines when at column zero.
    pub fn backspace(&mut self) {
        if self.column > 0 {
            let current = &mut self.lines[self.line];
            let byte = current
                .char_indices()
                .nth(self.column - 1)
                .map_or(0, |(index, _)| index);
            current.remove(byte);
            self.column -= 1;
        } else if self.line > 0 {
            let tail = self.lines.remove(self.line);
            self.line -= 1;
            self.column = self.lines[self.line].chars().count();
            self.lines[self.line].push_str(&tail);
        }
    }

    /// Deletes the character at the cursor, joining the next line at end of line.
    pub fn delete(&mut self) {
        let current = &mut self.lines[self.line];
        if let Some((byte, _)) = current.char_indices().nth(self.column) {
            current.remove(byte);
        } else if self.line + 1 < self.lines.len() {
            let next = self.lines.remove(self.line + 1);
            self.lines[self.line].push_str(&next);
        }
    }

    /// Moves the cursor one character left, or to the previous line.
    pub fn left(&mut self) {
        if self.column > 0 {
            self.column -= 1;
        } else if self.line > 0 {
            self.line -= 1;
            self.column = self.lines[self.line].chars().count();
        }
    }

    /// Moves the cursor one character right, or to the next line.
    pub fn right(&mut self) {
        if self.column < self.lines[self.line].chars().count() {
            self.column += 1;
        } else if self.line + 1 < self.lines.len() {
            self.line += 1;
            self.column = 0;
        }
    }

    /// Moves the cursor up one line.
    pub fn up(&mut self) {
        if self.line > 0 {
            self.line -= 1;
            self.column = self.column.min(self.lines[self.line].chars().count());
        }
    }

    /// Moves the cursor down one line.
    pub fn down(&mut self) {
        if self.line + 1 < self.lines.len() {
            self.line += 1;
            self.column = self.column.min(self.lines[self.line].chars().count());
        }
    }

    /// Clears the buffer after a successful submission.
    pub fn clear(&mut self) {
        *self = Self::new();
    }
}

/// Presentation state around the shared workflow session.
#[derive(Debug)]
pub struct Conversation {
    session: Session,
    composer: Composer,
    scroll: usize,
    follow: bool,
    help: bool,
    advanced: bool,
    review_fits: bool,
    /// Number of workflow events seen on the last event-loop pass. Used to detect new
    /// output without letting an unrelated key press move the reader's position.
    last_event_count: usize,
    /// New output arrived while the reader was scrolled away from the bottom.
    new_output: bool,
}

impl Default for Conversation {
    fn default() -> Self {
        Self::new()
    }
}

impl Conversation {
    /// A new conversation with an empty composer and the shipped default worker.
    #[must_use]
    pub fn new() -> Self {
        Self {
            session: Session::new(),
            composer: Composer::new(),
            scroll: 0,
            follow: true,
            help: false,
            advanced: false,
            review_fits: false,
            last_event_count: 0,
            new_output: false,
        }
    }

    /// The governed workflow session.
    #[must_use]
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// Mutable access for the event loop's workflow calls.
    pub fn session_mut(&mut self) -> &mut Session {
        &mut self.session
    }

    /// The multiline composer.
    #[must_use]
    pub fn composer(&self) -> &Composer {
        &self.composer
    }

    /// Mutable access for key handling.
    pub fn composer_mut(&mut self) -> &mut Composer {
        &mut self.composer
    }

    /// Current transcript scroll offset.
    #[must_use]
    pub fn scroll(&self) -> usize {
        self.scroll
    }

    /// Whether the transcript follows newly emitted entries.
    #[must_use]
    pub fn follow(&self) -> bool {
        self.follow
    }

    /// Whether help is showing.
    #[must_use]
    pub fn help(&self) -> bool {
        self.help
    }

    /// Whether advanced inspection is showing.
    #[must_use]
    pub fn advanced(&self) -> bool {
        self.advanced
    }

    /// Toggle help.
    pub fn toggle_help(&mut self) {
        self.help = !self.help;
    }

    /// Toggle advanced inspection. This changes presentation only.
    pub fn toggle_advanced(&mut self) {
        self.advanced = !self.advanced;
    }

    /// Record the renderer's measurement of the review card.
    pub fn set_review_fits(&mut self, fits: bool) {
        self.review_fits = fits;
        self.session.set_review_displayable(fits);
    }

    /// Whether the full review card currently fits.
    #[must_use]
    pub fn review_fits(&self) -> bool {
        self.review_fits
    }

    /// Scroll up by one entry, leaving bottom-follow mode.
    pub fn scroll_up(&mut self) {
        self.follow = false;
        self.scroll = self.scroll.saturating_sub(1);
    }

    /// Scroll down by one entry.
    pub fn scroll_down(&mut self, visible: usize) {
        let last = self.session.events().len().saturating_sub(visible);
        self.scroll = (self.scroll + 1).min(last);
        self.follow = self.scroll >= last;
    }

    /// Page up by `page` entries.
    pub fn page_up(&mut self, page: usize) {
        self.follow = false;
        self.scroll = self.scroll.saturating_sub(page.max(1));
    }

    /// Page down by `page` entries.
    pub fn page_down(&mut self, page: usize) {
        let last = self.session.events().len().saturating_sub(page.max(1));
        self.scroll = (self.scroll + page.max(1)).min(last);
        self.follow = self.scroll >= last;
    }

    /// Return to the newest entry and clear the new-output indicator.
    pub fn follow_bottom(&mut self) {
        self.follow = true;
        self.scroll = 0;
        self.new_output = false;
    }

    /// Called once per event-loop pass, before rendering.
    ///
    /// A new workflow event does not move the reader: if they are following the bottom,
    /// the scroll offset stays zero; if they scrolled up, their position is preserved and
    /// the indicator is raised. No key handling calls this, so ordinary keys cannot reset
    /// the reading position.
    pub fn sync_output(&mut self) {
        let count = self.session.events().len();
        if count > self.last_event_count {
            if !self.follow {
                self.new_output = true;
            }
            self.last_event_count = count;
        }
    }

    /// Whether new output has arrived while the person was scrolled away.
    #[must_use]
    pub fn has_new_output_below(&self, visible: usize) -> bool {
        self.new_output || (!self.follow && self.scroll + visible < self.session.events().len())
    }
}

/// Short onboarding shown only while the conversation is empty.
///
/// It is part of the transcript, not a permanent dashboard: the first workflow event
/// replaces it naturally, and nothing here is a claim about daemon state.
pub fn welcome_lines() -> Vec<Line<'static>> {
    vec![
        Line::from(Span::styled(
            "Welcome to OpenRayNux",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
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
            "The configured AI provider could not be reached. Check its network/URL and try a new request; nothing was retried automatically.",
        ),
        (
            "provider-timeout",
            "The configured AI provider did not answer in time. Check its status and try a new request; nothing was retried automatically.",
        ),
        (
            "provider-authentication-failed",
            "The provider rejected its credential. Replace it in a terminal with: orxnuctl provider credential set < key.txt",
        ),
        (
            "provider-rate-limited",
            "The provider is rate limiting requests. Wait and try a new request; nothing was retried automatically.",
        ),
        (
            "provider-server-error",
            "The provider reported a server error. Try again later; nothing was retried automatically.",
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
fn notice_lines(notice: Option<&crate::app::Notice>, advanced: bool) -> Vec<Line<'static>> {
    let Some(notice) = notice else {
        return Vec::new();
    };
    let text = safe_text(&notice.text);
    if !notice.is_error || advanced {
        return vec![Line::from(Span::styled(
            format!("  {text}"),
            Style::default().fg(if notice.is_error {
                Color::Red
            } else {
                Color::DarkGray
            }),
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
        Line::from(Span::styled(
            format!("  {text}"),
            Style::default().fg(Color::Red),
        )),
        Line::from(Span::styled(next, Style::default().fg(Color::Yellow))),
    ]
}

/// The transcript as styled lines, newest last.
pub fn transcript_lines(session: &Session) -> Vec<Line<'static>> {
    transcript_lines_with_mode(session, false)
}

fn transcript_lines_with_mode(session: &Session, advanced: bool) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for event in session.events() {
        let (speaker, colour) = match event.kind {
            EventKind::Progress => ("OpenRayNux", Color::Green),
            EventKind::Plan => ("Proposed", Color::Cyan),
            EventKind::Approval => ("Approval", Color::Yellow),
            EventKind::Result => ("Result", Color::Green),
            EventKind::Error => ("Notice", Color::Red),
            EventKind::Cancellation => ("Cancellation", Color::Yellow),
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{speaker}: "),
                Style::default().fg(colour).add_modifier(Modifier::BOLD),
            ),
            Span::raw(safe_text(&friendly_event_text(&event.text, advanced))),
        ]));
    }
    lines
}

/// The contextual review card. The challenge is never part of it.
pub fn review_lines(session: &Session) -> Vec<Line<'static>> {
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
        Line::from(Span::styled(
            "DISCLOSURE REVIEW",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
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

/// Measures how many rows the review card needs at a given width.
#[must_use]
pub fn review_required_height(session: &Session, width: u16) -> u16 {
    let lines = review_lines(session);
    if lines.is_empty() || !disclosure_prose_complete(session.review().unwrap().preview()) {
        return 1; // fail closed: an unmeasurable card can never be confirmed
    }
    let inner = width.saturating_sub(2);
    let mut buffer = Buffer::empty(Rect::new(0, 0, inner.max(1), 200));
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    ratatui::widgets::Widget::render(paragraph, buffer.area, &mut buffer);
    let used = (0..buffer.area.height)
        .rev()
        .find(|row| (0..buffer.area.width).any(|column| buffer[(column, *row)].symbol() != " "))
        .map_or(1, |row| row + 1);
    used.saturating_add(2)
}

/// Draws the conversational screen. The same renderer serves normal and advanced mode;
/// advanced mode only adds diagnostic detail, never a second execution path.
pub fn render(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    conv: &Conversation,
    status: Option<&Value>,
    notice: Option<&crate::app::Notice>,
) {
    if area.width < 40 || area.height < 12 {
        let paragraph = Paragraph::new("Terminal too small. Enlarge it to review actions.")
            .wrap(Wrap { trim: false });
        frame.render_widget(paragraph, area);
        return;
    }
    let chunks = ratatui::layout::Layout::vertical([
        ratatui::layout::Constraint::Length(3),
        ratatui::layout::Constraint::Min(4),
        ratatui::layout::Constraint::Length(4),
    ])
    .split(area);

    let phase = match conv.session().phase() {
        Phase::Idle => "ready",
        Phase::Creating => "creating task",
        Phase::Claiming => "acquiring claim",
        Phase::Proposing => "preparing proposal",
        Phase::AwaitingReview => "awaiting your decision",
        Phase::ReadyToExecute => "approved · awaiting execution",
        Phase::Done => "finished",
        Phase::Failed => "stopped",
    };
    let mode = if conv.advanced() {
        "advanced · Ctrl+D normal"
    } else {
        "normal · Ctrl+D advanced"
    };
    let banner = Paragraph::new(vec![
        Line::from(Span::styled(
            "OpenRayNux",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            "  daemon: {} · {mode} · {phase}",
            if status.is_some() {
                "connected"
            } else {
                "unavailable"
            }
        )),
    ])
    .block(Block::default().borders(Borders::BOTTOM));
    frame.render_widget(banner, chunks[0]);

    let review_active = conv.session().review().is_some();
    let mut body_lines = if conv.session().events().is_empty() {
        welcome_lines()
    } else {
        transcript_lines_with_mode(conv.session(), conv.advanced())
    };
    body_lines.extend(notice_lines(notice, conv.advanced()));
    if conv.advanced() {
        let session = conv.session();
        body_lines.push(Line::from("  -- advanced --"));
        body_lines.push(Line::from(format!(
            "  task={} worker={} claim_generation={} proposal={}",
            session.task_id().unwrap_or("(none)"),
            safe_text(session.worker()),
            session
                .claim_generation()
                .map(|g| g.to_string())
                .unwrap_or_else(|| "(none)".to_owned()),
            session.proposal_id().unwrap_or("(none)"),
        )));
    }
    if conv.help() {
        body_lines.extend(
            [
                "  Enter send · Shift+Enter/Ctrl+J newline · ? help · Ctrl+D advanced",
                "  PageUp/PageDown scroll · End bottom · Alt+y approve · Alt+d decline",
                "  Alt+e execute · Alt+c cancel twice · Esc close/quit",
                "  If Alt is intercepted: Ctrl+Shift+y/d/e, Ctrl+Shift+x cancel.",
            ]
            .iter()
            .map(|line| Line::from((*line).to_owned())),
        );
    }
    let review = review_lines(conv.session());
    if !review.is_empty() {
        body_lines.push(Line::from(""));
        body_lines.extend(review);
    }
    if conv.has_new_output_below(chunks[1].height.saturating_sub(2) as usize) {
        body_lines.push(Line::from(Span::styled(
            "  ↓ new output below · End to follow",
            Style::default().fg(Color::Yellow),
        )));
    }
    let transcript = Paragraph::new(body_lines)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title("Conversation"))
        .scroll((conv.scroll() as u16, 0));
    frame.render_widget(transcript, chunks[1]);

    let mut composer_lines: Vec<Line<'static>> = if conv.composer().is_empty() {
        vec![Line::from(Span::styled(
            "Describe what you want OpenRayNux to accomplish…",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        conv.composer()
            .lines()
            .iter()
            .map(|line| Line::from(safe_text(line)))
            .collect()
    };
    composer_lines.push(Line::from(Span::styled(
        contextual_hint(conv),
        Style::default().fg(Color::DarkGray),
    )));
    let border_style = if review_active {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::Cyan)
    };
    let composer = Paragraph::new(composer_lines)
        .wrap(Wrap { trim: false })
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(border_style)
                .title("You"),
        );
    frame.render_widget(composer, chunks[2]);

    // A visible caret is the strongest focus cue. It is placed only when the composer is
    // the active surface; an open review keeps the cursor hidden so it cannot suggest
    // that typing will approve anything.
    if !review_active {
        let (line, column) = conv.composer().cursor();
        let inner = Rect::new(
            chunks[2].x + 1,
            chunks[2].y + 1,
            chunks[2].width.saturating_sub(2),
            chunks[2].height.saturating_sub(2),
        );
        let y = inner.y + (line as u16).min(inner.height.saturating_sub(1));
        let x = inner.x + (column as u16).min(inner.width.saturating_sub(1));
        frame.set_cursor_position((x, y));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    #[test]
    fn composer_handles_multiline_editing_and_cursor_movement() {
        let mut c = Composer::new();
        c.insert('a');
        c.newline();
        c.insert('b');
        assert_eq!(c.text(), "a\nb");
        assert_eq!(c.cursor(), (1, 1));
        c.left();
        c.insert('X');
        assert_eq!(c.text(), "a\nXb");
        c.delete();
        assert_eq!(c.text(), "a\nX");
        c.backspace();
        assert_eq!(c.text(), "a\n");
        c.up();
        assert_eq!(c.cursor(), (0, 0));
        c.clear();
        assert!(c.is_empty());
    }

    #[test]
    fn paste_keeps_newlines_and_ignores_carriage_returns() {
        let mut c = Composer::new();
        c.paste("one\r\ntwo\nthree");
        assert_eq!(c.text(), "one\ntwo\nthree");
        assert_eq!(c.cursor(), (2, 5));
    }

    #[test]
    fn an_empty_intent_is_not_rendered_as_progress() {
        let conv = Conversation::new();
        assert!(transcript_lines(conv.session()).is_empty());
        assert!(review_lines(conv.session()).is_empty());
    }

    #[test]
    fn scrolling_tracks_new_output_and_bottom_follow() {
        let mut conv = Conversation::new();
        for _ in 0..5 {
            conv.session_mut().set_review_displayable(false);
            orxnuctl::workflow::submit(&Fake::noop(), conv.session_mut(), "");
        }
        conv.page_up(2);
        assert!(!conv.follow());
        assert!(conv.has_new_output_below(1));
        conv.follow_bottom();
        assert!(conv.follow());
    }

    struct Fake(Mutex<Vec<Result<Value, orxnuctl::client::ClientError>>>);

    impl Fake {
        fn noop() -> Self {
            Self(Mutex::new(Vec::new()))
        }
        fn with_replies(replies: Vec<Result<Value, orxnuctl::client::ClientError>>) -> Self {
            Self(Mutex::new(replies))
        }
    }

    impl orxnuctl::approval::PreviewRequests for Fake {
        fn call(
            &self,
            _method: &str,
            _params: Value,
        ) -> Result<Value, orxnuctl::client::ClientError> {
            // The fixture is consumed in order; interior mutability keeps the shared
            // trait's immutable receiver while still letting each step get its reply.
            self.0.lock().expect("reply queue").remove(0)
        }
    }

    fn render_text(conv: &Conversation, width: u16, height: u16) -> String {
        use ratatui::{Terminal, backend::TestBackend};

        let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("a test terminal");
        terminal
            .draw(|frame| {
                render(
                    frame,
                    frame.area(),
                    conv,
                    Some(&json!({"status": "running"})),
                    None,
                )
            })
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

    fn fake_session() -> Fake {
        let id = "tui-0000000000000001";
        Fake::with_replies(vec![
            Ok(json!({ "task": { "id": id, "state": "pending" } })),
            Ok(json!({ "task": { "id": id }, "claim_generation": 7 })),
            Ok(json!({
                "proposal": { "proposal_id": "p-1", "task_id": id, "status": "pending" },
                "waiting_for": "human-approval"
            })),
            Ok(json!({
                "preview": {
                    "proposal_id": "p-1",
                    "task_id": id,
                    "proposal_kind": "model-initiated-file-read",
                    "requires_confirmation": true,
                    "operation": "file-read",
                    "capability": "filesystem/read-text",
                    "path": "notes.txt",
                    "recipient": "provider.example",
                    "approval_allowed": true,
                    "disclosure": {
                        "read_ceiling_bytes": 65536,
                        "observation_ceiling_bytes": 32768,
                        "max_entries": 8,
                        "effective_bytes": 32768,
                        "summary": "Reads one file.",
                        "limits": "Bounded.",
                        "timing": "One step."
                    }
                }
            })),
            Ok(json!({
                "preview": {
                    "proposal_id": "p-1",
                    "task_id": id,
                    "proposal_kind": "model-initiated-file-read",
                    "requires_confirmation": true,
                    "operation": "file-read",
                    "capability": "filesystem/read-text",
                    "path": "notes.txt",
                    "recipient": "provider.example",
                    "approval_allowed": true,
                    "challenge": "SYNTHETIC-CHALLENGE-DO-NOT-SHOW",
                    "disclosure": {
                        "read_ceiling_bytes": 65536,
                        "observation_ceiling_bytes": 32768,
                        "max_entries": 8,
                        "effective_bytes": 32768,
                        "summary": "Reads one file.",
                        "limits": "Bounded.",
                        "timing": "One step."
                    }
                }
            })),
        ])
    }

    #[test]
    fn normal_mode_hides_internal_ids_and_never_shows_a_challenge() {
        let mut conv = Conversation::new();
        let fake = fake_session();
        orxnuctl::workflow::submit(&fake, conv.session_mut(), "summarise notes.txt");
        assert_eq!(conv.session().phase(), Phase::AwaitingReview);
        let shown = render_text(&conv, 100, 40);
        assert!(shown.contains("OpenRayNux"));
        assert!(shown.contains("daemon: connected"));
        assert!(shown.contains("notes.txt"));
        assert!(!shown.contains("tui-0000000000000001"));
        assert!(!shown.contains("p-1"));
        assert!(!shown.contains("SYNTHETIC-CHALLENGE"));
    }

    #[test]
    fn advanced_mode_shows_durable_ids_for_diagnosis() {
        let mut conv = Conversation::new();
        let fake = fake_session();
        orxnuctl::workflow::submit(&fake, conv.session_mut(), "summarise notes.txt");
        conv.toggle_advanced();
        let shown = render_text(&conv, 100, 40);
        assert!(shown.contains("tui-0000000000000001"));
        assert!(shown.contains("claim_generation=7"));
        assert!(!shown.contains("SYNTHETIC-CHALLENGE"));
    }

    #[test]
    fn a_tiny_terminal_shows_a_bounded_message() {
        let conv = Conversation::new();
        let shown = render_text(&conv, 30, 5);
        assert!(shown.contains("Terminal too small"));
    }

    fn render_text_with_notice(
        conv: &Conversation,
        notice: Option<&crate::app::Notice>,
        width: u16,
        height: u16,
    ) -> String {
        use ratatui::{Terminal, backend::TestBackend};

        let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("a test terminal");
        terminal
            .draw(|frame| {
                render(
                    frame,
                    frame.area(),
                    conv,
                    Some(&json!({"status": "running"})),
                    notice,
                )
            })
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
    fn welcome_screen_explains_first_steps_and_disappears_on_first_event() {
        let conv = Conversation::new();
        let shown = render_text_with_notice(&conv, None, 100, 40);
        for phrase in [
            "Welcome to OpenRayNux",
            "ordinary language",
            "press Enter",
            "approval",
            "Alt+d",
            "Alt+c",
        ] {
            assert!(shown.contains(phrase), "welcome omitted: {phrase}");
        }
        let mut used = Conversation::new();
        orxnuctl::workflow::submit(&Fake::noop(), used.session_mut(), "   ");
        let shown = render_text_with_notice(&used, None, 100, 40);
        assert!(!shown.contains("Welcome to OpenRayNux"));
    }

    #[test]
    fn composer_placeholder_focus_and_contextual_hints_are_visible() {
        let conv = Conversation::new();
        let shown = render_text_with_notice(&conv, None, 100, 40);
        assert!(shown.contains("Describe what you want OpenRayNux to accomplish"));
        assert!(shown.contains("normal · Ctrl+D advanced"));
        assert!(shown.contains("Enter send · ? help · Ctrl+D advanced"));
    }

    #[test]
    fn review_hints_and_numerical_ceilings_are_shown_without_a_challenge() {
        let mut conv = Conversation::new();
        let fake = fake_session();
        orxnuctl::workflow::submit(&fake, conv.session_mut(), "summarise notes.txt");
        conv.set_review_fits(true);
        let shown = render_text_with_notice(&conv, None, 100, 40);
        assert!(shown.contains("DISCLOSURE REVIEW"));
        assert!(shown.contains("Alt+y approve"));
        assert!(shown.contains("Alt+d decline"));
        assert!(shown.contains("Read up to 65536 bytes"));
        assert!(shown.contains("disclose up to 32768 bytes"));
        assert!(shown.contains("At most 8 observations"));
        assert!(!shown.contains("SYNTHETIC-CHALLENGE"));
    }

    #[test]
    fn startup_notice_is_visible_with_a_safe_next_step() {
        let conv = Conversation::new();
        let notice = crate::app::Notice {
            text: "daemon status: cannot reach the OpenRayNux daemon at /tmp/x".to_owned(),
            is_error: true,
        };
        let shown = render_text_with_notice(&conv, Some(&notice), 100, 40);
        assert!(shown.contains("daemon status"));
        assert!(shown.contains("Next: start orxnud"));
    }

    #[test]
    fn provider_errors_are_friendly_in_normal_and_technical_in_advanced() {
        let id = "tui-0000000000000001";
        let fake = Fake::with_replies(vec![
            Ok(json!({ "task": { "id": id, "state": "pending" } })),
            Ok(json!({ "task": { "id": id }, "claim_generation": 1 })),
            Err(orxnuctl::client::ClientError::Refused {
                code: -32043,
                message: "no provider".to_owned(),
                reason: Some("provider-credential-absent".to_owned()),
                detail: None,
            }),
        ]);
        let mut conv = Conversation::new();
        orxnuctl::workflow::submit(&fake, conv.session_mut(), "summarise notes");
        let normal = render_text_with_notice(&conv, None, 100, 40);
        assert!(
            normal.contains("credential set"),
            "rendered transcript: {normal}"
        );
        conv.toggle_advanced();
        let advanced = render_text_with_notice(&conv, None, 100, 40);
        assert!(advanced.contains("provider-credential-absent"));
        assert!(advanced.contains("advanced · Ctrl+D normal"));
    }

    #[test]
    fn new_output_is_indicated_without_moving_the_reading_position() {
        let mut conv = Conversation::new();
        for _ in 0..3 {
            orxnuctl::workflow::submit(&Fake::noop(), conv.session_mut(), "");
        }
        conv.sync_output();
        assert!(conv.follow());
        conv.page_up(1);
        assert!(!conv.follow());
        for _ in 0..2 {
            orxnuctl::workflow::submit(&Fake::noop(), conv.session_mut(), "");
        }
        conv.sync_output();
        let scroll = conv.scroll();
        assert!(conv.has_new_output_below(1));
        // Unrelated rendering does not silently move the reader.
        let _ = render_text_with_notice(&conv, None, 100, 40);
        assert_eq!(conv.scroll(), scroll);
        conv.follow_bottom();
        assert!(conv.follow());
        assert!(!conv.has_new_output_below(1));
    }
}
