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

    /// Return to the newest entry.
    pub fn follow_bottom(&mut self) {
        self.follow = true;
        self.scroll = 0;
    }

    /// Whether new output has arrived while the person was scrolled away.
    #[must_use]
    pub fn has_new_output_below(&self, visible: usize) -> bool {
        !self.follow && self.scroll + visible < self.session.events().len()
    }
}

/// The transcript as styled lines, newest last.
pub fn transcript_lines(session: &Session) -> Vec<Line<'static>> {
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
            Span::raw(safe_text(&event.text)),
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

/// Draws the conversational screen.
pub fn render(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    conv: &Conversation,
    status: Option<&Value>,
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
    let banner = Paragraph::new(vec![
        Line::from(Span::styled(
            "OpenRayNux",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(format!(
            "  daemon: {} · session · {phase}",
            if status.is_some() {
                "connected"
            } else {
                "unavailable"
            }
        )),
    ])
    .block(Block::default().borders(Borders::BOTTOM));
    frame.render_widget(banner, chunks[0]);

    let mut body_lines = transcript_lines(conv.session());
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
                "  ↑/↓ scroll · PgUp/PgDn page · Alt+y approve · Alt+d decline · Alt+e execute",
                "  Alt+c cancel (twice to confirm) · Esc close/quit",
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
            "  ↓ new output below",
            Style::default().fg(Color::Yellow),
        )));
    }
    let transcript = Paragraph::new(body_lines)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title("Conversation"))
        .scroll((conv.scroll() as u16, 0));
    frame.render_widget(transcript, chunks[1]);

    let mut composer_lines: Vec<Line<'static>> = conv
        .composer()
        .lines()
        .iter()
        .map(|line| Line::from(safe_text(line)))
        .collect();
    if composer_lines.is_empty() {
        composer_lines.push(Line::from(String::new()));
    }
    composer_lines.push(Line::from(Span::styled(
        "Enter send · Shift+Enter newline · ? help",
        Style::default().fg(Color::DarkGray),
    )));
    let composer = Paragraph::new(composer_lines)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title("You"));
    frame.render_widget(composer, chunks[2]);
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
}
