//! The conversational workspace: presentation state and module boundaries.
//!
//! Only presentation state lives here. The workflow itself is
//! `orxnuctl::workflow::Session`; this module renders daemon answers and forwards keys.
//! No task, policy, approval or execution rule is decided in this crate.

pub mod geometry;
pub mod screen;
pub mod theme;
pub mod widgets;

pub use screen::render;
#[allow(unused_imports)]
pub use theme::{Theme, ThemeKind};

use crate::app::Notice;
use orxnuctl::workflow::{
    CancelStage, DoneOutcome, OutstandingWork, Phase, RecoveryCause, Session,
};
use serde_json::Value;

/// A multiline text editor with a visible cursor.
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
    /// Semantic theme used by every widget.
    theme: Theme,
    /// Last read-only `provider/status` reply, verbatim as non-secret JSON.
    provider_status: Option<Value>,
    /// Safe compatibility/availability notice when status cannot be obtained.
    provider_notice: Option<String>,
    /// Whether the read-only settings/status view is showing.
    settings: bool,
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
            theme: Theme::detect(),
            provider_status: None,
            provider_notice: None,
            settings: false,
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

    /// Current theme.
    #[must_use]
    pub const fn theme(&self) -> Theme {
        self.theme
    }

    /// Cycle to the next theme. Presentation only.
    pub fn cycle_theme(&mut self) {
        self.theme.cycle();
    }

    /// Last provider status reply, if any.
    #[must_use]
    pub fn provider_status(&self) -> Option<&Value> {
        self.provider_status.as_ref()
    }

    /// Provider status compatibility/availability notice.
    #[must_use]
    pub fn provider_notice(&self) -> Option<&str> {
        self.provider_notice.as_deref()
    }

    /// Whether the read-only settings view is open.
    #[must_use]
    pub const fn settings(&self) -> bool {
        self.settings
    }

    /// Toggle the read-only settings view.
    pub fn toggle_settings(&mut self) {
        self.settings = !self.settings;
    }

    /// Records a successful provider status reply.
    pub fn set_provider_status(&mut self, status: Value) {
        self.provider_status = Some(status);
        self.provider_notice = None;
    }

    /// Records why provider status is unavailable. The text must already be safe.
    pub fn set_provider_notice(&mut self, notice: impl Into<String>) {
        self.provider_status = None;
        self.provider_notice = Some(notice.into());
    }

    /// A cheap fingerprint of everything the renderer draws. The event loop uses it to
    /// redraw only when something actually changed, instead of redrawing at the poll rate.
    #[must_use]
    pub fn frame_key(
        &self,
        status: Option<&Value>,
        notice: Option<&Notice>,
        size: (u16, u16),
    ) -> FrameKey {
        FrameKey {
            phase: self.session.phase(),
            done_outcome: self.session.done_outcome(),
            recovery_cause: self.session.recovery_cause(),
            cancel_stage: self.session.cancel_stage(),
            cancel_in_doubt: self.session.cancel_in_doubt(),
            cancel_non_cancellable: self.session.cancel_non_cancellable(),
            cancel_requested_pending: self.session.cancel_requested_pending(),
            no_replay: self.session.no_replay(),
            outstanding: self.session.outstanding().to_vec(),
            outstanding_overflow: self.session.outstanding_overflow(),
            render_revision: self.session.render_revision(),
            events: self.session.events().len(),
            scroll: self.scroll,
            follow: self.follow,
            new_output: self.new_output,
            help: self.help,
            advanced: self.advanced,
            review: self.session.review().is_some(),
            review_fits: self.review_fits,
            theme: self.theme,
            settings: self.settings,
            provider_status: self
                .provider_status
                .as_ref()
                .map_or_else(String::new, Value::to_string),
            provider_notice: self.provider_notice.clone().unwrap_or_default(),
            composer: self.composer.text(),
            composer_cursor: self.composer.cursor(),
            notice: notice.map_or_else(String::new, |n| n.text.clone()),
            notice_is_error: notice.is_some_and(|n| n.is_error),
            connected: status.is_some(),
            size,
        }
    }
}

/// Complete fingerprint of every presentation and workflow state drawn by [`render`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameKey {
    phase: Phase,
    done_outcome: Option<DoneOutcome>,
    recovery_cause: Option<RecoveryCause>,
    cancel_stage: CancelStage,
    cancel_in_doubt: bool,
    cancel_non_cancellable: bool,
    cancel_requested_pending: bool,
    no_replay: bool,
    outstanding: Vec<OutstandingWork>,
    outstanding_overflow: usize,
    render_revision: u64,
    events: usize,
    scroll: usize,
    follow: bool,
    new_output: bool,
    help: bool,
    advanced: bool,
    review: bool,
    review_fits: bool,
    theme: Theme,
    settings: bool,
    provider_status: String,
    provider_notice: String,
    composer: String,
    composer_cursor: (usize, usize),
    notice: String,
    notice_is_error: bool,
    connected: bool,
    size: (u16, u16),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conversation::screen::render;
    use crate::conversation::widgets::{review_lines, transcript_lines};
    use orxnuctl::workflow::Phase;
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
        assert!(transcript_lines(conv.session(), conv.theme()).is_empty());
        assert!(review_lines(conv.session(), conv.theme()).is_empty());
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

    fn fake_write_session(contents: &str) -> Fake {
        let id = "tui-0000000000000001";
        Fake::with_replies(vec![
            Ok(json!({ "task": { "id": id, "state": "pending" } })),
            Ok(json!({ "task": { "id": id }, "claim_generation": 7 })),
            Ok(json!({
                "proposal": {
                    "proposal_id": "p-w1",
                    "task_id": id,
                    "status": "pending",
                    "capability": "filesystem/write-text",
                    "target": "notes/out.txt",
                    "params": json!({ "path": "notes/out.txt", "contents": contents }).to_string()
                },
                "waiting_for": "human-approval"
            })),
        ])
    }

    /// Phase 2G: the write card shows destination and exact contents.
    #[test]
    fn a_write_review_card_shows_destination_and_exact_contents() {
        let mut conv = Conversation::new();
        let fake = fake_write_session("line one\nline two\n");
        orxnuctl::workflow::submit(&fake, conv.session_mut(), "write notes/out.txt");
        assert_eq!(conv.session().phase(), Phase::AwaitingReview);
        assert!(conv.session().write_review().is_some());
        let shown = render_text(&conv, 100, 40);
        assert!(shown.contains("FILESYSTEM WRITE"), "{shown}");
        assert!(shown.contains("notes/out.txt"), "{shown}");
        assert!(shown.contains("line one"), "{shown}");
        assert!(shown.contains("line two"), "{shown}");
        assert!(shown.contains("18 bytes, 3 lines"), "{shown}");
    }

    /// Phase 2G: empty contents are a complete, inspectable preview (one
    /// empty content line), not a missing review.
    #[test]
    fn a_write_review_card_handles_empty_contents() {
        let mut conv = Conversation::new();
        let fake = fake_write_session("");
        orxnuctl::workflow::submit(&fake, conv.session_mut(), "write empty file");
        assert_eq!(conv.session().phase(), Phase::AwaitingReview);
        let shown = render_text(&conv, 100, 40);
        assert!(shown.contains("FILESYSTEM WRITE"), "{shown}");
        assert!(shown.contains("0 bytes, 1 line"), "{shown}");
    }

    /// Phase 2G: untrusted control characters are escaped for display and can
    /// never reach the terminal raw.
    #[test]
    fn a_write_review_escapes_control_characters() {
        let mut conv = Conversation::new();
        let fake = fake_write_session("a\tb\rc\u{1b}[31mRED\u{7}");
        orxnuctl::workflow::submit(&fake, conv.session_mut(), "write styled file");
        let shown = render_text(&conv, 100, 40);
        assert!(shown.contains("^I"), "tab escaped: {shown:?}");
        assert!(shown.contains("^M"), "CR escaped: {shown:?}");
        assert!(shown.contains("^["), "ESC escaped: {shown:?}");
        assert!(
            !shown.contains('\u{1b}'),
            "raw ESC reached terminal: {shown:?}"
        );
        assert!(
            !shown.contains('\u{7}'),
            "raw BEL reached terminal: {shown:?}"
        );
    }

    /// Phase 2G: an over-long write is visibly incomplete while undisplayable,
    /// and geometry recomputation on resize flips eligibility (no stale fits).
    #[test]
    fn a_long_write_preview_is_incomplete_and_geometry_remeasures() {
        let contents = (0..20)
            .map(|i| format!("line number {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut conv = Conversation::new();
        let fake = fake_write_session(&contents);
        orxnuctl::workflow::submit(&fake, conv.session_mut(), "write twenty lines");
        assert_eq!(conv.session().phase(), Phase::AwaitingReview);

        let lines = review_lines(conv.session(), conv.theme());
        let text = lines
            .iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            text.contains("INCOMPLETE PREVIEW"),
            "undisplayable write must be marked: {text}"
        );

        let big = crate::conversation::geometry::measure(conv.session(), 120, 40, &lines);
        assert!(big.fits, "120x40 fits twenty lines: {big:?}");
        let small = crate::conversation::geometry::measure(conv.session(), 80, 24, &lines);
        assert!(!small.fits, "80x24 must not fit twenty lines: {small:?}");
        let mid = crate::conversation::geometry::measure(conv.session(), 100, 30, &lines);
        assert!(!mid.fits, "100x30 must not fit twenty lines: {mid:?}");

        // Once measured as displayable at the large size, the incomplete
        // marker disappears; shrinking the terminal re-marks it via the main
        // loop's size-keyed re-measurement (geometry_key includes size).
        conv.set_review_fits(true);
        let lines = review_lines(conv.session(), conv.theme());
        let text = lines
            .iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!text.contains("INCOMPLETE PREVIEW"), "{text}");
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

    #[test]
    fn frame_key_changes_only_when_the_screen_should_change() {
        let mut conv = Conversation::new();
        let base = conv.frame_key(None, None, (100, 30));
        assert_eq!(base, conv.frame_key(None, None, (100, 30)));
        conv.toggle_help();
        assert_ne!(base, conv.frame_key(None, None, (100, 30)));
        conv.toggle_help();
        assert_eq!(base, conv.frame_key(None, None, (100, 30)));
        assert_ne!(base, conv.frame_key(None, None, (90, 30)));
        conv.composer_mut().insert('x');
        assert_ne!(base, conv.frame_key(None, None, (100, 30)));
    }

    #[test]
    fn theme_cycle_is_presentation_only() {
        let mut conv = Conversation::new();
        let before = conv.theme();
        conv.cycle_theme();
        assert_ne!(conv.theme(), before);
        assert!(conv.session().events().is_empty());
    }

    #[test]
    fn a_completed_task_is_rendered_as_a_result_not_a_proposal_failure() {
        let id = "tui-0000000000000001";
        let fake = Fake(Mutex::new(vec![
            Ok(json!({ "task": { "id": id, "state": "pending" } })),
            Ok(json!({ "task": { "id": id }, "claim_generation": 7 })),
            Ok(json!({
                "completed": true,
                "state": "completed",
                "summary": "Nothing to do"
            })),
        ]));
        let mut conv = Conversation::new();
        orxnuctl::workflow::submit(&fake, conv.session_mut(), "check the report");
        let shown = render_text_with_notice(&conv, None, 100, 40);
        assert!(shown.contains("Result: OpenRayNux completed this task"));
        assert!(shown.contains("Summary: Nothing to do"));
        assert!(!shown.contains("no usable proposal id"));
        assert!(!shown.contains("Notice: The provider reply"));
    }

    #[test]
    fn t2a1_refuted_execution_is_not_rendered_as_successful_result() {
        let id = "tui-0000000000000001";
        let mut conv = Conversation::new();
        orxnuctl::workflow::submit(
            &Fake::with_replies(vec![
                Ok(json!({ "task": { "id": id, "state": "pending" } })),
                Ok(json!({ "task": { "id": id }, "claim_generation": 1 })),
                Ok(json!({
                    "proposal": { "proposal_id": "p-1", "task_id": id, "status": "pending" },
                    "waiting_for": "human-approval"
                })),
                Ok(json!({
                    "preview": {
                        "proposal_id": "p-1", "task_id": id,
                        "proposal_kind": "direct-proposal",
                        "requires_confirmation": false,
                        "operation": "text/word-count",
                        "approval_allowed": true
                    }
                })),
                Ok(json!({ "approval": { "digest": "a".repeat(64) } })),
            ]),
            conv.session_mut(),
            "do it",
        );
        assert_eq!(conv.session().phase(), Phase::ReadyToExecute);
        let refuted = json!({
            "proposal": {
                "proposal_id": "p-1", "task_id": id, "attempt_no": 1, "status": "approved"
            },
            "verified": false, "refuted": true, "undetermined": false,
            "result": "refuted",
            "uncertainty": { "settled": true, "task_state": "needs-verification", "awaiting": "human-adjudication" },
            "task": Value::Null, "step": Value::Null
        });
        orxnuctl::workflow::execute(&Fake::with_replies(vec![Ok(refuted)]), conv.session_mut());
        let text = render_text_with_notice(&conv, None, 120, 40);
        assert!(
            text.contains("could not confirm its effect"),
            "rendered: {text}"
        );
        assert!(!text.contains("The action completed and was verified"));
        assert!(!text.contains("Result: The action completed"));
    }

    #[test]
    fn t2a1_unresolved_warning_is_not_hidden_by_a_provider_hint() {
        let id = "tui-0000000000000001";
        let mut conv = Conversation::new();
        orxnuctl::workflow::submit(
            &Fake::with_replies(vec![
                Ok(json!({ "task": { "id": id, "state": "pending" } })),
                Ok(json!({ "task": { "id": id }, "claim_generation": 1 })),
                Err(orxnuctl::client::ClientError::Refused {
                    code: -32043,
                    message: "refused".to_owned(),
                    reason: Some("provider-unreachable".to_owned()),
                    detail: None,
                }),
            ]),
            conv.session_mut(),
            "do it",
        );
        let text = render_text_with_notice(&conv, None, 120, 40);
        assert!(
            text.contains("could not be established"),
            "rendered: {text}"
        );
        assert!(text.contains("still be outstanding"), "rendered: {text}");
        assert!(
            text.contains("Check its network/URL"),
            "provider guidance must appear alongside unresolved warning: {text}"
        );
    }

    #[test]
    fn t2a1_provider_summary_is_never_rewritten_as_an_error_hint() {
        let id = "tui-0000000000000001";
        let mut conv = Conversation::new();
        orxnuctl::workflow::submit(
            &Fake::with_replies(vec![
                Ok(json!({ "task": { "id": id, "state": "pending" } })),
                Ok(json!({ "task": { "id": id }, "claim_generation": 1 })),
                Ok(json!({
                    "completed": true,
                    "state": "completed",
                    "summary": "provider-unreachable was only a label in this summary"
                })),
            ]),
            conv.session_mut(),
            "do it",
        );
        let text = render_text_with_notice(&conv, None, 120, 40);
        assert!(
            text.contains("provider-unreachable was only a label"),
            "rendered: {text}"
        );
        assert!(!text.contains("Check its network/URL"));
    }

    #[test]
    fn t2a1_outstanding_work_from_a_declined_request_is_rendered_after_a_new_request() {
        let first = "tui-0000000000000001";
        let second = "tui-0000000000000002";
        let mut conv = Conversation::new();
        orxnuctl::workflow::submit(
            &Fake::with_replies(vec![
                Ok(json!({ "task": { "id": first, "state": "pending" } })),
                Ok(json!({ "task": { "id": first }, "claim_generation": 7 })),
                Ok(json!({
                    "proposal": { "proposal_id": "p-read", "task_id": first, "status": "pending" },
                    "waiting_for": "human-approval"
                })),
                Ok(json!({
                    "preview": {
                        "proposal_id": "p-read", "task_id": first,
                        "proposal_kind": "model-initiated-file-read",
                        "requires_confirmation": true,
                        "operation": "file-read",
                        "approval_allowed": true
                    }
                })),
                Ok(json!({
                    "preview": {
                        "proposal_id": "p-read", "task_id": first,
                        "proposal_kind": "model-initiated-file-read",
                        "requires_confirmation": true,
                        "operation": "file-read",
                        "challenge": "SYNTHETIC-CHALLENGE",
                        "approval_allowed": true
                    }
                })),
            ]),
            conv.session_mut(),
            "read notes",
        );
        assert_eq!(conv.session().phase(), Phase::AwaitingReview);
        orxnuctl::workflow::decide(&Fake::noop(), conv.session_mut(), false);
        assert!(
            render_text_with_notice(&conv, None, 120, 40).contains("declined · task still waiting")
        );
        orxnuctl::workflow::submit(
            &Fake::with_replies(vec![
                Ok(json!({ "task": { "id": second, "state": "pending" } })),
                Ok(json!({ "task": { "id": second }, "claim_generation": 9 })),
                Ok(json!({ "completed": true, "state": "completed" })),
            ]),
            conv.session_mut(),
            "a new request",
        );
        let normal = render_text_with_notice(&conv, None, 120, 40);
        assert!(normal.contains("Earlier work:"), "rendered: {normal}");
        assert!(
            normal.contains("waiting for a decision"),
            "rendered: {normal}"
        );
        assert!(
            !normal.contains(first),
            "Normal mode must hide task IDs: {normal}"
        );
        assert!(
            !normal.contains("p-read"),
            "Normal mode must hide proposal IDs: {normal}"
        );
        assert!(!normal.contains("SYNTHETIC-CHALLENGE"));
        assert_eq!(conv.session().task_id(), Some(second));

        conv.toggle_advanced();
        let advanced = render_text_with_notice(&conv, None, 120, 40);
        assert!(advanced.contains("[declined]"), "rendered: {advanced}");
        assert!(
            advanced.contains(first),
            "Advanced mode shows task ID: {advanced}"
        );
        assert!(
            advanced.contains("p-read"),
            "Advanced mode shows proposal ID: {advanced}"
        );
        assert!(
            advanced.contains("worker=tui"),
            "Advanced mode shows worker: {advanced}"
        );
        assert!(!advanced.contains("SYNTHETIC-CHALLENGE"));
    }

    fn approved_flow(conv: &mut Conversation, id: &str, proposal_id: &str) {
        orxnuctl::workflow::submit(
            &Fake::with_replies(vec![
                Ok(json!({ "task": { "id": id, "state": "pending" } })),
                Ok(json!({ "task": { "id": id }, "claim_generation": 1 })),
                Ok(json!({
                    "proposal": { "proposal_id": proposal_id, "task_id": id, "status": "pending" },
                    "waiting_for": "human-approval"
                })),
                Ok(json!({
                    "preview": {
                        "proposal_id": proposal_id, "task_id": id,
                        "proposal_kind": "direct-proposal",
                        "requires_confirmation": false,
                        "operation": "text/word-count",
                        "approval_allowed": true
                    }
                })),
                Ok(json!({ "approval": { "digest": "a".repeat(64) } })),
            ]),
            conv.session_mut(),
            "count words",
        );
    }

    #[test]
    fn phase_c_partial_cancellation_header_and_hint_never_claim_completion() {
        let mut conv = Conversation::new();
        approved_flow(&mut conv, "tui-0000000000000001", "p-pc");
        let fake = Fake::with_replies(vec![Ok(json!({
            "task": { "id": "tui-0000000000000001", "state": "waiting-for-user" },
            "cancelled": false,
            "cancel_requested": true,
            "cancellation_outcome": "cancellation-requested",
            "task_id": "tui-0000000000000001",
        }))]);
        orxnuctl::workflow::cancel(&fake, conv.session_mut(), true);
        let shown = render_text_with_notice(&conv, None, 120, 40);
        assert!(
            shown.contains("cancellation requested · not finished"),
            "{shown}"
        );
        assert!(
            shown.contains("Cancellation requested · Alt+i inspect"),
            "{shown}"
        );
        assert!(
            conv.session().cancel_requested_pending(),
            "partial state must remain visible"
        );
        assert_eq!(
            conv.session().task_id(),
            Some("tui-0000000000000001"),
            "task context survives an uncertain cancellation"
        );
    }

    #[test]
    fn t2a1_header_labels_and_composer_hints_distinguish_recovery_and_cancel_states() {
        // 1. ExecutionPreparationNeedsRecovery vs ExecutionMayHaveOccurred.
        let mut conv_prep = Conversation::new();
        approved_flow(&mut conv_prep, "tui-0000000000000001", "p-prep");
        orxnuctl::workflow::execute(
            &Fake::with_replies(vec![Err(orxnuctl::client::ClientError::Refused {
                code: -32043,
                message: "supervisor down".to_owned(),
                reason: Some("execution-supervisor-unavailable".to_owned()),
                detail: None,
            })]),
            conv_prep.session_mut(),
        );
        let shown = render_text_with_notice(&conv_prep, None, 120, 40);
        assert!(
            shown.contains("stopped before dispatch · task needs recovery"),
            "{shown}"
        );
        assert!(
            shown.contains("Stopped before dispatch · Alt+c cancel twice"),
            "{shown}"
        );

        let mut conv_exec = Conversation::new();
        approved_flow(&mut conv_exec, "tui-0000000000000001", "p-exec");
        orxnuctl::workflow::execute(
            &Fake::with_replies(vec![Err(orxnuctl::client::ClientError::Transport(
                "eof".to_owned(),
            ))]),
            conv_exec.session_mut(),
        );
        let shown_exec = render_text_with_notice(&conv_exec, None, 120, 40);
        assert!(
            shown_exec.contains("outcome uncertain · inspect execution"),
            "{shown_exec}"
        );
        assert!(
            shown_exec.contains("Execution uncertain · Alt+c cancel twice"),
            "{shown_exec}"
        );

        // 2. cancel_in_doubt suppresses Alt+c cancel offer and Type-a-new-request reassurance.
        let mut conv_cancel_doubt = Conversation::new();
        approved_flow(&mut conv_cancel_doubt, "tui-0000000000000001", "p-cd");
        orxnuctl::workflow::cancel(&Fake::noop(), conv_cancel_doubt.session_mut(), false);
        orxnuctl::workflow::cancel(
            &Fake::with_replies(vec![Err(orxnuctl::client::ClientError::Transport(
                "eof".to_owned(),
            ))]),
            conv_cancel_doubt.session_mut(),
            true,
        );
        let shown_cd = render_text_with_notice(&conv_cancel_doubt, None, 120, 40);
        assert!(
            shown_cd.contains("stopped · cancel outcome unknown"),
            "{shown_cd}"
        );
        assert!(
            shown_cd.contains("Cancel outcome unconfirmed · Alt+i inspect"),
            "{shown_cd}"
        );
        assert!(!shown_cd.contains("Alt+c cancel twice"), "{shown_cd}");
        assert!(!shown_cd.contains("Type a new request"), "{shown_cd}");

        // 3. Combined Execution uncertainty + cancel_in_doubt keeps combined warning visible.
        orxnuctl::workflow::cancel(&Fake::noop(), conv_exec.session_mut(), false);
        orxnuctl::workflow::cancel(
            &Fake::with_replies(vec![Err(orxnuctl::client::ClientError::Transport(
                "eof".to_owned(),
            ))]),
            conv_exec.session_mut(),
            true,
        );
        let combined = render_text_with_notice(&conv_exec, None, 120, 40);
        assert!(
            combined.contains("Execution & cancel uncertain · Alt+i inspect"),
            "{combined}"
        );
        assert!(!combined.contains("Type a new request"), "{combined}");
    }

    #[test]
    fn t2a1_frame_key_tracks_every_visible_transition_including_constant_length_and_cursor() {
        let mut conv = Conversation::new();
        let size = (120, 40);
        let status = json!({ "status": "ok" });

        // 1. Composer cursor move with identical text must change FrameKey.
        conv.composer_mut().paste("ab");
        let k_cursor_end = conv.frame_key(Some(&status), None, size);
        conv.composer_mut().left();
        let k_cursor_mid = conv.frame_key(Some(&status), None, size);
        assert_ne!(
            k_cursor_end, k_cursor_mid,
            "cursor movement must change FrameKey"
        );

        // 2. Notice `is_error` flip with identical text must change FrameKey.
        let n_info = Notice {
            text: "same".to_owned(),
            is_error: false,
        };
        let n_err = Notice {
            text: "same".to_owned(),
            is_error: true,
        };
        assert_ne!(
            conv.frame_key(Some(&status), Some(&n_info), size),
            conv.frame_key(Some(&status), Some(&n_err), size),
        );

        // 3. Cancel stage + render_revision changes alter FrameKey immediately.
        let id1 = "tui-0000000000000001";
        approved_flow(&mut conv, id1, "p-1");
        orxnuctl::workflow::execute(
            &Fake::with_replies(vec![Ok(json!({
                "proposal": { "proposal_id": "p-1", "task_id": id1, "attempt_no": 1, "status": "approved" },
                "verified": true, "refuted": false, "undetermined": false,
                "result": "verified", "uncertainty": Value::Null,
                "task": { "id": id1, "state": "awaiting-next-step", "attempts": 0, "steps_completed": 1, "max_steps": 2 },
                "step": { "completed": 1, "steps_completed": 1, "max_steps": 2, "next_step": 2 }
            }))]),
            conv.session_mut(),
        );
        let k_step1 = conv.frame_key(Some(&status), None, size);
        orxnuctl::workflow::cancel(&Fake::noop(), conv.session_mut(), false);
        let k_cancel_stage = conv.frame_key(Some(&status), None, size);
        assert_ne!(k_step1, k_cancel_stage);
        orxnuctl::workflow::abandon_cancel(conv.session_mut());

        // 4. Overflow eviction changes outstanding content even while `outstanding.len() == 3` stays constant.
        for i in 2..=5 {
            let id = format!("tui-{i:016x}");
            let pid = format!("p-{i}");
            approved_flow(&mut conv, &id, &pid);
            orxnuctl::workflow::execute(
                &Fake::with_replies(vec![Ok(json!({
                    "proposal": { "proposal_id": pid, "task_id": id, "attempt_no": 1, "status": "approved" },
                    "verified": true, "refuted": false, "undetermined": false,
                    "result": "verified", "uncertainty": Value::Null,
                    "task": { "id": id, "state": "awaiting-next-step", "attempts": 0, "steps_completed": 1, "max_steps": 2 },
                    "step": { "completed": 1, "steps_completed": 1, "max_steps": 2, "next_step": 2 }
                }))]),
                conv.session_mut(),
            );
        }
        let k_before_evict = conv.frame_key(Some(&status), None, size);
        let id6 = "tui-0000000000000006";
        approved_flow(&mut conv, id6, "p-6");
        let k_after_evict = conv.frame_key(Some(&status), None, size);
        assert_eq!(conv.session().outstanding().len(), 3);
        assert_ne!(
            k_before_evict, k_after_evict,
            "constant-length outstanding eviction must change FrameKey"
        );
        assert_eq!(conv.session().outstanding_overflow(), 2);
    }

    #[test]
    fn t2a1_narrow_40x12_header_wraps_and_overflow_cli_guidance_never_hardcodes_worker() {
        // 1. Narrow 40x12 renders complete recovery status without clipping.
        let mut conv = Conversation::new();
        approved_flow(&mut conv, "tui-0000000000000001", "p-narrow");
        orxnuctl::workflow::execute(
            &Fake::with_replies(vec![Err(orxnuctl::client::ClientError::Transport(
                "eof".to_owned(),
            ))]),
            conv.session_mut(),
        );
        let narrow = render_text(&conv, 40, 12);
        assert!(
            narrow.contains("outcome uncertain") && narrow.contains("inspect"),
            "narrow 40x12 header must wrap without truncating recovery status:\n{narrow}"
        );

        // 2. Overflow transcript note avoids hardcoded `--worker tui` and names `task list` limitation.
        let mut conv_over = Conversation::new();
        for i in 1..=5 {
            let id = format!("tui-{i:016x}");
            let pid = format!("p-{i}");
            approved_flow(&mut conv_over, &id, &pid);
            orxnuctl::workflow::execute(
                &Fake::with_replies(vec![Ok(json!({
                    "proposal": { "proposal_id": pid, "task_id": id, "attempt_no": 1, "status": "approved" },
                    "verified": true, "refuted": false, "undetermined": false,
                    "result": "verified", "uncertainty": Value::Null,
                    "task": { "id": id, "state": "awaiting-next-step", "attempts": 0, "steps_completed": 1, "max_steps": 2 },
                    "step": { "completed": 1, "steps_completed": 1, "max_steps": 2, "next_step": 2 }
                }))]),
                conv_over.session_mut(),
            );
        }
        let normal = render_text(&conv_over, 120, 40);
        assert!(
            normal.contains("Earlier work overflow: 1 older open task(s)"),
            "{normal}"
        );
        assert!(normal.contains("orxnuctl task list"), "{normal}");
        assert!(
            normal.contains("does not expose worker identity"),
            "{normal}"
        );
        assert!(
            normal.contains("orxnuctl task continue --task <TASK_ID> --worker <WORKER>"),
            "{normal}"
        );
        assert!(
            normal.contains("orxnuctl task cancel --id <TASK_ID>"),
            "{normal}"
        );
        assert!(!normal.contains("--worker tui"), "{normal}");
        assert!(
            !normal.contains("tui-0000000000000001"),
            "Normal hides task IDs: {normal}"
        );

        conv_over.toggle_advanced();
        let advanced = render_text(&conv_over, 120, 40);
        assert!(
            advanced.contains("[step-boundary] task=tui-0000000000000002"),
            "{advanced}"
        );
        assert!(advanced.contains("worker=tui"), "{advanced}");
    }

    #[test]
    fn t2a1_multistep_ratatui_testbackend_boundary_replacement_and_step2_completion() {
        let mut conv = Conversation::new();
        let id1 = "tui-0000000000000001";
        approved_flow(&mut conv, id1, "p-step1");
        orxnuctl::workflow::execute(
            &Fake::with_replies(vec![Ok(json!({
                "proposal": { "proposal_id": "p-step1", "task_id": id1, "attempt_no": 1, "status": "approved" },
                "verified": true, "refuted": false, "undetermined": false,
                "result": "verified", "uncertainty": Value::Null,
                "task": { "id": id1, "state": "awaiting-next-step", "attempts": 0, "steps_completed": 1, "max_steps": 2 },
                "step": { "completed": 1, "steps_completed": 1, "max_steps": 2, "next_step": 2 }
            }))]),
            conv.session_mut(),
        );
        let step1_ui = render_text(&conv, 120, 40);
        assert!(
            step1_ui.contains("step completed · next step pending"),
            "{step1_ui}"
        );
        assert!(step1_ui.contains("step boundary"), "{step1_ui}");

        // Starting a new request captures task 1 as Earlier work without exposing its IDs in Normal mode.
        let id2 = "tui-0000000000000002";
        approved_flow(&mut conv, id2, "p-step2");
        orxnuctl::workflow::execute(
            &Fake::with_replies(vec![Ok(json!({
                "proposal": { "proposal_id": "p-step2", "task_id": id2, "attempt_no": 1, "status": "approved" },
                "verified": true, "refuted": false, "undetermined": false,
                "result": "verified", "uncertainty": Value::Null,
                "task": { "id": id2, "state": "completed", "attempts": 0, "steps_completed": 2, "max_steps": 2 },
                "step": { "completed": 2, "steps_completed": 2, "max_steps": 2, "next_step": 3 }
            }))]),
            conv.session_mut(),
        );
        let normal_step2_ui = render_text(&conv, 120, 40);
        assert!(normal_step2_ui.contains("completed"), "{normal_step2_ui}");
        assert!(
            normal_step2_ui.contains("Earlier work: A step completed earlier"),
            "{normal_step2_ui}"
        );
        assert!(
            !normal_step2_ui.contains(id1),
            "Normal must hide retained IDs: {normal_step2_ui}"
        );

        conv.toggle_advanced();
        let adv_step2_ui = render_text(&conv, 120, 40);
        assert!(
            adv_step2_ui.contains("[step-boundary] task=tui-0000000000000001"),
            "{adv_step2_ui}"
        );
    }
}
