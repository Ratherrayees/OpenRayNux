//! The terminal event loop and rendering for the `orxnu-tui` vertical slice.

use std::io::{self, Stdout};

use crossterm::{
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind,
        KeyModifiers,
    },
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use orxnu_tui::App;
#[cfg(test)]
use orxnu_tui::Input;
#[cfg(test)]
use orxnu_tui::app::ReviewGeometry;
use orxnu_tui::app::Rpc;
use orxnu_tui::conversation::{self, Conversation, FrameKey, geometry, widgets};
#[cfg(test)]
use orxnuctl::approval::{safe_recipient, safe_text};
#[cfg(test)]
use orxnuctl::task::disclosure_prose_complete;
#[cfg(test)]
use orxnuctl::task::safe_disclosure_prose;
use orxnuctl::workflow::{self, CancelStage};
#[cfg(test)]
use ratatui::{
    Frame,
    buffer::Buffer,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph, Widget, Wrap},
};
use ratatui::{Terminal, backend::CrosstermBackend, layout::Rect};
#[cfg(test)]
use serde_json::Value;
use serde_json::json;

/// Restores the terminal even when the event loop unwinds.
struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, DisableBracketedPaste);
    }
}

/// Reads the daemon's active provider configuration. This is a local IPC read: no
/// provider request, no credential value for display and no configuration mutation.
fn refresh_provider_status<R: Rpc>(app: &App<R>, conversation: &mut Conversation) {
    match app.client().call("provider/status", json!({})) {
        Ok(status) => conversation.set_provider_status(status),
        Err(error) => {
            let reason = error.structured_reason().unwrap_or_default();
            let notice = if reason.contains("method-not-found") || reason.contains("unknown-method")
            {
                "This daemon does not expose provider status; use daemon startup flags to configure the provider."
            } else if matches!(error, orxnuctl::client::ClientError::Unavailable { .. }) {
                "The daemon is unavailable; provider status cannot be reported."
            } else {
                "Provider status is unavailable on this daemon."
            };
            conversation.set_provider_notice(notice);
        }
    }
}

fn main() -> io::Result<()> {
    let mut app = App::new();
    app.refresh();

    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableBracketedPaste)?;
    enable_raw_mode()?;
    let _guard = TerminalGuard;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    let mut conversation = Conversation::new();
    refresh_provider_status(&app, &mut conversation);
    let result = run(&mut terminal, &mut app, &mut conversation);
    terminal.show_cursor()?;
    result
}

fn run(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    app: &mut App,
    conversation: &mut Conversation,
) -> io::Result<()> {
    let mut last_frame: Option<FrameKey> = None;
    let mut last_geometry: Option<(bool, (u16, u16), usize)> = None;
    loop {
        conversation.sync_output();
        let size = terminal.size()?;
        let screen = Rect::new(0, 0, size.width, size.height);

        // Geometry is measured only when the review, the event count or the terminal
        // size changes. The same calculation feeds the renderer and the approval gate.
        let geometry_key = (
            conversation.session().review().is_some()
                || conversation.session().write_review().is_some(),
            (screen.width, screen.height),
            conversation.session().events().len(),
        );
        if last_geometry != Some(geometry_key) {
            if conversation.session().review().is_some()
                || conversation.session().write_review().is_some()
            {
                let lines = widgets::review_lines(conversation.session(), conversation.theme());
                let measured =
                    geometry::measure(conversation.session(), screen.width, screen.height, &lines);
                conversation.set_review_fits(measured.fits);
            }
            last_geometry = Some(geometry_key);
        }

        let frame_key = conversation.frame_key(
            app.status.as_ref(),
            app.notice.as_ref(),
            (screen.width, screen.height),
        );
        if last_frame.as_ref() != Some(&frame_key) {
            terminal.draw(|frame| {
                conversation::render(
                    frame,
                    frame.area(),
                    conversation,
                    app.status.as_ref(),
                    app.notice.as_ref(),
                )
            })?;
            last_frame = Some(frame_key);
        }
        if !event::poll(std::time::Duration::from_millis(250))? {
            continue;
        }
        let incoming = event::read()?;
        if let Event::Paste(text) = incoming {
            if !conversation.advanced() {
                conversation.composer_mut().paste(&text);
            }
            continue;
        }
        let Event::Key(key) = incoming else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        let visible = screen.height.saturating_sub(8) as usize;
        handle_conversation_key(app, conversation, key, visible);
        if app.should_quit {
            return Ok(());
        }
        continue;
    }
}

/// Handles one key in normal (conversational) mode.
///
/// Command letters are active only while the composer is empty, so ordinary words such
/// as "c" or "d" can always be typed. Escape is the safe exit from every unsubmitted
/// state: an open confirmation first, then a nonempty composer, then help/advanced,
/// then the application itself.
fn handle_conversation_key<R: Rpc>(
    app: &mut App<R>,
    conversation: &mut Conversation,
    key: crossterm::event::KeyEvent,
    visible: usize,
) {
    use crossterm::event::KeyEventKind;

    if key.kind != KeyEventKind::Press {
        return;
    }
    let modifiers = key.modifiers;
    let alt = modifiers.contains(KeyModifiers::ALT);
    let ctrl = modifiers.contains(KeyModifiers::CONTROL);
    let shift = modifiers.contains(KeyModifiers::SHIFT);
    let fallback = ctrl && shift;

    // Escape is the safe exit from every unsubmitted state. It must not move the
    // reading position or send a request.
    if key.code == KeyCode::Esc {
        if conversation.session().cancel_stage() == CancelStage::AwaitingConfirmation {
            workflow::abandon_cancel(conversation.session_mut());
        } else if conversation.settings() {
            conversation.toggle_settings();
        } else if !conversation.composer().is_empty() {
            conversation.composer_mut().clear();
        } else if conversation.advanced() {
            // Explicit, reliable return from advanced mode using the same event loop.
            conversation.toggle_advanced();
        } else if conversation.help() {
            conversation.toggle_help();
        } else {
            app.should_quit = true;
        }
        return;
    }

    // Reserved combinations are handled BEFORE any generic character insertion. This
    // is the defect fixed in P2.1.1: previously, with a nonempty composer, Alt+y/d/e/c
    // silently inserted ordinary letters instead of acting.
    match key.code {
        KeyCode::Char('s') if alt => {
            conversation.toggle_settings();
            return;
        }
        KeyCode::Char('d') if ctrl && !shift && !alt => {
            conversation.toggle_advanced();
            return;
        }
        KeyCode::Char('t') if ctrl && !shift && !alt => {
            conversation.cycle_theme();
            return;
        }
        KeyCode::Char('y') if alt || fallback => {
            workflow::decide(app.client(), conversation.session_mut(), true);
            return;
        }
        KeyCode::Char('d') if alt || fallback => {
            workflow::decide(app.client(), conversation.session_mut(), false);
            return;
        }
        KeyCode::Char('e') if alt || fallback => {
            workflow::execute(app.client(), conversation.session_mut());
            return;
        }
        KeyCode::Char('c') if alt => {
            let confirmed =
                conversation.session().cancel_stage() == CancelStage::AwaitingConfirmation;
            workflow::cancel(app.client(), conversation.session_mut(), confirmed);
            return;
        }
        // Ctrl+Shift+x is the documented fallback where the terminal consumes Alt+c.
        KeyCode::Char('x') if fallback => {
            let confirmed =
                conversation.session().cancel_stage() == CancelStage::AwaitingConfirmation;
            workflow::cancel(app.client(), conversation.session_mut(), confirmed);
            return;
        }
        // Phase C.1 F-05: real in-session inspection/reconciliation. Plain
        // `i` still types into the composer; only Alt+i (or its fallback)
        // reaches this arm, before any insertion.
        KeyCode::Char('i') if alt || fallback => {
            workflow::inspect_task(app.client(), conversation.session_mut());
            return;
        }
        _ => {}
    }

    match key.code {
        KeyCode::Enter if shift => conversation.composer_mut().newline(),
        KeyCode::Char('j') if ctrl && !shift && !alt => conversation.composer_mut().newline(),
        KeyCode::Enter => {
            let intent = conversation.composer().text();
            conversation.composer_mut().clear();
            workflow::submit(app.client(), conversation.session_mut(), &intent);
            conversation.follow_bottom();
        }
        KeyCode::Backspace => conversation.composer_mut().backspace(),
        KeyCode::Delete => conversation.composer_mut().delete(),
        KeyCode::Left => conversation.composer_mut().left(),
        KeyCode::Right => conversation.composer_mut().right(),
        KeyCode::Up => {
            if conversation.composer().lines().len() > 1 {
                conversation.composer_mut().up();
            } else {
                conversation.scroll_up();
            }
        }
        KeyCode::Down => {
            if conversation.composer().lines().len() > 1 {
                conversation.composer_mut().down();
            } else {
                conversation.scroll_down(visible);
            }
        }
        KeyCode::PageUp => conversation.page_up(visible.max(1)),
        KeyCode::PageDown => conversation.page_down(visible.max(1)),
        KeyCode::End => conversation.follow_bottom(),
        KeyCode::Char('?') if conversation.composer().is_empty() => conversation.toggle_help(),
        KeyCode::Char(character) => conversation.composer_mut().insert(character),
        _ => {}
    }
    // Deliberately NO unconditional follow_bottom() here: a scroll position or an
    // unrelated key press must never be reset. Only explicit submit/End do that.
}

/// One layout definition shared by rendering and the confirmation gate. If these ever
/// diverge, a key could be accepted for a review the operator cannot see in full.
#[cfg(test)]
fn layout_chunks(area: Rect, review_open: bool) -> Vec<Rect> {
    let mut constraints = vec![
        Constraint::Length(3),
        Constraint::Min(8),
        Constraint::Length(4),
    ];
    if review_open {
        constraints.insert(2, Constraint::Length(13));
    }
    Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area)
        .to_vec()
}

#[cfg(test)]
fn render_status(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let line = match &app.status {
        Some(status) => {
            let state = field(status, "status");
            let protocol = field(status, "protocol");
            let capabilities = field(status, "capabilities_enabled");
            format!(
                " OpenRayNux  daemon={state}  protocol={protocol}  capabilities={capabilities}  endpoint={}",
                app.endpoint().display()
            )
        }
        None => " OpenRayNux  daemon=unknown (status unavailable)".to_owned(),
    };
    frame.render_widget(
        Paragraph::new(line).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" daemon status "),
        ),
        area,
    );
}

#[cfg(test)]
fn render_tasks(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let items: Vec<ListItem<'_>> = app
        .tasks
        .iter()
        .enumerate()
        .map(|(i, task)| {
            let id = field(task, "id");
            let state = field(task, "state");
            let style = if state == "needs-verification" {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            let prefix = if i == app.selected { "> " } else { "  " };
            ListItem::new(Line::from(vec![
                Span::raw(prefix),
                Span::styled(id.to_owned(), style),
                Span::raw("  "),
                Span::styled(state.to_owned(), style),
            ]))
        })
        .collect();
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" tasks (j/k) "),
        )
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    frame.render_widget(list, area);
}

#[cfg(test)]
fn render_detail(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let mut lines: Vec<Line<'_>> = Vec::new();

    // The execution verdict and its uncertainty are the most safety-critical text on
    // this screen. Place them first so a short pane cannot push them off the bottom.
    if let Some(verdict) = &app.verdict {
        lines.push(Line::from("Execution verdict (as reported)"));
        lines.push(Line::from(format!(
            "  verified={} refuted={} undetermined={}",
            field(verdict, "verified"),
            field(verdict, "refuted"),
            field(verdict, "undetermined"),
        )));
        let uncertainty = verdict.get("uncertainty");
        let task_state = uncertainty
            .and_then(|u| u.get("task_state"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let awaiting = safe_text(
            uncertainty
                .and_then(|u| u.get("awaiting"))
                .and_then(Value::as_str)
                .unwrap_or("not reported by the daemon"),
        );
        // Any undetermined outcome is unresolved, even when the daemon did not send a
        // structured uncertainty object. Never show it as success. The warning is
        // placed before the free-text result so a long explanation cannot push it
        // below the visible pane.
        if task_state == "needs-verification"
            || awaiting == "human-adjudication"
            || field(verdict, "undetermined") == "true"
        {
            lines.push(Line::from(Span::styled(
                format!(
                    "  NeedsVerification — {awaiting}; the daemon has NOT established the \
                     effect. Treat this as unresolved, not success."
                ),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )));
        }
        let explanation = field(verdict, "result");
        if explanation != "?" {
            lines.push(Line::from(format!("  result: {explanation}")));
        }
        lines.push(Line::from(" "));
    }

    if let Some(task) = app.selected_task() {
        lines.push(Line::from("Selected task"));
        for key in [
            "id",
            "state",
            "kind",
            "attempts",
            "max_steps",
            "steps_completed",
            "last_error",
        ] {
            lines.push(Line::from(format!("  {key}: {}", field(task, key))));
        }
        if field(task, "state") == "needs-verification" {
            lines.push(Line::from(Span::styled(
                "  NeedsVerification: the daemon has NOT established the effect. \
                 Treat this as unresolved, not success.",
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )));
        }
    } else {
        lines.push(Line::from("No tasks. Press n to create one, r to refresh."));
    }

    if let Some(claim) = &app.claim {
        lines.push(Line::from(format!(
            "  claim: task={} worker={} generation={} (from task/claim)",
            safe_text(&claim.task),
            safe_text(&claim.worker),
            claim.generation
        )));
    }

    if let Some(preview) = &app.preview {
        lines.push(Line::from(" "));
        lines.push(Line::from(format!(
            "Proposal {} preview (read-only)",
            app.preview_id
                .as_deref()
                .map(safe_text)
                .unwrap_or_else(|| "?".to_owned())
        )));
        if let Some(p) = preview.get("preview") {
            for key in [
                "capability",
                "target",
                "operation",
                "path",
                "approval_allowed",
                "blocked_reason",
            ] {
                lines.push(Line::from(format!("  {key}: {}", field(p, key))));
            }
            if let Some(recipient) = p
                .get("recipient")
                .and_then(Value::as_str)
                .and_then(safe_recipient)
            {
                lines.push(Line::from(format!("  recipient: {recipient}")));
            }
            if let Some(summary) = p
                .get("disclosure")
                .and_then(|d| d.get("summary"))
                .and_then(Value::as_str)
            {
                lines.push(Line::from(format!(
                    "  summary: {}",
                    safe_disclosure_prose(summary)
                )));
            }
            if let Some(read_only) = p
                .get("disclosure")
                .and_then(|d| d.get("read_only"))
                .and_then(Value::as_bool)
            {
                lines.push(Line::from(format!("  read_only: {read_only}")));
            }
        }
    }

    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title(" inspection ")),
        area,
    );
}

#[cfg(test)]
fn review_lines(review: &orxnuctl::approval::Review) -> Vec<Line<'static>> {
    let p = review.preview().get("preview");
    let text = |key: &str| {
        p.and_then(|p| p.get(key))
            .and_then(Value::as_str)
            .map(safe_text)
            .unwrap_or_else(|| "(not reported)".to_owned())
    };
    // All structured ceilings live under `preview.disclosure`; reading them from the
    // preview root would silently show "(not reported)" for a real daemon response.
    let dnum = |key: &str| {
        p.and_then(|p| p.get("disclosure"))
            .and_then(|d| d.get(key))
            .and_then(Value::as_u64)
            .map(|n| n.to_string())
            .unwrap_or_else(|| "(not reported)".to_owned())
    };
    let disclosure = |key: &str| {
        p.and_then(|p| p.get("disclosure"))
            .and_then(|d| d.get(key))
            .and_then(Value::as_str)
            .map(safe_disclosure_prose)
            .unwrap_or_default()
    };
    let recipient = p
        .and_then(|p| p.get("recipient"))
        .and_then(Value::as_str)
        .and_then(safe_recipient)
        .unwrap_or_else(|| "(not identified)".to_owned());
    let mut lines = vec![
        Line::from(Span::styled(
            format!(
                "REVIEW REQUIRED — proposal {}",
                safe_text(review.proposal_id())
            ),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(format!("  capability: {}", text("capability"))),
        Line::from(format!("  path:       {}", text("path"))),
        Line::from(format!("  operation:  {}", text("operation"))),
        Line::from(format!("  recipient:  {recipient}")),
    ];
    if let Some(reason) = p
        .and_then(|p| p.get("blocked_reason"))
        .and_then(Value::as_str)
    {
        lines.push(Line::from(format!("  blocked:    {}", safe_text(reason))));
    }
    if let Some(summary) = p
        .and_then(|p| p.get("disclosure"))
        .and_then(|d| d.get("summary"))
        .and_then(Value::as_str)
    {
        lines.push(Line::from(format!(
            "  summary:    {}",
            safe_disclosure_prose(summary)
        )));
    }
    lines.push(Line::from(
        "  Approving MAY disclose this file's contents to the model provider that asked for it.",
    ));
    lines.push(Line::from(format!(
        "  limits: read<={} disclose<={} observations<={} effective={}",
        dnum("read_ceiling_bytes"),
        dnum("observation_ceiling_bytes"),
        dnum("max_entries"),
        dnum("effective_bytes")
    )));
    for detail in [disclosure("limits"), disclosure("timing")] {
        if !detail.is_empty() {
            lines.push(Line::from(format!("    {detail}")));
        }
    }
    if !disclosure_prose_complete(review.preview()) {
        lines.push(Line::from(Span::styled(
            "  INCOMPLETE DISCLOSURE: the full review cannot be displayed; decline with d",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )));
    }
    lines
}

/// The exact paragraph used to display the review, shared with the geometry probe.
///
/// Both the screen and the measurement go through Ratatui's own `WordWrapper`, so the
/// row count cannot disagree with what a user actually sees. `Paragraph::line_count`
/// would be ideal but is private in this ratatui build without an unstable feature,
/// which would require a manifest change; this probe renders into an offscreen buffer
/// instead and counts the rows the renderer actually wrote.
#[cfg(test)]
fn review_paragraph(review: &orxnuctl::approval::Review) -> Paragraph<'static> {
    Paragraph::new(review_lines(review)).wrap(Wrap { trim: false })
}

#[cfg(test)]
fn review_required_height(review: &orxnuctl::approval::Review, pane_width: u16) -> u16 {
    let inner_width = pane_width.saturating_sub(2).max(1);
    let probe_area = Rect::new(0, 0, inner_width, 200);
    let mut probe = Buffer::empty(probe_area);
    review_paragraph(review).render(probe_area, &mut probe);
    let used_rows = (0..probe_area.height)
        .filter(|&y| (0..probe_area.width).any(|x| probe[(x, y)].symbol() != " "))
        .count();
    (used_rows as u16).saturating_add(2)
}

/// The single geometry result used by both the event loop and tests.
#[cfg(test)]
fn review_geometry(area: Rect, review: &orxnuctl::approval::Review) -> ReviewGeometry {
    // A prose segment that the display bound would truncate makes the review
    // incomplete regardless of how well it fits geometrically. Fail closed here.
    if !disclosure_prose_complete(review.preview()) {
        return ReviewGeometry::from_measurement(0, 0, 1);
    }
    let pane = layout_chunks(area, true)[2];
    ReviewGeometry::from_measurement(
        pane.width,
        pane.height,
        review_required_height(review, pane.width),
    )
}

/// Fail-closed geometry check shared by display and key handling.
#[cfg(test)]
fn review_fits(area: Rect, review: &orxnuctl::approval::Review) -> bool {
    review_geometry(area, review).fits()
}

#[cfg(test)]
fn render_review(frame: &mut Frame<'_>, area: Rect, review: &orxnuctl::approval::Review) {
    frame.render_widget(
        review_paragraph(review).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" disclosure review "),
        ),
        area,
    );
}

/// A notice is informational text, never a capability. Bound it so a long daemon
/// answer cannot push the key hints out of the fixed footer.
#[cfg(test)]
fn footer_notice(text: &str, max: usize) -> String {
    let safe = safe_text(text);
    if safe.chars().count() <= max {
        return safe;
    }
    let marker = "…[notice truncated]…";
    let budget = max.saturating_sub(marker.chars().count());
    let prefix: String = safe.chars().take(budget).collect();
    format!("{prefix}{marker}")
}

#[cfg(test)]
fn render_footer(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let mut text = match &app.notice {
        Some(n) if n.is_error => format!(" ERROR: {}", footer_notice(&n.text, 96)),
        Some(n) => format!(" {}", footer_notice(&n.text, 96)),
        None => String::from(" Ready"),
    };
    if app.input != Input::None {
        let kind = match app.input {
            Input::Proposal => "proposal id",
            Input::TaskId => "new task id",
            Input::TaskContent => "new task content",
            Input::Worker => "worker",
            Input::None => "",
        };
        text.push_str(&format!("\n > {}{}", safe_text(&app.buffer), kind));
    } else if let Some(reason) = app.review_confirmation_reason() {
        // Never advertise a confirmation the gate will refuse, and say why.
        text.push_str(&format!(
            "\n confirmation unavailable: {reason} | d decline"
        ));
    } else if app.review_is_visible() {
        text.push_str("\n y confirm | d decline (no approval sent)");
    } else {
        text.push_str(&format!(
            "\n q quit | r refresh | j/k select | n new task | i proposal id | w worker ({}) \
             | l claim | p ai-propose | a approve | e execute | x complete | c cancel",
            safe_text(&app.worker)
        ));
    }
    frame.render_widget(
        Paragraph::new(text)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title(" actions ")),
        area,
    );
}

/// Named fields only, sanitized for display.
///
/// A missing or mistyped field renders as `?`, never as a guessed value. Every
/// daemon-supplied string goes through the same bounded sanitizer as the review pane,
/// so a model-controlled target or error string cannot inject terminal control
/// characters or invisible text into a non-review pane. Booleans are rendered from the
/// parsed `Value::Bool`, never from raw JSON text. Static application-owned labels are
/// Numbers are rendered from strict `Value::Number` values, so a valid zero is shown
/// as `0` while a missing or mistyped field remains `?`. Static application-owned
/// labels are not passed through this helper.
#[cfg(test)]
fn field(value: &Value, key: &str) -> String {
    match value.get(key) {
        Some(Value::String(s)) => safe_text(s),
        Some(Value::Bool(b)) => (if *b { "true" } else { "false" }).to_owned(),
        Some(Value::Number(n)) if n.is_u64() || n.is_i64() || n.is_f64() => n.to_string(),
        // Null, arrays, objects and unexpected types stay visibly unknown. Rendering
        // their JSON would let a malformed value look like a plausible status.
        _ => "?".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orxnuctl::approval::{ApprovalStart, PreviewRequests, begin_approval};
    use orxnuctl::client::ClientError;
    use orxnuctl::workflow::{CancelStage, Phase};
    use ratatui::backend::TestBackend;
    use serde_json::json;
    use std::sync::Mutex;

    struct Fake {
        replies: Mutex<Vec<Result<Value, ClientError>>>,
    }

    impl PreviewRequests for Fake {
        fn call(&self, method: &str, params: Value) -> Result<Value, ClientError> {
            let _ = (method, params);
            let mut replies = self.replies.lock().expect("lock");
            if replies.is_empty() {
                return Err(ClientError::Malformed("no reply configured".to_owned()));
            }
            replies.remove(0)
        }
    }

    fn preview(recipient: &str, path: &str, challenge: Option<&str>) -> Value {
        let mut p = json!({
            "preview": {
                "proposal_id": "p-1",
                "proposal_kind": "model-initiated-file-read",
                "requires_confirmation": true,
                "operation": "file-read",
                "approval_allowed": true,
                "capability": "filesystem/read-text",
                "path": path,
                "recipient": recipient,
                "disclosure": {
                    "read_ceiling_bytes": 65536,
                    "observation_ceiling_bytes": 32768,
                    "max_entries": 8,
                    "effective_bytes": 32768,
                    "read_only": true,
                    "disclosure_possible": true,
                    "summary": "filesystem/read-text reads a file and does not write one.",
                    "limits": "an oversized observation is skipped whole",
                    "timing": "only the immediately following step is eligible",
                },
            }
        });
        if let Some(c) = challenge {
            p["preview"]["challenge"] = json!(c);
        }
        p
    }

    fn review_of(recipient: &str, path: &str, challenge: &str) -> orxnuctl::approval::Review {
        let fake = Fake {
            replies: Mutex::new(vec![
                Ok(preview(recipient, path, None)),
                Ok(preview(recipient, path, Some(challenge))),
            ]),
        };
        match begin_approval(&fake, true, "p-1", json!({ "proposal": "p-1" })).expect("review") {
            ApprovalStart::NeedsReview(review) => review,
            ApprovalStart::Submitted { .. } => panic!("a model read must need a review"),
        }
    }

    fn review_from_previews(inspection: Value, fresh: Value) -> orxnuctl::approval::Review {
        let fake = Fake {
            replies: Mutex::new(vec![Ok(inspection), Ok(fresh)]),
        };
        match begin_approval(&fake, true, "p-1", json!({ "proposal": "p-1" })).expect("review") {
            ApprovalStart::NeedsReview(review) => review,
            ApprovalStart::Submitted { .. } => panic!("a model read must need a review"),
        }
    }

    fn render_review_text(review: &orxnuctl::approval::Review) -> String {
        let backend = TestBackend::new(120, 20);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal
            .draw(|frame| render_review(frame, frame.area(), review))
            .expect("draw");
        let buffer = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    fn render_detail_text(app: &App) -> String {
        render_detail_text_at(app, 120, 20)
    }

    fn render_detail_text_at(app: &App, width: u16, height: u16) -> String {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal
            .draw(|frame| render_detail(frame, frame.area(), app))
            .expect("draw");
        buffer_text(terminal.backend().buffer())
    }

    fn render_tasks_text(app: &App) -> String {
        let backend = TestBackend::new(120, 20);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal
            .draw(|frame| render_tasks(frame, frame.area(), app))
            .expect("draw");
        buffer_text(terminal.backend().buffer())
    }

    fn render_footer_text(app: &App) -> String {
        let backend = TestBackend::new(120, 20);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal
            .draw(|frame| render_footer(frame, frame.area(), app))
            .expect("draw");
        buffer_text(terminal.backend().buffer())
    }

    fn render_status_text(app: &App) -> String {
        let backend = TestBackend::new(160, 20);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal
            .draw(|frame| render_status(frame, frame.area(), app))
            .expect("draw");
        buffer_text(terminal.backend().buffer())
    }

    fn buffer_text(buffer: &ratatui::buffer::Buffer) -> String {
        let mut out = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn the_review_rendering_never_emits_the_challenge() {
        let review = review_of(
            "provider (model: m)",
            "src/main.rs",
            "CHALLENGE-CANARY-9941",
        );
        let text = render_review_text(&review);
        assert!(!text.contains("CHALLENGE-CANARY-9941"), "{text}");
        assert!(text.contains("REVIEW REQUIRED"), "{text}");
    }

    #[test]
    fn an_unsafe_recipient_is_not_rendered_as_a_trusted_label() {
        let recipient = "https://user:CANARY-USER@host/v1?token=CANARY-QUERY#CANARY-FRAG";
        let review = review_of(recipient, "src/main.rs", "challenge");
        let text = render_review_text(&review);
        assert!(text.contains("(not identified)"), "{text}");
        for canary in ["CANARY-USER", "CANARY-QUERY", "CANARY-FRAG"] {
            assert!(
                !text.contains(canary),
                "a canary reached the review: {text}"
            );
        }
    }

    #[test]
    fn control_characters_in_review_fields_cannot_manipulate_the_terminal() {
        let path = "\u{1b}[31mREVIEWED-AND-APPROVED\u{8}\nplain.txt";
        let review = review_of("provider (model: m)", path, "challenge");
        let text = render_review_text(&review);
        assert!(
            !text.contains('\u{1b}'),
            "a raw escape reached the screen: {text}"
        );
        assert!(
            !text.contains('\u{8}'),
            "a raw backspace reached the screen: {text}"
        );
        assert!(
            text.contains("\\u{1b}"),
            "the escape must be shown as a code point: {text}"
        );
        assert!(text.contains("plain.txt"), "{text}");
    }

    #[test]
    fn the_review_renders_the_disclosure_constraints() {
        let review = review_of("provider (model: m)", "src/main.rs", "challenge");
        let text = render_review_text(&review);
        for expected in [
            "65536",
            "32768",
            "8",
            "skipped whole",
            "immediately following step",
        ] {
            assert!(
                text.contains(expected),
                "the review must show {expected:?}: {text}"
            );
        }
    }

    #[test]
    fn an_uncertain_result_warns_immediately_without_a_refresh() {
        let mut app = App::new();
        app.verdict = Some(json!({
            "verified": false,
            "refuted": false,
            "undetermined": true,
            "uncertainty": {
                "settled": "unknown",
                "task_state": "needs-verification",
                "awaiting": "human-adjudication"
            }
        }));
        let text = render_detail_text(&app);
        assert!(text.contains("NeedsVerification"), "{text}");
        assert!(text.contains("human-adjudication"), "{text}");
        assert!(text.contains("NOT established the effect"), "{text}");
    }

    #[test]
    fn an_ordinary_verdict_does_not_show_the_uncertainty_warning() {
        let mut app = App::new();
        app.verdict = Some(json!({ "verified": true, "refuted": false, "undetermined": false }));
        let text = render_detail_text(&app);
        assert!(!text.contains("NeedsVerification"), "{text}");
    }

    #[test]
    fn an_execute_verdict_flows_into_the_immediate_uncertainty_warning() {
        let reply = json!({
            "verified": false,
            "refuted": false,
            "undetermined": true,
            "result": "the effect could not be established (filesystem/read-text)",
            "uncertainty": {
                "settled": "unknown",
                "task_state": "needs-verification",
                "awaiting": "human-adjudication"
            }
        });
        let mut app = App::new();
        app.verdict = Some(orxnu_tui::app::execution_verdict(&reply));
        let text = render_detail_text(&app);
        assert!(text.contains("NeedsVerification"), "{text}");
        assert!(text.contains("human-adjudication"), "{text}");
        assert!(text.contains("NOT established the effect"), "{text}");
        assert!(text.contains("verified=false"), "{text}");
    }

    #[test]
    fn non_review_panes_escape_model_controlled_bidi_and_control_characters() {
        let mut app = App::new();
        app.tasks = vec![json!({
            "id": "t\u{202e}1\u{1b}[31m",
            "state": "running",
            "last_error": "line one\nline two\u{200b}hidden"
        })];
        let detail = render_detail_text(&app);
        let tasks = render_tasks_text(&app);
        for rendered in [&detail, &tasks] {
            assert!(!rendered.contains('\u{202e}'), "{rendered}");
            assert!(!rendered.contains('\u{1b}'), "{rendered}");
            assert!(rendered.contains("\\u{202e}"), "{rendered}");
            assert!(rendered.contains("\\u{1b}"), "{rendered}");
        }
        assert!(!detail.contains('\u{200b}'), "{detail}");
        assert!(detail.contains("\\u{200b}"), "{detail}");
        assert!(detail.contains("\\u{a}"), "{detail}");
    }

    #[test]
    fn the_model_controlled_inspection_target_is_sanitized_in_the_detail_pane() {
        let mut app = App::new();
        app.preview = Some(json!({
            "preview": {
                "capability": "filesystem/read-text",
                "target": "src/\u{202e}notes.txt",
                "action": "read"
            }
        }));
        let text = render_detail_text(&app);
        assert!(!text.contains('\u{202e}'), "{text}");
        assert!(text.contains("\\u{202e}"), "{text}");
        assert!(text.contains("notes.txt"), "{text}");
    }

    #[test]
    fn oversized_non_review_fields_are_bounded_and_visible() {
        let mut app = App::new();
        app.tasks = vec![json!({
            "id": "t1",
            "state": "failed",
            "last_error": "E".repeat(500)
        })];
        let text = render_detail_text(&app);
        assert!(text.contains("omitted"), "{text}");
        assert!(text.contains("EE"), "{text}");
        let longest_run = text
            .split(|c: char| c != 'E')
            .map(str::len)
            .max()
            .unwrap_or(0);
        assert!(
            longest_run < 100,
            "the repeated field must be truncated, saw {longest_run} consecutive E characters"
        );
    }

    #[test]
    fn footer_worker_label_is_sanitized() {
        let mut app = App::new();
        app.worker = "w\u{2066}orker".to_owned();
        let text = render_footer_text(&app);
        assert!(!text.contains('\u{2066}'), "{text}");
        assert!(text.contains("\\u{2066}"), "{text}");
    }

    #[test]
    fn status_renders_protocol_number_zero_and_booleans_from_the_daemon_shape() {
        let mut app = App::new();
        app.status = Some(json!({
            "status": "running",
            "protocol": 1,
            "durable_audit": true,
            "capabilities_enabled": 0,
            "transport": "unix"
        }));
        let text = render_status_text(&app);
        assert!(text.contains("daemon=running"), "{text}");
        assert!(text.contains("protocol=1"), "{text}");
        assert!(
            text.contains("capabilities=0"),
            "a valid zero must render as 0: {text}"
        );
        assert!(!text.contains("protocol_version"), "{text}");
    }

    #[test]
    fn status_keeps_missing_null_and_unexpected_types_unknown() {
        let mut app = App::new();
        app.status = Some(json!({
            "status": "running",
            "protocol": null,
            "capabilities_enabled": { "unexpected": true },
            "transport": ["unix", "named-pipe"]
        }));
        let text = render_status_text(&app);
        assert!(text.contains("protocol=?"), "{text}");
        assert!(text.contains("capabilities=?"), "{text}");
        assert!(!text.contains("unexpected"), "{text}");
        assert!(!text.contains("named-pipe"), "{text}");

        let mut missing = App::new();
        missing.status = Some(json!({ "status": "running" }));
        let text = render_status_text(&missing);
        assert!(text.contains("protocol=?"), "{text}");
        assert!(text.contains("capabilities=?"), "{text}");
    }

    #[test]
    fn status_sanitizes_a_hostile_daemon_label() {
        let mut app = App::new();
        app.status = Some(json!({
            "status": "running\u{202e}g UNION SELECT",
            "protocol": 1,
            "capabilities_enabled": 2
        }));
        let text = render_status_text(&app);
        assert!(!text.contains('\u{202e}'), "{text}");
        assert!(text.contains("\\u{202e}"), "{text}");
        assert!(text.contains("capabilities=2"), "{text}");
    }

    #[test]
    fn review_confirmation_requires_a_pane_that_shows_every_field() {
        let review = review_of("provider (model: m)", "src/main.rs", "challenge");
        assert!(
            review_fits(Rect::new(0, 0, 160, 40), &review),
            "a normal terminal must allow the review"
        );
        assert!(
            !review_fits(Rect::new(0, 0, 160, 20), &review),
            "a short terminal clips the review and must refuse confirmation"
        );
        assert!(
            !review_fits(Rect::new(0, 0, 30, 40), &review),
            "a narrow terminal wraps the review and must refuse confirmation"
        );
    }

    #[test]
    fn oversized_disclosure_content_can_disable_confirmation_through_wrapping() {
        let long = "R".repeat(200);
        let mut fresh = preview(&long, &long, Some("challenge"));
        fresh["preview"]["capability"] = json!(long.clone());
        fresh["preview"]["blocked_reason"] = json!(long.clone());
        fresh["preview"]["disclosure"]["limits"] = json!(long.clone());
        fresh["preview"]["disclosure"]["timing"] = json!(long.clone());
        let review =
            review_from_previews(preview("provider (model: m)", "src/main.rs", None), fresh);
        let area = Rect::new(0, 0, 120, 40);
        let pane = layout_chunks(area, true)[2];
        assert!(
            !review_fits(area, &review),
            "wrapping that hides review content must fail closed: required={} pane_height={}",
            review_required_height(&review, pane.width),
            pane.height
        );

        let plain = review_of("provider (model: m)", "src/main.rs", "challenge");
        assert!(review_fits(Rect::new(0, 0, 120, 40), &plain));
    }

    const REAL_LIMITS: &str = "A read returns at most 65536 bytes. An observation is \
         released whole: at most 32768 bytes across at most 8 entries per provider request. \
         An observation that does not fit the applicable budget is skipped entirely, not \
         truncated, so a file between those sizes may be read without being disclosed at all.";
    const REAL_TIMING: &str = "Eligibility is limited to the immediately following logical \
         step. A later disclosure is not guaranteed.";

    fn compact(text: &str) -> String {
        text.chars()
            .filter(|c| {
                c.is_alphanumeric() || matches!(c, '.' | ',' | ':' | '=' | '<' | '>' | '-' | '\'')
            })
            .collect()
    }

    fn production_review() -> orxnuctl::approval::Review {
        let mut fresh = preview("provider.example/v1 (model: m)", "a.txt", Some("challenge"));
        fresh["preview"]["disclosure"]["limits"] = json!(REAL_LIMITS);
        fresh["preview"]["disclosure"]["timing"] = json!(REAL_TIMING);
        review_from_previews(
            preview("provider.example/v1 (model: m)", "a.txt", None),
            fresh,
        )
    }

    #[test]
    fn production_disclosure_prose_shows_every_security_fact() {
        let review = production_review();
        let text = compact(&render_review_text(&review));
        for fact in [
            "A read returns at most 65536 bytes.",
            "at most 32768 bytes across at most 8 entries per provider request.",
            "is skipped entirely, not truncated,",
            "Eligibility is limited to the immediately following logical step.",
            "A later disclosure is not guaranteed.",
        ] {
            assert!(
                text.contains(&compact(fact)),
                "the review hides a disclosure fact {fact:?}: {text}"
            );
        }
        let source: String = review_lines(&review)
            .iter()
            .flat_map(|line| line.spans.iter())
            .map(|span| span.content.as_ref())
            .collect();
        assert!(
            source.contains("32768 bytes across at most 8 entries"),
            "the complete prose must be present in review_lines: {source}"
        );
        assert!(
            source.contains("skipped entirely, not truncated"),
            "the complete prose must be present in review_lines: {source}"
        );
    }

    #[test]
    fn hostile_long_prose_is_segmented_and_sanitized_without_losing_facts() {
        let hostile = format!("{REAL_LIMITS}\u{1b}[31m\u{202e}\u{200b}{REAL_TIMING}");
        let mut fresh = preview("provider.example/v1 (model: m)", "a.txt", Some("challenge"));
        fresh["preview"]["disclosure"]["limits"] = json!(hostile);
        fresh["preview"]["disclosure"]["timing"] = json!(REAL_TIMING);
        let review = review_from_previews(
            preview("provider.example/v1 (model: m)", "a.txt", None),
            fresh,
        );
        let rendered = render_review_text(&review);
        for raw in ['\u{1b}', '\u{202e}', '\u{200b}'] {
            assert!(
                !rendered.contains(raw),
                "raw control in review: {rendered:?}"
            );
        }
        assert!(rendered.contains("\\u{1b}"), "{rendered}");
        let text = compact(&rendered);
        assert!(
            text.contains(&compact("skipped entirely, not truncated,")),
            "{text}"
        );
        assert!(
            text.contains(&compact("32768 bytes across at most 8 entries")),
            "{text}"
        );
    }

    #[test]
    fn an_unrenderable_prose_segment_fails_closed_and_is_visible() {
        let mut fresh = preview("provider.example/v1 (model: m)", "a.txt", Some("challenge"));
        fresh["preview"]["disclosure"]["limits"] = json!("Z".repeat(200));
        let review = review_from_previews(
            preview("provider.example/v1 (model: m)", "a.txt", None),
            fresh,
        );
        assert!(
            !review_fits(Rect::new(0, 0, 160, 40), &review),
            "an incomplete disclosure must disable confirmation"
        );
        let text = render_review_text(&review);
        assert!(text.contains("INCOMPLETE DISCLOSURE"), "{text}");
        assert!(text.contains("decline with d"), "{text}");
    }

    #[test]
    fn a_disclosure_too_large_to_show_fails_closed() {
        let mut fresh = preview("provider.example/v1 (model: m)", "a.txt", Some("challenge"));
        fresh["preview"]["disclosure"]["limits"] = json!(REAL_LIMITS.repeat(20));
        let review = review_from_previews(
            preview("provider.example/v1 (model: m)", "a.txt", None),
            fresh,
        );
        assert!(
            !review_fits(Rect::new(0, 0, 160, 40), &review),
            "an incomplete review must never allow confirmation"
        );
        assert!(
            review_required_height(&review, 158) > 13,
            "the renderer-derived height must exceed the fixed pane"
        );
    }

    #[test]
    fn review_shows_nested_ceilings_and_ignores_top_level_decoys() {
        let mut fresh = preview("provider (model: m)", "src/main.rs", Some("challenge"));
        fresh["preview"]["read_ceiling_bytes"] = json!(111);
        fresh["preview"]["observation_ceiling_bytes"] = json!(222);
        fresh["preview"]["max_entries"] = json!(333);
        fresh["preview"]["effective_bytes"] = json!(444);
        let review =
            review_from_previews(preview("provider (model: m)", "src/main.rs", None), fresh);
        let text = render_review_text(&review);
        assert!(text.contains("read<=65536"), "{text}");
        assert!(text.contains("disclose<=32768"), "{text}");
        assert!(text.contains("observations<=8"), "{text}");
        assert!(text.contains("effective=32768"), "{text}");
        for decoy in ["111", "222", "333", "444"] {
            assert!(
                !text.contains(decoy),
                "a top-level decoy was rendered: {text}"
            );
        }
    }

    #[test]
    fn missing_nested_disclosure_fields_are_reported_as_missing() {
        let mut fresh = preview("provider (model: m)", "src/main.rs", Some("challenge"));
        fresh["preview"]["disclosure"] = json!({});
        let review =
            review_from_previews(preview("provider (model: m)", "src/main.rs", None), fresh);
        let text = render_review_text(&review);
        assert!(text.contains("read<=(not reported)"), "{text}");
        assert!(!text.contains("65536"), "{text}");
        assert!(!text.contains("skipped whole"), "{text}");
    }

    #[test]
    fn nested_disclosure_strings_are_sanitized_in_the_review_pane() {
        let mut fresh = preview("provider (model: m)", "src/main.rs", Some("challenge"));
        fresh["preview"]["disclosure"]["limits"] =
            json!("safe\u{1b}[31m\u{202e}limit \u{200b}note");
        let review =
            review_from_previews(preview("provider (model: m)", "src/main.rs", None), fresh);
        let text = render_review_text(&review);
        for raw in ['\u{1b}', '\u{202e}', '\u{200b}'] {
            assert!(!text.contains(raw), "raw control in review: {text:?}");
        }
        assert!(text.contains("\\u{1b}"), "{text}");
        assert!(text.contains("safe"), "{text}");
    }

    #[test]
    fn decoys_do_not_change_measurement_or_rendered_review() {
        let plain = review_of("provider (model: m)", "src/main.rs", "challenge");
        let mut fresh = preview("provider (model: m)", "src/main.rs", Some("challenge"));
        fresh["preview"]["read_ceiling_bytes"] = json!(111);
        fresh["preview"]["observation_ceiling_bytes"] = json!(222);
        let with_decoys =
            review_from_previews(preview("provider (model: m)", "src/main.rs", None), fresh);
        assert_eq!(
            review_required_height(&plain, 118),
            review_required_height(&with_decoys, 118)
        );
        assert_eq!(render_review_text(&plain), render_review_text(&with_decoys));
    }

    #[test]
    fn the_reported_169_cell_path_is_measured_by_the_actual_ratatui_wrapper() {
        let path = format!("{} {} {}", "A".repeat(51), "B".repeat(51), "C".repeat(51));
        assert_eq!("  path:       ".chars().count() + path.chars().count(), 169);
        let review = review_of("provider (model: m)", &path, "challenge");
        let mut saw_clipping_case = false;
        for inner in 98..=102 {
            let area = Rect::new(0, 0, inner, 200);
            let mut buf = Buffer::empty(area);
            review_paragraph(&review).render(area, &mut buf);
            let rendered_rows = (0..area.height)
                .filter(|&y| (0..area.width).any(|x| buf[(x, y)].symbol() != " "))
                .count();
            let measured = review_required_height(&review, inner + 2) as usize;
            assert_eq!(
                measured,
                rendered_rows + 2,
                "inner={inner}: measurement must equal renderer rows plus borders"
            );
            let pane = layout_chunks(Rect::new(0, 0, inner + 2, 27), true)[2];
            assert_eq!(pane.height, 12, "a 27-row terminal gives a 12-row pane");
            assert_eq!(
                review_fits(Rect::new(0, 0, inner + 2, 27), &review),
                rendered_rows + 2 <= pane.height as usize,
                "inner={inner}: gate must follow the renderer"
            );
            if rendered_rows + 2 > pane.height as usize {
                saw_clipping_case = true;
            }
        }
        assert!(
            saw_clipping_case,
            "the reported clipping case must be exercised"
        );
    }

    #[test]
    fn geometry_gate_has_an_exact_minimum_and_fails_one_row_below() {
        let review = review_of("provider (model: m)", "src/main.rs", "challenge");
        let required = review_required_height(&review, 158);
        let mut fitting = None;
        let mut below = None;
        for height in 20..60 {
            let pane = layout_chunks(Rect::new(0, 0, 160, height), true)[2];
            if pane.height == required && fitting.is_none() {
                fitting = Some(height);
            }
            if pane.height == required.saturating_sub(1) && below.is_none() {
                below = Some(height);
            }
        }
        let fitting = fitting.expect("a fitting height exists");
        let below = below.expect("a one-row-smaller height exists");
        assert!(review_fits(Rect::new(0, 0, 160, fitting), &review));
        assert!(!review_fits(Rect::new(0, 0, 160, below), &review));
    }

    #[test]
    fn double_width_and_escaped_tokens_are_included_in_the_measurement() {
        let wide = "東京".repeat(60);
        let wide_review = review_of("provider (model: m)", &wide, "challenge");
        assert!(
            !review_fits(Rect::new(0, 0, 40, 40), &wide_review),
            "double-width wrapping must fail closed on a narrow pane"
        );
        let escaped = format!("{}\u{202e}{}", "E".repeat(80), "F".repeat(80));
        let escaped_review = review_of("provider (model: m)", &escaped, "challenge");
        let inner = 98;
        let area = Rect::new(0, 0, inner, 200);
        let mut buf = Buffer::empty(area);
        review_paragraph(&escaped_review).render(area, &mut buf);
        let rows = (0..area.height)
            .filter(|&y| (0..area.width).any(|x| buf[(x, y)].symbol() != " "))
            .count();
        assert_eq!(
            review_required_height(&escaped_review, inner + 2) as usize,
            rows + 2,
            "escaped control tokens are counted by the renderer, not by scalar guessing"
        );
    }

    #[test]
    fn verdict_and_result_are_rendered_before_task_details() {
        let mut app = App::new();
        app.verdict = Some(json!({
            "verified": false,
            "refuted": false,
            "undetermined": true,
            "result": "the daemon could not establish the effect"
        }));
        app.tasks = vec![json!({"id": "t1", "state": "running"})];
        let text = render_detail_text(&app);
        let verdict_at = text.find("Execution verdict").expect("verdict shown");
        let task_at = text.find("Selected task").expect("task shown");
        let result_at = text.find("result:").expect("result shown");
        assert!(
            verdict_at < task_at,
            "safety verdict must be above task fields"
        );
        assert!(
            result_at > verdict_at && result_at < task_at,
            "result belongs to the verdict block"
        );
        assert!(
            text.contains("NeedsVerification"),
            "undetermined must be a visible warning"
        );
    }

    #[test]
    fn an_undetermined_verdict_without_uncertainty_still_warns() {
        let mut app = App::new();
        app.verdict = Some(json!({"verified": false, "refuted": false, "undetermined": true}));
        let text = render_detail_text(&app);
        assert!(text.contains("NeedsVerification"), "{text}");
        assert!(text.contains("NOT established the effect"), "{text}");
        assert!(text.contains("not reported by the daemon"), "{text}");
    }

    #[test]
    fn detail_preview_uses_operation_not_action() {
        let mut app = App::new();
        app.preview = Some(json!({"preview": {
            "capability": "filesystem/read-text",
            "operation": "file-read",
            "target": "notes.txt"
        }}));
        let text = render_detail_text(&app);
        assert!(text.contains("operation: file-read"), "{text}");
        assert!(!text.contains("action:"), "{text}");
    }

    #[test]
    fn footer_hides_confirmation_when_the_review_is_not_displayable() {
        let app = App::new();
        let mut app = app;
        let review = review_of("provider.example", "a.txt", "challenge");
        app.review = Some(review);
        app.set_review_geometry(ReviewGeometry::from_measurement(10, 5, 20));
        let text = render_footer_text(&app);
        assert!(text.contains("confirmation unavailable"), "{text}");
        assert!(!text.contains("y confirm"), "{text}");
        assert!(
            text.contains("d decline"),
            "decline must stay available: {text}"
        );
    }

    #[test]
    fn review_pane_does_not_advertise_a_disabled_confirmation() {
        let review = review_of("provider.example", "a.txt", "challenge");
        let text = render_review_text(&review);
        assert!(text.contains("REVIEW REQUIRED"), "{text}");
        assert!(
            !text.contains("y confirm"),
            "the pane must not advertise y: {text}"
        );
        assert!(!text.contains("confirm and submit"), "{text}");
    }

    #[test]
    fn warning_is_rendered_before_a_long_result_text() {
        let mut app = App::new();
        app.verdict = Some(json!({
            "verified": false,
            "refuted": false,
            "undetermined": true,
            "result": "R".repeat(150)
        }));
        let text = render_detail_text(&app);
        let warning_at = text.find("NeedsVerification").expect("warning shown");
        let result_at = text.find("result:").expect("result shown");
        assert!(
            warning_at < result_at,
            "the warning must precede the free-text result"
        );
    }

    #[test]
    fn uncertainty_warning_is_visible_at_minimum_pane_height() {
        let mut app = App::new();
        app.verdict = Some(json!({
            "verified": false,
            "refuted": false,
            "undetermined": true,
            "result": "R".repeat(150)
        }));
        // Minimum supported terminal: 3 status + Min(8) body + 4 footer = 15 rows.
        let text = render_detail_text_at(&app, 80, 15);
        assert!(text.contains("NeedsVerification"), "{text}");
        assert!(text.contains("established the effect"), "{text}");
        assert!(text.contains("unresolved"), "{text}");
        assert!(
            text.contains("human-adjudication") || text.contains("not reported"),
            "{text}"
        );
    }

    #[test]
    fn footer_distinguishes_incomplete_disclosure_from_geometry() {
        let mut fresh = preview("provider.example", "a.txt", Some("challenge"));
        fresh["preview"]["disclosure"]["limits"] = json!("Z".repeat(200));
        let review = review_from_previews(preview("provider.example", "a.txt", None), fresh);
        let mut app = App::new();
        app.review = Some(review);
        app.set_review_geometry(ReviewGeometry::from_measurement(10, 5, 20));
        let text = render_footer_text(&app);
        assert!(text.contains("incomplete"), "{text}");
        assert!(!text.contains("resize"), "{text}");
        assert!(!text.contains("y confirm"), "{text}");
        assert!(text.contains("d decline"), "{text}");
    }

    #[test]
    fn footer_notice_is_bounded_and_key_hints_survive() {
        let mut app = App::new();
        app.notice = Some(orxnu_tui::Notice {
            text: "X".repeat(500),
            is_error: false,
        });
        let text = render_footer_text(&app);
        assert!(text.contains("notice truncated"), "{text}");
        assert!(
            text.contains("q quit"),
            "key hints must survive a long notice: {text}"
        );
    }

    // ---- P2 conversational input ----

    struct ConversationalFake {
        calls: std::sync::Mutex<Vec<String>>,
        replies: std::sync::Mutex<Vec<Result<Value, orxnuctl::client::ClientError>>>,
    }

    impl ConversationalFake {
        fn new(replies: Vec<Result<Value, orxnuctl::client::ClientError>>) -> Self {
            Self {
                calls: std::sync::Mutex::new(Vec::new()),
                replies: std::sync::Mutex::new(replies),
            }
        }
    }

    impl orxnuctl::approval::PreviewRequests for ConversationalFake {
        fn call(
            &self,
            method: &str,
            _params: Value,
        ) -> Result<Value, orxnuctl::client::ClientError> {
            self.calls.lock().unwrap().push(method.to_owned());
            self.replies.lock().unwrap().remove(0)
        }
    }

    impl orxnu_tui::app::Rpc for ConversationalFake {
        fn negotiate(&self) -> Result<u16, orxnuctl::client::ClientError> {
            Ok(1)
        }
        fn endpoint(&self) -> &std::path::Path {
            std::path::Path::new("/tmp/orxnu-tui-conversation-test.sock")
        }
    }

    fn conversation_replies() -> Vec<Result<Value, orxnuctl::client::ClientError>> {
        let id = "tui-0000000000000001";
        vec![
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
                    "proposal_kind": "direct-proposal",
                    "requires_confirmation": false,
                    "operation": "text/word-count",
                    "approval_allowed": true
                }
            })),
            Ok(json!({ "approval": { "digest": "a".repeat(64) } })),
            Ok(json!({
                "task": { "id": id, "state": "cancelled", "lease_holder": null },
                "cancelled": true
            })),
        ]
    }

    #[test]
    fn conversational_cancellation_needs_two_explicit_presses() {
        let fake = ConversationalFake::new(conversation_replies());
        let mut app = App::with_client(fake);
        let mut conv = Conversation::new();
        orxnuctl::workflow::submit(
            app.client(),
            conv.session_mut(),
            "Count the words in my notes",
        );
        assert_eq!(conv.session().phase(), Phase::ReadyToExecute);
        let press = |code| crossterm::event::KeyEvent::new(code, KeyModifiers::ALT);

        handle_conversation_key(&mut app, &mut conv, press(KeyCode::Char('c')), 20);
        assert_eq!(
            conv.session().cancel_stage(),
            CancelStage::AwaitingConfirmation
        );
        let calls = app.client().calls.lock().unwrap().clone();
        assert!(!calls.contains(&"task/cancel".to_owned()));

        handle_conversation_key(&mut app, &mut conv, press(KeyCode::Esc), 20);
        assert_eq!(conv.session().cancel_stage(), CancelStage::None);
        assert!(
            !app.client()
                .calls
                .lock()
                .unwrap()
                .contains(&"task/cancel".to_owned())
        );

        handle_conversation_key(&mut app, &mut conv, press(KeyCode::Char('c')), 20);
        handle_conversation_key(&mut app, &mut conv, press(KeyCode::Char('c')), 20);
        assert_eq!(
            app.client()
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|m| *m == "task/cancel")
                .count(),
            1
        );
        assert!(
            conv.session()
                .events()
                .last()
                .unwrap()
                .text
                .contains("confirmed by the daemon")
        );
    }

    /// Phase C.1 F-05/F-11: Alt+i is a real inspection action in the shipped
    /// key handler — it fires exactly one `task/list`, reconciles a pending
    /// cancellation from the fresh snapshot, and never hijacks plain `i`
    /// typing or issues another cancellation.
    #[test]
    fn alt_i_inspects_and_reconciles_a_pending_cancellation() {
        let id = "tui-0000000000000001";
        let mut replies = conversation_replies();
        replies.pop(); // drop the scripted completed-cancel reply
        replies.push(Ok(json!({
            "task": { "id": id, "state": "waiting-for-user", "cancel_requested_at_ms": 42 },
            "cancelled": false,
            "cancel_requested": true,
            "cancellation_outcome": "cancellation-requested",
            "task_id": id,
        })));
        replies.push(Ok(json!({
            "tasks": [{ "id": id, "state": "cancelled", "cancel_requested_at_ms": 42 }],
            "count": 1,
        })));
        let fake = ConversationalFake::new(replies);
        let mut app = App::with_client(fake);
        let mut conv = Conversation::new();
        orxnuctl::workflow::submit(
            app.client(),
            conv.session_mut(),
            "Count the words in my notes",
        );
        let press_alt = |code| crossterm::event::KeyEvent::new(code, KeyModifiers::ALT);
        handle_conversation_key(&mut app, &mut conv, press_alt(KeyCode::Char('c')), 20);
        handle_conversation_key(&mut app, &mut conv, press_alt(KeyCode::Char('c')), 20);
        assert!(conv.session().cancel_requested_pending());

        // Plain letters still compose, including `i`.
        for letter in ['h', 'i'] {
            handle_conversation_key(
                &mut app,
                &mut conv,
                crossterm::event::KeyEvent::new(KeyCode::Char(letter), KeyModifiers::NONE),
                20,
            );
        }
        assert_eq!(conv.composer().text(), "hi");

        handle_conversation_key(&mut app, &mut conv, press_alt(KeyCode::Char('i')), 20);
        assert_eq!(
            conv.composer().text(),
            "hi",
            "Alt+i must not type into the composer"
        );
        assert_eq!(
            app.client()
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|m| *m == "task/list")
                .count(),
            1,
            "Alt+i performed exactly one inspection"
        );
        assert_eq!(
            app.client()
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|m| *m == "task/cancel")
                .count(),
            1,
            "inspection issued no automatic retry"
        );
        assert!(!conv.session().cancel_requested_pending());
        assert_eq!(
            conv.session().done_outcome(),
            Some(orxnuctl::workflow::DoneOutcome::Cancelled)
        );
    }

    #[test]
    fn ordinary_letters_can_be_typed_into_the_composer() {
        let fake = ConversationalFake::new(Vec::new());
        let mut app = App::with_client(fake);
        let mut conv = Conversation::new();
        for letter in ['c', 'd', 'e', 'y'] {
            handle_conversation_key(
                &mut app,
                &mut conv,
                crossterm::event::KeyEvent::new(KeyCode::Char(letter), KeyModifiers::NONE),
                20,
            );
        }
        assert_eq!(conv.composer().text(), "cdey");
        assert!(app.client().calls.lock().unwrap().is_empty());
        assert_eq!(conv.session().cancel_stage(), CancelStage::None);
    }

    fn press(code: KeyCode, modifiers: KeyModifiers) -> crossterm::event::KeyEvent {
        crossterm::event::KeyEvent::new(code, modifiers)
    }

    #[test]
    fn alt_shortcuts_are_not_entered_as_letters_when_composing() {
        let fake = ConversationalFake::new(conversation_replies());
        let mut app = App::with_client(fake);
        let mut conv = Conversation::new();
        orxnuctl::workflow::submit(
            app.client(),
            conv.session_mut(),
            "Count the words in my notes",
        );
        for letter in ['d', 'r', 'a', 'f', 't'] {
            handle_conversation_key(
                &mut app,
                &mut conv,
                press(KeyCode::Char(letter), KeyModifiers::NONE),
                20,
            );
        }
        assert_eq!(conv.composer().text(), "draft");
        for letter in ['y', 'd', 'e'] {
            handle_conversation_key(
                &mut app,
                &mut conv,
                press(KeyCode::Char(letter), KeyModifiers::ALT),
                20,
            );
        }
        assert_eq!(conv.composer().text(), "draft", "Alt was inserted as text");
        handle_conversation_key(
            &mut app,
            &mut conv,
            press(KeyCode::Char('c'), KeyModifiers::ALT),
            20,
        );
        assert_eq!(conv.composer().text(), "draft");
        assert_eq!(
            conv.session().cancel_stage(),
            CancelStage::AwaitingConfirmation
        );
        assert!(
            conv.session()
                .events()
                .iter()
                .any(|event| event.text.contains("Alt+c"))
        );
    }

    #[test]
    fn ctrl_d_toggles_advanced_and_escape_returns_to_normal() {
        let fake = ConversationalFake::new(Vec::new());
        let mut app = App::with_client(fake);
        let mut conv = Conversation::new();
        for letter in ['n', 'o', 't', 'e'] {
            handle_conversation_key(
                &mut app,
                &mut conv,
                press(KeyCode::Char(letter), KeyModifiers::NONE),
                20,
            );
        }
        for _ in 0..4 {
            handle_conversation_key(
                &mut app,
                &mut conv,
                press(KeyCode::Char('d'), KeyModifiers::CONTROL),
                20,
            );
            assert!(conv.advanced());
            handle_conversation_key(
                &mut app,
                &mut conv,
                press(KeyCode::Char('d'), KeyModifiers::CONTROL),
                20,
            );
            assert!(!conv.advanced());
            assert_eq!(conv.composer().text(), "note", "toggling lost the draft");
        }
        // Clear the draft, then verify Escape also returns from advanced mode.
        handle_conversation_key(
            &mut app,
            &mut conv,
            press(KeyCode::Esc, KeyModifiers::NONE),
            20,
        );
        assert!(conv.composer().is_empty());
        handle_conversation_key(
            &mut app,
            &mut conv,
            press(KeyCode::Char('d'), KeyModifiers::CONTROL),
            20,
        );
        assert!(conv.advanced());
        handle_conversation_key(
            &mut app,
            &mut conv,
            press(KeyCode::Esc, KeyModifiers::NONE),
            20,
        );
        assert!(!conv.advanced());
        assert!(!app.should_quit, "Escape from advanced must not quit");
    }

    #[test]
    fn scroll_position_survives_unrelated_keys_and_end_follows_bottom() {
        let fake = ConversationalFake::new(Vec::new());
        let mut app = App::with_client(fake);
        let mut conv = Conversation::new();
        for _ in 0..6 {
            handle_conversation_key(
                &mut app,
                &mut conv,
                press(KeyCode::Enter, KeyModifiers::NONE),
                20,
            );
        }
        conv.sync_output();
        handle_conversation_key(
            &mut app,
            &mut conv,
            press(KeyCode::PageUp, KeyModifiers::NONE),
            20,
        );
        assert!(!conv.follow());
        let scrolled = conv.scroll();
        handle_conversation_key(
            &mut app,
            &mut conv,
            press(KeyCode::Char('x'), KeyModifiers::NONE),
            20,
        );
        assert_eq!(
            conv.scroll(),
            scrolled,
            "an unrelated key reset the scroll position"
        );
        assert!(!conv.follow());
        handle_conversation_key(
            &mut app,
            &mut conv,
            press(KeyCode::End, KeyModifiers::NONE),
            20,
        );
        assert!(conv.follow());
        assert_eq!(conv.scroll(), 0);
    }

    #[test]
    fn switching_presentation_preserves_review_state() {
        let fake = ConversationalFake::new(Vec::new());
        let mut app = App::with_client(fake);
        let mut conv = Conversation::new();
        // Phase is presentation-independent state; toggling mode must not clear it.
        conv.session_mut().set_review_displayable(false);
        handle_conversation_key(
            &mut app,
            &mut conv,
            press(KeyCode::Char('d'), KeyModifiers::CONTROL),
            20,
        );
        assert!(conv.advanced());
        assert!(!conv.review_fits());
        handle_conversation_key(
            &mut app,
            &mut conv,
            press(KeyCode::Esc, KeyModifiers::NONE),
            20,
        );
        assert!(!conv.advanced());
        assert!(!conv.review_fits());
    }

    #[test]
    fn ctrl_t_cycles_theme_without_touching_workflow() {
        let fake = ConversationalFake::new(Vec::new());
        let mut app = App::with_client(fake);
        let mut conv = Conversation::new();
        let before = conv.theme();
        handle_conversation_key(
            &mut app,
            &mut conv,
            press(KeyCode::Char('t'), KeyModifiers::CONTROL),
            20,
        );
        assert_ne!(conv.theme(), before);
        assert!(app.client().calls.lock().unwrap().is_empty());
        assert!(conv.session().events().is_empty());
    }

    #[test]
    fn alt_s_opens_settings_and_escape_closes_it() {
        let fake = ConversationalFake::new(Vec::new());
        let mut app = App::with_client(fake);
        let mut conv = Conversation::new();
        handle_conversation_key(
            &mut app,
            &mut conv,
            press(KeyCode::Char('s'), KeyModifiers::ALT),
            20,
        );
        assert!(conv.settings());
        handle_conversation_key(
            &mut app,
            &mut conv,
            press(KeyCode::Esc, KeyModifiers::NONE),
            20,
        );
        assert!(!conv.settings());
        assert!(!app.should_quit);
    }

    #[test]
    fn old_daemon_status_failure_is_a_compatibility_notice() {
        let fake = ConversationalFake::new(vec![Err(ClientError::Refused {
            code: -32601,
            message: "method not found".to_owned(),
            reason: Some("method-not-found".to_owned()),
            detail: None,
        })]);
        let app = App::with_client(fake);
        let mut conv = Conversation::new();
        refresh_provider_status(&app, &mut conv);
        assert!(conv.provider_status().is_none());
        assert!(
            conv.provider_notice()
                .unwrap()
                .contains("does not expose provider status")
        );
    }

    #[test]
    fn provider_status_reply_is_stored_without_a_provider_request() {
        let fake = ConversationalFake::new(vec![Ok(json!({
            "available": true,
            "configured": true,
            "mode": "remote",
            "provider": "Groq",
            "model": "allam-2-7b",
            "credential": "present",
            "active": true
        }))]);
        let app = App::with_client(fake);
        let mut conv = Conversation::new();
        refresh_provider_status(&app, &mut conv);
        assert_eq!(conv.provider_status().unwrap()["provider"], "Groq");
        assert_eq!(
            app.client().calls.lock().unwrap().as_slice(),
            &["provider/status".to_owned()]
        );
    }
}
