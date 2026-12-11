//! The single authoritative review-card geometry calculation.
//!
//! The approval gate and the renderer must agree about what "fully visible" means. Before
//! this module the measurement lived in the renderer while the gate recalculated its own
//! height; both now call [`measure`], and only `Conversation::set_review_fits` can pass
//! that result into the workflow state.

use orxnuctl::task::disclosure_prose_complete;
use orxnuctl::workflow::Session;
use ratatui::{
    buffer::Buffer,
    layout::Rect,
    text::Line,
    widgets::{Paragraph, Widget, Wrap},
};

/// Minimum pane width for approval, shared with the gate.
pub const MIN_REVIEW_WIDTH: u16 = 24;

/// Rows reserved for header, composer and borders around the transcript.
pub const CHROME_ROWS: u16 = 8;

/// One measurement, used by both rendering and approval gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReviewGeometry {
    /// Rows needed by the wrapped card including its borders.
    pub required_height: u16,
    /// Whether the current terminal can show the whole card.
    pub fits: bool,
}

/// Measures the card and decides eligibility from one definition.
#[must_use]
pub fn measure(
    session: &Session,
    width: u16,
    height: u16,
    lines: &[Line<'static>],
) -> ReviewGeometry {
    // Phase 2G: a filesystem-write review has no daemon disclosure prose or
    // challenge; its completeness is purely geometric (the rendered card,
    // measured exactly as rendered). The read review keeps its prose check.
    let has_write_review = session.write_review().is_some();
    let Some(review) = session.review() else {
        if !has_write_review || lines.is_empty() {
            return ReviewGeometry {
                required_height: 1,
                fits: false,
            };
        }
        return measure_lines(width, height, lines);
    };
    if !disclosure_prose_complete(review.preview()) || lines.is_empty() {
        // Fail closed: an unmeasurable card can never be confirmed.
        return ReviewGeometry {
            required_height: 1,
            fits: false,
        };
    }
    measure_lines(width, height, lines)
}

/// The shared measurement: render with Ratatui's own wrapper at the real
/// inner width and count the rows actually used. One definition for both
/// review kinds, so the gate and the renderer cannot drift.
fn measure_lines(width: u16, height: u16, lines: &[Line<'static>]) -> ReviewGeometry {
    let inner = width.saturating_sub(2);
    let mut buffer = Buffer::empty(Rect::new(0, 0, inner.max(1), 200));
    let paragraph = Paragraph::new(lines.to_vec()).wrap(Wrap { trim: false });
    Widget::render(paragraph, buffer.area, &mut buffer);
    let used = (0..buffer.area.height)
        .rev()
        .find(|row| (0..buffer.area.width).any(|column| buffer[(column, *row)].symbol() != " "))
        .map_or(1, |row| row + 1);
    let required_height = used.saturating_add(2);
    ReviewGeometry {
        required_height,
        fits: width >= MIN_REVIEW_WIDTH && height >= required_height.saturating_add(CHROME_ROWS),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_session_never_fits() {
        let session = Session::new();
        let geometry = measure(&session, 100, 40, &[]);
        assert!(!geometry.fits);
        assert_eq!(geometry.required_height, 1);
    }
}
