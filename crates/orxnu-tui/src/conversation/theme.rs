//! Semantic themes for the conversational workspace.
//!
//! # Why this is a module
//!
//! Colour decisions previously lived at each render site. That made a light terminal or
//! `NO_COLOR` impossible to support coherently, and it let state be signalled by colour
//! alone. Every style in the conversational surface now comes from [`Theme`], and every
//! semantic state also has a word or marker so colour is never the only signal.

use ratatui::style::{Color, Modifier, Style};

/// Which palette is in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeKind {
    /// Dark terminal palette (the shipped default).
    Dark,
    /// Lighter palette for light terminal backgrounds.
    Light,
    /// Maximum contrast, still using words as the primary signal.
    HighContrast,
    /// No colour and no modifiers; state is conveyed by text only.
    NoColor,
}

impl ThemeKind {
    /// Advance to the next selectable theme.
    #[must_use]
    pub fn next(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::HighContrast,
            Self::HighContrast => Self::NoColor,
            Self::NoColor => Self::Dark,
        }
    }

    /// A short label for status and help text.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
            Self::HighContrast => "high-contrast",
            Self::NoColor => "no-color",
        }
    }
}

/// Resolved theme: a kind plus whether the detected background is light.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Theme {
    kind: ThemeKind,
    light: bool,
}

impl Default for Theme {
    fn default() -> Self {
        Self::detect()
    }
}

impl Theme {
    /// Resolves a theme from explicit values. Kept pure so selection is testable without
    /// mutating process-global environment variables.
    #[must_use]
    pub fn resolve(
        no_color: bool,
        dumb_term: bool,
        colorfgbg: Option<&str>,
        override_name: Option<&str>,
    ) -> Self {
        let light = colorfgbg
            .and_then(|value| value.rsplit(';').next())
            .and_then(|bg| bg.parse::<u8>().ok())
            .is_some_and(|bg| bg == 7 || bg == 15);
        let kind = if no_color || dumb_term {
            ThemeKind::NoColor
        } else {
            match override_name
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str()
            {
                "light" => ThemeKind::Light,
                "dark" => ThemeKind::Dark,
                "high-contrast" | "high_contrast" | "contrast" => ThemeKind::HighContrast,
                "no-color" | "nocolor" | "none" => ThemeKind::NoColor,
                _ if light => ThemeKind::Light,
                _ => ThemeKind::Dark,
            }
        };
        Self { kind, light }
    }

    /// Detects from the environment without a blocking terminal probe. `NO_COLOR` and a
    /// dumb terminal win; `ORXNU_TUI_THEME` is an explicit override; `COLORFGBG` is the
    /// background hint. Ambiguous cases fall back to the dark palette.
    #[must_use]
    pub fn detect() -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some();
        let term = std::env::var("TERM").unwrap_or_default();
        let dumb = term == "dumb";
        let colorfgbg = std::env::var("COLORFGBG").ok();
        let override_name = std::env::var("ORXNU_TUI_THEME").ok();
        Self::resolve(
            no_color,
            dumb,
            colorfgbg.as_deref(),
            override_name.as_deref(),
        )
    }

    /// Constructs a theme explicitly, retaining the detected background hint.
    #[must_use]
    pub fn with_kind(kind: ThemeKind) -> Self {
        let light = Self::detect().light;
        Self { kind, light }
    }

    /// Current kind.
    #[must_use]
    pub const fn kind(self) -> ThemeKind {
        self.kind
    }

    /// Select the next theme.
    pub fn cycle(&mut self) {
        self.kind = self.kind.next();
    }

    fn base(self, color: Color) -> Style {
        match self.kind {
            ThemeKind::NoColor => Style::default(),
            _ => Style::default().fg(color),
        }
    }

    fn strong(self, color: Color) -> Style {
        match self.kind {
            ThemeKind::NoColor => Style::default(),
            ThemeKind::HighContrast => Style::default()
                .fg(if self.light {
                    Color::Black
                } else {
                    Color::White
                })
                .add_modifier(Modifier::BOLD),
            _ => self.base(color).add_modifier(Modifier::BOLD),
        }
    }

    /// Brand and selected controls.
    #[must_use]
    pub fn primary(self) -> Style {
        match self.kind {
            ThemeKind::Light => self.strong(Color::Blue),
            ThemeKind::HighContrast => self.strong(Color::Reset),
            _ => self.strong(Color::Cyan),
        }
    }

    /// Headings and active focus border.
    #[must_use]
    pub fn focus(self) -> Style {
        self.primary()
    }

    /// Ordinary borders.
    #[must_use]
    pub fn border(self) -> Style {
        self.base(if self.light {
            Color::DarkGray
        } else {
            Color::Gray
        })
    }

    /// Muted hints and placeholders.
    #[must_use]
    pub fn muted(self) -> Style {
        match self.kind {
            ThemeKind::NoColor => Style::default(),
            ThemeKind::HighContrast => Style::default().add_modifier(Modifier::ITALIC),
            _ => self.base(Color::DarkGray),
        }
    }

    /// Successful, verified outcome.
    #[must_use]
    pub fn success(self) -> Style {
        self.strong(Color::Green)
    }

    /// Active progress.
    #[must_use]
    pub fn progress(self) -> Style {
        self.primary()
    }

    /// Attention required (review card).
    #[must_use]
    pub fn warning(self) -> Style {
        self.strong(Color::Yellow)
    }

    /// Actual failure.
    #[must_use]
    pub fn error(self) -> Style {
        self.strong(Color::Red)
    }

    /// Outcome not established. Never rendered as success.
    #[must_use]
    pub fn uncertain(self) -> Style {
        self.warning()
    }

    /// Assistant speaker label.
    #[must_use]
    pub fn assistant(self) -> Style {
        self.primary()
    }

    /// User speaker label.
    #[must_use]
    pub fn user(self) -> Style {
        self.strong(Color::Reset)
    }

    /// Style for a transcript event kind.
    #[must_use]
    pub fn event(self, kind: orxnuctl::workflow::EventKind) -> Style {
        use orxnuctl::workflow::EventKind;
        match kind {
            EventKind::Progress => self.progress(),
            EventKind::Plan => self.primary(),
            EventKind::Approval => self.warning(),
            EventKind::Result => self.success(),
            EventKind::Error => self.error(),
            EventKind::Cancellation => self.warning(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_color_wins_over_everything() {
        let theme = Theme::resolve(true, false, Some("0;15"), Some("dark"));
        assert_eq!(theme.kind(), ThemeKind::NoColor);
        assert_eq!(theme.primary(), Style::default());
    }

    #[test]
    fn dumb_terminal_is_no_color() {
        assert_eq!(
            Theme::resolve(false, true, Some("0;15"), None).kind(),
            ThemeKind::NoColor
        );
    }

    #[test]
    fn colorfgbg_chooses_light_when_background_is_light() {
        assert_eq!(
            Theme::resolve(false, false, Some("0;7"), None).kind(),
            ThemeKind::Light
        );
        assert_eq!(
            Theme::resolve(false, false, Some("0;0"), None).kind(),
            ThemeKind::Dark
        );
        assert_eq!(
            Theme::resolve(false, false, Some("0;banana"), None).kind(),
            ThemeKind::Dark
        );
    }

    #[test]
    fn explicit_override_beats_detection() {
        assert_eq!(
            Theme::resolve(false, false, Some("0;15"), Some("dark")).kind(),
            ThemeKind::Dark
        );
        assert_eq!(
            Theme::resolve(false, false, None, Some("high-contrast")).kind(),
            ThemeKind::HighContrast
        );
    }

    #[test]
    fn no_color_forces_text_only_signals() {
        let theme = Theme::resolve(true, false, None, None);
        assert_eq!(theme.primary(), Style::default());
        assert_eq!(theme.error(), Style::default());
        assert_eq!(theme.muted(), Style::default());
    }

    #[test]
    fn cycle_reaches_every_theme() {
        let mut kind = ThemeKind::Dark;
        for expected in [
            ThemeKind::Light,
            ThemeKind::HighContrast,
            ThemeKind::NoColor,
            ThemeKind::Dark,
        ] {
            kind = kind.next();
            assert_eq!(kind, expected);
        }
    }
}
