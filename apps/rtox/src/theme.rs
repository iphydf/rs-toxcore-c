//! Colours for light and dark screens. Each colour has a Material role.

use blinc_core::Color;
use blinc_theme::{
    AnimationTokens, ColorScheme, ColorTokens, ExpressiveTheme, RadiusTokens, ShadowTokens,
    ShapeTokens, SpacingTokens, Theme, ThemeBundle, ThemeState, TypographyTokens,
};

/// The colours of one scheme.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub primary: Color,
    pub on_primary: Color,
    /// Background of outgoing bubbles.
    pub primary_container: Color,
    pub on_primary_container: Color,
    /// The selected item of a list.
    pub secondary_container: Color,
    pub on_secondary_container: Color,
    /// Group invites.
    pub tertiary_container: Color,
    pub on_tertiary_container: Color,
    pub surface: Color,
    pub on_surface: Color,
    /// Text that matters less, e.g. a time.
    pub on_surface_variant: Color,
    pub surface_container_low: Color,
    pub surface_container: Color,
    pub surface_container_high: Color,
    /// The bubbles of others.
    pub surface_container_highest: Color,
    pub outline: Color,
    pub error: Color,
    /// Covers the screen behind a menu.
    pub scrim: Color,
}

impl Palette {
    pub fn light() -> Self {
        Self {
            primary: Color::from_hex(0x2B6A8F),
            on_primary: Color::WHITE,
            primary_container: Color::from_hex(0xC9E6FF),
            on_primary_container: Color::from_hex(0x001E2F),
            secondary_container: Color::from_hex(0xD3E5F5),
            on_secondary_container: Color::from_hex(0x0C1D29),
            tertiary_container: Color::from_hex(0xFFD8E4),
            on_tertiary_container: Color::from_hex(0x633B48),
            surface: Color::from_hex(0xF7F9FC),
            on_surface: Color::from_hex(0x1D1B20),
            on_surface_variant: Color::from_hex(0x49454F),
            surface_container_low: Color::from_hex(0xF1F4F8),
            surface_container: Color::from_hex(0xEBEEF3),
            surface_container_high: Color::from_hex(0xE5E8ED),
            surface_container_highest: Color::from_hex(0xDFE3E7),
            outline: Color::from_hex(0x79747E),
            error: Color::from_hex(0xB3261E),
            scrim: Color::BLACK.with_alpha(0.32),
        }
    }

    pub fn dark() -> Self {
        Self {
            primary: Color::from_hex(0x97CCF8),
            on_primary: Color::from_hex(0x00344E),
            primary_container: Color::from_hex(0x0B4D6F),
            on_primary_container: Color::from_hex(0xC9E6FF),
            secondary_container: Color::from_hex(0x384956),
            on_secondary_container: Color::from_hex(0xD3E5F5),
            tertiary_container: Color::from_hex(0x633B48),
            on_tertiary_container: Color::from_hex(0xFFD8E4),
            surface: Color::from_hex(0x0F1418),
            on_surface: Color::from_hex(0xE6E0E9),
            on_surface_variant: Color::from_hex(0xCAC4D0),
            surface_container_low: Color::from_hex(0x171C20),
            surface_container: Color::from_hex(0x1B2024),
            surface_container_high: Color::from_hex(0x262A2F),
            surface_container_highest: Color::from_hex(0x30353A),
            outline: Color::from_hex(0x938F99),
            error: Color::from_hex(0xF2B8B5),
            scrim: Color::BLACK.with_alpha(0.32),
        }
    }

    /// Returns the colours of the scheme on screen.
    pub fn get() -> Self {
        match ThemeState::get().scheme() {
            ColorScheme::Light => Self::light(),
            ColorScheme::Dark => Self::dark(),
        }
    }
}

/// The colour of a friend who is online, the same in both schemes.
pub fn online() -> Color {
    Color::from_hex(0x3DBB5D)
}

pub fn away() -> Color {
    Color::from_hex(0xF2B33D)
}

pub fn busy() -> Color {
    Color::from_hex(0xE5484D)
}

/// Returns the themes of rTox. Blinc widgets like text inputs use these
/// colours too.
pub fn bundle() -> ThemeBundle {
    ThemeBundle::new(
        "rTox",
        Scheme::new(ExpressiveTheme::light(), &Palette::light()),
        Scheme::new(ExpressiveTheme::dark(), &Palette::dark()),
    )
}

/// A Blinc theme with the colours of a palette. Sizes, shapes and motion come
/// from `base`.
#[derive(Debug)]
struct Scheme {
    base: ExpressiveTheme,
    colors: ColorTokens,
}

impl Scheme {
    fn new(base: ExpressiveTheme, palette: &Palette) -> Self {
        let colors = ColorTokens {
            primary: palette.primary,
            primary_hover: palette.primary.with_alpha(0.92),
            primary_active: palette.primary.with_alpha(0.84),
            error: palette.error,
            background: palette.surface,
            surface: palette.surface,
            surface_elevated: palette.surface_container_high,
            surface_overlay: palette.surface_container_highest,
            text_primary: palette.on_surface,
            text_secondary: palette.on_surface_variant,
            text_tertiary: palette.on_surface_variant,
            text_inverse: palette.on_primary,
            text_link: palette.primary,
            border: palette.outline,
            border_hover: palette.on_surface,
            border_focus: palette.primary,
            border_error: palette.error,
            input_bg: palette.surface_container_low,
            input_bg_hover: palette.surface_container_low,
            input_bg_focus: palette.surface_container_low,
            selection: palette.primary.with_alpha(0.3),
            selection_text: palette.on_surface,
            accent: palette.primary,
            ..base.colors().clone()
        };
        Self { base, colors }
    }
}

impl Theme for Scheme {
    fn name(&self) -> &str {
        "rTox"
    }

    fn color_scheme(&self) -> ColorScheme {
        self.base.color_scheme()
    }

    fn colors(&self) -> &ColorTokens {
        &self.colors
    }

    fn typography(&self) -> &TypographyTokens {
        self.base.typography()
    }

    fn spacing(&self) -> &SpacingTokens {
        self.base.spacing()
    }

    fn radii(&self) -> &RadiusTokens {
        self.base.radii()
    }

    fn shape(&self) -> &ShapeTokens {
        self.base.shape()
    }

    fn shadows(&self) -> &ShadowTokens {
        self.base.shadows()
    }

    fn animations(&self) -> &AnimationTokens {
        self.base.animations()
    }
}
