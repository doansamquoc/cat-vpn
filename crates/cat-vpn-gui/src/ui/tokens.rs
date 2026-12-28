//! Shared design tokens for the GTK4 interface.
//!
//! Colors live in `src/style.css` as `@define-color app_*` tokens because GTK
//! 4.14 CSS supports custom color definitions but not reusable length
//! variables. Spacing, margins, sizes and radii live here; keep the component
//! rules in `style.css` in sync with these values.

// Base spacing scale (logical pixels).
pub const SPACE_1: i32 = 1;
pub const SPACE_2: i32 = 2;
pub const SPACE_4: i32 = 4;
pub const SPACE_6: i32 = 6;
pub const SPACE_8: i32 = 8;
pub const SPACE_10: i32 = 10;
pub const SPACE_12: i32 = 12;
pub const SPACE_14: i32 = 14;
pub const SPACE_16: i32 = 16;

// Semantic spacing tokens used by widgets.
pub const PAGE_MARGIN: i32 = SPACE_14;
pub const DIALOG_MARGIN: i32 = SPACE_16;
pub const DIALOG_SPACING: i32 = SPACE_12;
pub const DIALOG_ACTION_MARGIN_TOP: i32 = SPACE_4;
pub const FORM_MARGIN: i32 = SPACE_16;
pub const FORM_SAVE_MARGIN_TOP: i32 = SPACE_8;
pub const FORM_SAVE_MARGIN_BOTTOM: i32 = SPACE_12;
pub const MENU_PADDING: i32 = SPACE_6;
pub const NAV_ROW_MARGIN_V: i32 = SPACE_8;
pub const NAV_ROW_MARGIN_H: i32 = SPACE_6;
pub const DRAWER_FOOTER_MARGIN_TOP: i32 = SPACE_10;
pub const DRAWER_FOOTER_MARGIN_BOTTOM: i32 = SPACE_12;
pub const DRAWER_FOOTER_MARGIN_SIDE: i32 = SPACE_12;

// Component geometry tokens.
pub const WINDOW_WIDTH: i32 = 380;
pub const WINDOW_HEIGHT: i32 = 560;
pub const DRAWER_WIDTH: i32 = 244;
pub const SIDEBAR_MIN_WIDTH: f64 = 236.0;
pub const SIDEBAR_MAX_WIDTH: f64 = 250.0;
pub const DIALOG_WIDTH: i32 = 340;
pub const NAV_ICON_SIZE: i32 = 16;
pub const DIRECTIVE_EDITOR_MIN_HEIGHT: i32 = 100;
pub const PROGRESS_LOG_MIN_HEIGHT: i32 = 180;
pub const TRAFFIC_CHART_HEIGHT: i32 = 68;

// Tokens mirrored by `style.css` component rules. They stay here as the
// canonical values even when no Rust widget reads them directly.
#[allow(dead_code)]
pub const PROFILE_ACTION_MIN_HEIGHT: i32 = 28;
#[allow(dead_code)]
pub const MENU_ITEM_MIN_HEIGHT: i32 = 32;
#[allow(dead_code)]
pub const MENU_ITEM_MIN_WIDTH: i32 = 40;
#[allow(dead_code)]
pub const MENU_ITEM_PADDING_H: i32 = SPACE_12;

// Radius tokens. CSS rules in `style.css` mirror these values because GTK 4.14
// has no custom properties for lengths.
#[allow(dead_code)]
pub const RADIUS_SM: i32 = 8;
#[allow(dead_code)]
pub const RADIUS_MENU: i32 = 6;
#[allow(dead_code)]
pub const RADIUS_PILL: i32 = 999;

// Traffic chart palette (matches the CSS theme colors in light/dark mode).
pub const CHART_GRID_LIGHT: (f64, f64, f64) = (0.0, 0.0, 0.0);
pub const CHART_GRID_DARK: (f64, f64, f64) = (1.0, 1.0, 1.0);
pub const CHART_GRID_ALPHA: f64 = 0.13;
pub const CHART_FILL_ALPHA: f64 = 0.13;
pub const CHART_DOWNLOAD_LIGHT: (f64, f64, f64) = (0.12, 0.39, 0.77);
pub const CHART_UPLOAD_LIGHT: (f64, f64, f64) = (0.10, 0.49, 0.30);
pub const CHART_DOWNLOAD_DARK: (f64, f64, f64) = (0.36, 0.67, 1.0);
pub const CHART_UPLOAD_DARK: (f64, f64, f64) = (0.33, 0.83, 0.55);

// Cutefish compositor palette overrides used by `app.rs`.
pub const CUTEFISH_DARK_WINDOW_BG: &str = "#2c2c2d";
pub const CUTEFISH_DARK_CARD_BG: &str = "#3c3c3e";
pub const CUTEFISH_LIGHT_WINDOW_BG: &str = "#ffffff";
pub const CUTEFISH_LIGHT_CARD_BG: &str = "#f1f2f5";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spacing_scale_is_ordered_and_non_overlapping() {
        let scale = [
            SPACE_1, SPACE_2, SPACE_4, SPACE_6, SPACE_8, SPACE_10, SPACE_12, SPACE_14, SPACE_16,
        ];
        assert!(scale.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn css_stylesheet_exposes_named_color_tokens() {
        let css = include_str!("../style.css");
        for token in [
            "@define-color app_card_border",
            "@define-color app_drawer_border",
            "@define-color app_badge_bg",
            "@define-color app_traffic_bg",
            "@define-color app_metric_bg",
            "@define-color app_hover_bg",
            "@define-color app_active_bg",
            "@define-color app_accent",
            "@define-color app_success",
            "@define-color app_warning",
            "@define-color app_error",
            ".section-heading",
            ".section-count",
            ".app-menu-item",
            "popover.app-menu > contents",
        ] {
            assert!(css.contains(token), "style.css is missing token: {token}");
        }
    }

    #[test]
    fn css_stylesheet_mirrors_geometry_tokens() {
        let css = include_str!("../style.css");
        assert!(css.contains(&format!(
            ".profile-actions > menubutton > button {{\n    min-height: {PROFILE_ACTION_MIN_HEIGHT}px;\n    min-width: {NAV_ICON_SIZE}px;\n    padding: 0 {SPACE_6}px;"
        )));
        for rule in [
            format!("min-height: {MENU_ITEM_MIN_HEIGHT}px;"),
            format!("min-width: {MENU_ITEM_MIN_WIDTH}px;"),
            format!("padding: 0 {MENU_ITEM_PADDING_H}px;"),
            format!("border-radius: {RADIUS_MENU}px;"),
            format!("border-radius: {RADIUS_SM}px;"),
            format!("border-radius: {RADIUS_PILL}px;"),
        ] {
            assert!(
                css.contains(&rule),
                "style.css does not mirror geometry token rule: {rule}"
            );
        }
    }
}
