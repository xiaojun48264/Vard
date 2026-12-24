use app_kernel::Environment;
use app_kit::{EnvironmentBadgeTokens, EnvironmentTokens};

#[test]
fn environment_tokens_isolate_prod_staging_and_dev_across_dark_and_light_themes() {
    for dark in [true, false] {
        let dev = EnvironmentTokens::for_environment(Environment::Dev, dark);
        let staging = EnvironmentTokens::for_environment(Environment::Staging, dark);
        let prod = EnvironmentTokens::for_environment(Environment::Prod, dark);

        // Labels and warning classification.
        assert_eq!(dev.badge_label, "DEV");
        assert_eq!(staging.badge_label, "STAGING");
        assert_eq!(prod.badge_label, "PROD");

        assert!(!dev.is_warning_environment());
        assert!(!dev.is_prod());
        assert!(staging.is_warning_environment());
        assert!(!staging.is_prod());
        assert!(prod.is_warning_environment());
        assert!(prod.is_prod());

        // Distinct accent / focused border colors across all three environments.
        assert_ne!(dev.accent_border, staging.accent_border);
        assert_ne!(staging.accent_border, prod.accent_border);
        assert_ne!(dev.accent_border, prod.accent_border);

        assert_ne!(dev.focused_pane_border, prod.focused_pane_border);
        assert_ne!(staging.focused_pane_border, prod.focused_pane_border);

        // Prod must be unmistakably red-dominant; staging amber-dominant; dev blue-dominant.
        assert!(
            prod.accent_border.r > prod.accent_border.g
                && prod.accent_border.r > prod.accent_border.b,
            "prod accent border must be red-dominant (dark={dark})"
        );
        assert!(
            staging.accent_border.r > staging.accent_border.b
                && staging.accent_border.g > staging.accent_border.b,
            "staging accent border must be amber-dominant (dark={dark})"
        );
        assert!(
            dev.accent_border.b > dev.accent_border.r,
            "dev accent border must be blue-dominant (dark={dark})"
        );

        // Top warning stripe hierarchy: Prod > Staging > Dev (none).
        assert!(dev.warning_stripe_color.is_none());
        assert_eq!(dev.warning_stripe_height, 0.0);

        assert!(staging.warning_stripe_color.is_some());
        assert!(staging.warning_stripe_height > 0.0);

        let prod_stripe = prod
            .warning_stripe_color
            .expect("prod must provide a warning stripe color");
        assert!(prod_stripe.r > prod_stripe.g && prod_stripe.r > prod_stripe.b);
        assert!(
            prod.warning_stripe_height > staging.warning_stripe_height,
            "prod warning stripe must be more prominent than staging (dark={dark})"
        );

        // Focused pane border weight hierarchy: Prod >= Staging > Dev.
        assert!(prod.focused_pane_border_width > dev.focused_pane_border_width);
        assert!(staging.focused_pane_border_width > dev.focused_pane_border_width);
        assert!(prod.focused_pane_border_width >= staging.focused_pane_border_width);

        // Status bar warning banner text & status prompt.
        assert!(dev.warning_banner_text.is_none());
        let staging_banner = staging
            .warning_banner_text
            .expect("staging must provide a caution banner text");
        assert!(staging_banner.contains("预发布环境"));
        let prod_banner = prod
            .warning_banner_text
            .expect("prod must provide a production warning banner text");
        assert!(prod_banner.contains("生产环境"));

        assert_ne!(dev.status_prompt, staging.status_prompt);
        assert_ne!(staging.status_prompt, prod.status_prompt);
        assert!(prod.status_prompt.contains("PROD"));

        // `rune-kit` theme override carries environment-specific focus border & warning metadata.
        let prod_override = prod.theme_override();
        assert_eq!(prod_override.environment, Environment::Prod);
        assert_eq!(prod_override.dark, dark);
        assert_eq!(prod_override.focused_pane_border, prod.focused_pane_border);
        assert_eq!(
            prod_override.focused_pane_border_width,
            prod.focused_pane_border_width
        );
        assert_eq!(
            prod_override.warning_stripe_color,
            prod.warning_stripe_color
        );
        assert_eq!(
            prod_override.warning_stripe_height,
            prod.warning_stripe_height
        );
        assert_eq!(prod_override.status_banner_text, prod.warning_banner_text);
        assert_eq!(prod_override.kit.c.border_focus, prod.focused_pane_border);

        // Per-environment badge lookup stays 100% consistent with full tokens.
        for (env, tokens) in [
            (Environment::Dev, &dev),
            (Environment::Staging, &staging),
            (Environment::Prod, &prod),
        ] {
            let badge: EnvironmentBadgeTokens = EnvironmentTokens::badge_for(env, dark);
            assert_eq!(badge, tokens.badge());
            assert_eq!(badge.label, tokens.badge_label);
            assert_eq!(badge.bg, tokens.badge_bg);
            assert_eq!(badge.fg, tokens.badge_fg);
        }
    }
}

#[test]
fn environment_tokens_adapt_surfaces_and_banners_for_dark_vs_light_mode() {
    let prod_dark = EnvironmentTokens::for_environment(Environment::Prod, true);
    let prod_light = EnvironmentTokens::for_environment(Environment::Prod, false);

    assert_ne!(prod_dark.surface_bg, prod_light.surface_bg);
    assert_ne!(prod_dark.terminal_bg, prod_light.terminal_bg);
    assert_ne!(prod_dark.warning_banner_bg, prod_light.warning_banner_bg);
    assert_ne!(prod_dark.warning_banner_fg, prod_light.warning_banner_fg);
    assert_ne!(prod_dark.badge_bg, prod_light.badge_bg);
    assert_ne!(prod_dark.badge_fg, prod_light.badge_fg);
}

#[test]
fn brand_icons_expose_style_a_vector_variants() {
    use app_kit::icons::{BRAND_APP_ICON, BRAND_MARK, BRAND_MARK_MONO};

    assert_eq!(BRAND_MARK.view, 24.0);
    assert!(BRAND_MARK.body.contains("currentColor"));
    assert!(BRAND_MARK.body.contains("#34D399"));

    assert_eq!(BRAND_MARK_MONO.view, 24.0);
    assert!(BRAND_MARK_MONO.body.contains("currentColor"));
    assert!(!BRAND_MARK_MONO.body.contains("#34D399"));

    assert_eq!(BRAND_APP_ICON.view, 24.0);
    assert!(BRAND_APP_ICON.body.contains("#F4F4F5"));
    assert!(BRAND_APP_ICON.body.contains("#34D399"));
}

#[test]
fn kit_dialog_metrics_unify_12px_rounding_and_surface_tokens_across_themes() {
    for dark in [true, false] {
        let tokens = EnvironmentTokens::for_environment(Environment::Dev, dark);
        let dm = tokens
            .kit
            .metrics
            .dialog
            .expect("EnvironmentTokens must configure unified DialogMetrics");
        assert_eq!(dm.radius, 12.0);
        assert_eq!(dm.border_width, 1.0);
        assert_eq!(dm.border_color, Some(tokens.border_strong));
        assert_eq!(dm.fill, Some(tokens.elevated_bg));
    }
}
