use app_kernel::Environment;
use app_kit::EnvironmentTokens;

#[test]
fn environment_tokens_isolate_prod_visually_from_dev() {
    let dev = EnvironmentTokens::for_environment(Environment::Dev, true);
    let prod = EnvironmentTokens::for_environment(Environment::Prod, true);

    assert_eq!(dev.badge_label, "DEV");
    assert_eq!(prod.badge_label, "PROD");
    assert_ne!(
        dev.accent_border, prod.accent_border,
        "prod environment must use distinct warning border token"
    );
    assert!(
        prod.accent_border.r > prod.accent_border.g && prod.accent_border.r > prod.accent_border.b,
        "prod accent border should be red-dominant warning color"
    );
}
