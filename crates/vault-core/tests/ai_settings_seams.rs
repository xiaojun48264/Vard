use std::sync::Arc;

use tempfile::TempDir;
use vault_core::{InMemorySecretStore, SecretString, VaultAiSettings, VaultSession, VaultSettings};

#[test]
fn ai_provider_settings_and_api_key_are_encrypted_redacted_and_restored() {
    let dir = TempDir::new().expect("tempdir");
    let vault_path = dir.path().join("vault.vard");
    let store = Arc::new(InMemorySecretStore::new());
    let api_key = "sk-prod-secret-key-0123456789";

    {
        let mut session =
            VaultSession::init_default(&vault_path, store.clone(), 1.0).expect("init vault");
        let data = session.data_mut().expect("unlocked");
        data.settings.ai = VaultAiSettings {
            base_url: "https://api.example.com/v1".to_owned(),
            model: "deepseek-chat".to_owned(),
            timeout_secs: 90,
            include_pane_context: false,
            api_key: SecretString::new(api_key),
        };
        // Debug output for the settings struct must never reveal the plaintext API key.
        let debug = format!("{:?}", data.settings);
        assert!(
            !debug.contains(api_key),
            "VaultSettings Debug must redact the AI API key: {debug}"
        );
        assert!(debug.contains("[REDACTED]"));
        session.save().expect("save vault");
    }

    let raw_disk = std::fs::read_to_string(&vault_path).expect("read vault file");
    assert!(
        !raw_disk.contains(api_key),
        "on-disk vault file must never contain the plaintext AI API key"
    );
    assert!(!raw_disk.contains("deepseek-chat"));
    assert!(!raw_disk.contains("api.example.com"));

    let reopened = VaultSession::open(&vault_path, store, 2.0).expect("reopen vault");
    let ai = &reopened.data().expect("data").settings.ai;
    assert_eq!(ai.base_url, "https://api.example.com/v1");
    assert_eq!(ai.model, "deepseek-chat");
    assert_eq!(ai.timeout_secs, 90);
    assert!(!ai.include_pane_context);
    assert_eq!(ai.api_key.expose(), api_key);
    let projection = ai.projection();
    assert!(projection.has_api_key);
    assert_eq!(projection.settings.base_url, "https://api.example.com/v1");
    assert_eq!(projection.settings.model, "deepseek-chat");
    assert!(
        !format!("{projection:?}").contains(api_key),
        "projection must never expose the API key"
    );
}

#[test]
fn legacy_vault_settings_without_ai_section_deserialize_with_defaults() {
    let settings: VaultSettings = serde_json::from_str("{}").expect("legacy settings JSON");
    assert_eq!(settings.ai.base_url, "");
    assert_eq!(settings.ai.model, "");
    assert_eq!(
        settings.ai.timeout_secs,
        app_kernel::DEFAULT_AI_TIMEOUT_SECS
    );
    assert!(settings.ai.include_pane_context);
    assert!(settings.ai.api_key.is_empty());
}
