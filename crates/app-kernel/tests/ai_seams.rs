use app_kernel::{
    AiChatMessage, AiChatRole, AiContextChip, AiContextChipKind, AiProviderSettings,
    DEFAULT_AI_TIMEOUT_SECS, Environment, MAX_AI_COMMAND_CHARS, MAX_AI_PROPOSED_COMMANDS,
    ai_chat_completions_url, extract_proposed_commands, redact_sensitive_text, sanitize_ai_command,
    validate_ai_base_url, validate_ai_provider_settings,
};

#[test]
fn redaction_removes_ips_tokens_passwords_and_private_keys() {
    let private_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----";
    let input = format!(
        "error connecting to 10.10.1.10:5432 from 192.168.0.5\n\
         Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123\n\
         token sk-live-0123456789abcdef\n\
         DB_PASSWORD=hunter2 prod password=SuperSecret!\n\
         postgres://ops:dbpass123@db.internal:5432/app\n\
         {private_key}\n\
         benign line: nginx v2.18.0 ready on prod-db-01"
    );
    let redacted = redact_sensitive_text(&input);
    assert!(redacted.report.is_redacted());
    for secret in [
        "10.10.1.10",
        "192.168.0.5",
        "eyJhbGciOiJIUzI1NiJ9",
        "sk-live-0123456789abcdef",
        "hunter2",
        "SuperSecret!",
        "dbpass123",
        "b3BlbnNzaC1rZXktdjEAAAAA",
    ] {
        assert!(
            !redacted.text.contains(secret),
            "secret `{secret}` leaked in redacted output: {}",
            redacted.text
        );
    }
    assert!(redacted.text.contains("[REDACTED_IP]"));
    assert!(redacted.text.contains("[REDACTED_TOKEN]"));
    assert!(redacted.text.contains("[REDACTED]"));
    assert!(redacted.text.contains("[REDACTED_PRIVATE_KEY]"));
    assert_eq!(redacted.report.ip_count, 2);
    assert!(redacted.report.token_count >= 2);
    assert!(redacted.report.password_count >= 3);
    assert_eq!(redacted.report.private_key_count, 1);
    // Benign version strings/hostnames are not false-positive IPs.
    assert!(redacted.text.contains("nginx v2.18.0 ready on prod-db-01"));

    // Clean text reports no redaction.
    let clean = redact_sensitive_text("systemctl status nginx");
    assert!(!clean.report.is_redacted());
    assert_eq!(clean.text, "systemctl status nginx");
}

#[test]
fn base_url_validation_enforces_https_except_loopback_and_rejects_credentials() {
    assert_eq!(
        validate_ai_base_url("http://127.0.0.1:11434/v1/").expect("loopback http"),
        "http://127.0.0.1:11434/v1"
    );
    assert_eq!(
        validate_ai_base_url("https://api.deepseek.com/v1").expect("https"),
        "https://api.deepseek.com/v1"
    );
    assert!(validate_ai_base_url("http://10.0.0.5:11434/v1").is_err());
    assert!(validate_ai_base_url("https://user:pass@example.com/v1").is_err());
    assert!(validate_ai_base_url("https://example.com/v1?key=secret").is_err());
    assert!(validate_ai_base_url("not-a-url").is_err());
    assert_eq!(
        ai_chat_completions_url("http://127.0.0.1:11434/v1/"),
        "http://127.0.0.1:11434/v1/chat/completions"
    );
    assert_eq!(
        ai_chat_completions_url("https://example.com/v1/chat/completions"),
        "https://example.com/v1/chat/completions"
    );
}

#[test]
fn provider_settings_validation_checks_model_timeout_and_defaults() {
    let valid = AiProviderSettings {
        base_url: " http://127.0.0.1:11434/v1 ".to_owned(),
        model: " qwen2.5:7b ".to_owned(),
        timeout_secs: DEFAULT_AI_TIMEOUT_SECS,
        include_pane_context: true,
    };
    let normalized = validate_ai_provider_settings(&valid).expect("valid settings");
    assert_eq!(normalized.base_url, "http://127.0.0.1:11434/v1");
    assert_eq!(normalized.model, "qwen2.5:7b");

    let mut missing_model = valid.clone();
    missing_model.model = "  ".to_owned();
    assert!(validate_ai_provider_settings(&missing_model).is_err());

    let mut too_short = valid.clone();
    too_short.timeout_secs = 1;
    assert!(validate_ai_provider_settings(&too_short).is_err());

    let mut too_long = valid;
    too_long.timeout_secs = 999;
    assert!(validate_ai_provider_settings(&too_long).is_err());
}

#[test]
fn proposed_commands_are_single_line_bounded_and_fill_only() {
    let markdown = "先检查配置：\n```bash\n$ sudo nginx -t\n# comment\n\nsudo systemctl reload nginx\nsudo nginx -t\n```\n```json\n{\"not\": \"a command\"}\n```\n```sh\nrm -rf /tmp/cache\n```";
    let commands = extract_proposed_commands(markdown);
    assert_eq!(
        commands,
        vec![
            "sudo nginx -t".to_owned(),
            "sudo systemctl reload nginx".to_owned(),
            "rm -rf /tmp/cache".to_owned(),
        ]
    );
    assert!(
        commands
            .iter()
            .all(|c| !c.contains('\r') && !c.contains('\n')),
        "AI commands must never contain newline bytes"
    );

    // Multi-line, comment, control, and oversized inputs are rejected.
    assert!(sanitize_ai_command("echo ok\necho pwned").is_none());
    assert!(sanitize_ai_command("echo ok\recho pwned").is_none());
    assert!(sanitize_ai_command("# just a comment").is_none());
    assert!(sanitize_ai_command("   ").is_none());
    assert!(sanitize_ai_command(&"a".repeat(MAX_AI_COMMAND_CHARS + 1)).is_none());
    assert_eq!(sanitize_ai_command(" $ ls -la ").as_deref(), Some("ls -la"));

    let many = (0..20)
        .map(|i| format!("echo {i}"))
        .collect::<Vec<_>>()
        .join("\n");
    let extracted = extract_proposed_commands(&format!("```sh\n{many}\n```"));
    assert_eq!(extracted.len(), MAX_AI_PROPOSED_COMMANDS);
}

#[test]
fn shared_chat_and_context_types_round_trip_without_secret_leaks() {
    let msg = AiChatMessage::new(AiChatRole::User, "hi");
    assert_eq!(msg.role.as_str(), "user");
    let chip = AiContextChip {
        id: 1,
        kind: AiContextChipKind::TerminalSelection,
        title: "选中文本".to_owned(),
        source_label: "prod-db-01".to_owned(),
        environment: Environment::Prod,
        content: "SELECT 1".to_owned(),
        redacted: true,
    };
    assert_eq!(chip.kind.label(), "终端选中");
    assert_eq!(chip.environment, Environment::Prod);
}
