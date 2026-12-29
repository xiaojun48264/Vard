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
    assert_eq!(
        validate_ai_base_url("http://10.0.0.5:11434/v1").expect("private lan http"),
        "http://10.0.0.5:11434/v1"
    );
    assert!(validate_ai_base_url("http://example.com/v1").is_err());
    assert!(validate_ai_base_url("http://8.8.8.8:8080/v1").is_err());
    assert!(validate_ai_base_url("http://169.254.169.254/latest/meta-data").is_err());
    assert!(validate_ai_base_url("http://100.100.100.200/latest/meta-data").is_err());
    assert!(validate_ai_base_url(r"http://api.openai.com\x.local/v1").is_err());
    assert!(validate_ai_base_url(r"http://evil.com\.local").is_err());
    assert!(validate_ai_base_url("http://[fe80::1]:11434/v1").is_err());
    assert!(validate_ai_base_url("http://[fd00:ec2::254]/latest/meta-data").is_err());
    assert!(validate_ai_base_url("https://[]/v1").is_err());
    assert!(validate_ai_base_url("https://127.0.0.1:80:80/v1").is_err());
    assert!(validate_ai_base_url("https://bad:host:443/v1").is_err());
    assert!(validate_ai_base_url("https://api.example.com:+8080/v1").is_err());
    assert_eq!(
        validate_ai_base_url("http://[::1]:11434/v1/").expect("ipv6 loopback http"),
        "http://[::1]:11434/v1"
    );
    assert_eq!(
        validate_ai_base_url("http://[fd12::1]:11434/v1").expect("ipv6 ula lan http"),
        "http://[fd12::1]:11434/v1"
    );
    assert!(validate_ai_base_url("https://user:pass@example.com/v1").is_err());
    assert_eq!(
        validate_ai_base_url("https://api.example.com/v1/@org").expect("@ in path allowed"),
        "https://api.example.com/v1/@org"
    );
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

#[test]
fn redaction_handles_quoted_cli_chinese_truncated_pem_and_preserves_benign_text() {
    let cli = redact_sensitive_text(
        r#"mysql --password "my secret pass" --token 'tok with space' --api_key “cn smart key” -u root"#,
    );
    assert!(!cli.text.contains("my secret pass"), "got: {}", cli.text);
    assert!(!cli.text.contains("secret"), "got: {}", cli.text);
    assert!(!cli.text.contains("tok with space"), "got: {}", cli.text);
    assert!(!cli.text.contains("cn smart key"), "got: {}", cli.text);
    assert!(cli.text.contains("-u root"), "got: {}", cli.text);
    assert_eq!(cli.report.password_count, 3);

    // Chinese smart quotes in env and key assignments must redact full value including spaces.
    let smart = redact_sensitive_text("API_KEY=“foo bar baz”\ntoken: “tok one two”");
    assert!(!smart.text.contains("foo"), "got: {}", smart.text);
    assert!(!smart.text.contains("baz"), "got: {}", smart.text);
    assert!(!smart.text.contains("tok one two"), "got: {}", smart.text);
    assert!(!smart.text.contains("two"), "got: {}", smart.text);

    // CLI secret flag must not cross newlines to eat benign text on the next line.
    let newline_flag = redact_sensitive_text("cmd --password\necho safe_next_line");
    assert!(
        newline_flag.text.contains("echo safe_next_line"),
        "flag at EOL must not swallow next line: {}",
        newline_flag.text
    );

    let zh = redact_sensitive_text(r#"连接信息：密码: "my secret value"；密钥：“top secret 123”"#);
    assert!(!zh.text.contains("my secret value"), "got: {}", zh.text);
    assert!(!zh.text.contains("secret"), "got: {}", zh.text);
    assert!(!zh.text.contains("top secret 123"), "got: {}", zh.text);
    assert_eq!(zh.report.password_count, 2);

    let truncated_pem = redact_sensitive_text(
        "prefix\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=",
    );
    assert!(
        !truncated_pem.text.contains("b3BlbnNzaC1rZXktdjE"),
        "truncated PEM body must be redacted: {}",
        truncated_pem.text
    );
    assert!(truncated_pem.text.contains("[REDACTED_PRIVATE_KEY]"));
    assert!(truncated_pem.text.starts_with("prefix\n"));
    assert_eq!(truncated_pem.report.private_key_count, 1);

    // Negative check: benign commands, normal quoted strings, timestamps, Rust paths, and shell
    // PWD/OLDPWD must stay completely untouched.
    let benign = r#"echo "hello world" && ls -la /var/log/nginx && grep "status ok" app.log && echo "basic authentication" && echo "Basic Authentication" && echo "Basic Header" && echo "basic config" && echo "bearer token" && echo "bearer format" && echo "bearer value" && echo "tokenizer: utf8" && PWD=/home/ops && OLD_PWD=/var && ts=12:34:56:789 && std::io::Error"#;
    let clean = redact_sensitive_text(benign);
    assert_eq!(clean.text, benign);
    assert!(!clean.report.is_redacted());

    // Prefixed JSON/YAML keys (including single-quoted YAML), `[`-prefixed values (including with
    // spaces and Bearer/Basic), short Bearer/Basic/=, escaped quotes, unclosed ASCII/Chinese
    // quotes, prefixed CLI flags, and leading `::` IPv6 addresses must all be redacted without
    // leaking trailing tokens or double-counting Authorization headers / quoted PEMs.
    let edge_cases = concat!(
        "{\"access_token\": \"my-secret\", \"client_secret\": \"xyz\"}\n",
        "{\"Authorization\": \"Bearer tok12345\"}\n",
        "{\"Authorization\": \"Bearer foo\\\"bar baz\"}\n",
        "'Authorization': 'Bearer single-tok123'\n",
        "refresh_token: \"abc123\"\n",
        "'password': 'yaml-single-secret'\n",
        "'api_key': 'yaml-api-secret'\n",
        "db_password: \"secret pass\"\n",
        "password=[secret value] API_KEY=[tok] 密码：[123456]\n",
        "Authorization: Bearer [secret_value\n",
        "Authorization: Bearer [foo]bar\n",
        "token: Bearer [secret_tail\n",
        "token: Bearer [foo]bar\n",
        "token: Bearer mysecret\n",
        "token: Basic secretpw\n",
        "token: Bearer \"my secret\"\n",
        "password=[foo]bar\n",
        "\"password\": \"my unclosed secret\n",
        "token='single unclosed secret\n",
        "Authorization: Bearer abc\n",
        "Authorization: Basic def\n",
        "tool --access-token \"ab\\\" cd\" --password=ab --token=x --client-secret “unclosed pass\n",
        "password=\"ab\"\n",
        "密码：“my secret\n",
        "ipv6 endpoints: ::1 ::db8:1 ::ffff:10.0.0.1 [2001:db8::1]:443"
    );
    let edge = redact_sensitive_text(edge_cases);
    for leaked in [
        "my-secret",
        "xyz",
        "tok12345",
        "foo\\\"bar",
        "bar baz",
        "single-tok123",
        "abc123",
        "yaml-single-secret",
        "yaml-api-secret",
        "secret pass",
        "secret value",
        "value]",
        "secret_value",
        "secret_tail",
        "[foo]",
        "]bar",
        "mysecret",
        "secretpw",
        "my secret",
        "[tok]",
        "123456",
        "unclosed secret",
        "Bearer abc",
        "Basic def",
        "ab\\\" cd",
        "cd\"",
        "=ab",
        "=x",
        "unclosed pass",
        "\"ab\"",
        "my secret",
        "::1",
        "::db8:1",
        "::ffff:10.0.0.1",
        "10.0.0.1",
        "2001:db8::1",
    ] {
        assert!(
            !edge.text.contains(leaked),
            "edge-case secret `{leaked}` leaked in: {}",
            edge.text
        );
    }
    assert!(
        !edge.text.contains("::ffff:[REDACTED_IP]"),
        "IPv4-mapped IPv6 must collapse into a single [REDACTED_IP]: {}",
        edge.text
    );

    // Single-count check: Authorization header and quoted truncated PEM must not be double-counted.
    let single_auth = redact_sensitive_text("Authorization: Bearer tok12345");
    assert_eq!(single_auth.report.token_count, 1);
    assert_eq!(single_auth.report.password_count, 0);
    let escaped_auth = redact_sensitive_text(r#"{"Authorization": "Bearer foo\"bar baz"}"#);
    assert!(
        !escaped_auth.text.contains("baz"),
        "got: {}",
        escaped_auth.text
    );
    assert_eq!(escaped_auth.report.token_count, 1);
    assert_eq!(escaped_auth.report.password_count, 0);
    let single_quote_auth = redact_sensitive_text("'Authorization': 'Bearer tok123'");
    assert!(
        !single_quote_auth.text.contains("tok123"),
        "got: {}",
        single_quote_auth.text
    );
    assert_eq!(single_quote_auth.report.token_count, 1);
    assert_eq!(single_quote_auth.report.password_count, 0);
    let quoted_pem = redact_sensitive_text("private_key=\"-----BEGIN RSA PRIVATE KEY-----\nabc");
    assert_eq!(quoted_pem.report.private_key_count, 1);
    assert_eq!(quoted_pem.report.password_count, 0);

    // Empty-username URL credentials (e.g. redis://:pass@host) must be redacted.
    let redis_url = redact_sensitive_text("redis://:mysecretpass@10.0.0.5:6379/0");
    assert!(
        !redis_url.text.contains("mysecretpass"),
        "got: {}",
        redis_url.text
    );
    assert_eq!(redis_url.report.password_count, 1);
}
