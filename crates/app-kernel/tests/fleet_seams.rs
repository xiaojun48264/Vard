use app_kernel::{Environment, HostId};
use app_kernel::{
    FleetDangerPreflight, FleetHostResult, FleetRunStatus, expand_snippet_variables,
    fleet_results_csv, fleet_results_json, fleet_results_markdown, redact_report_text,
};

fn result() -> FleetHostResult {
    FleetHostResult {
        host_id: HostId(7),
        host_label: "prod-db".to_owned(),
        environment: Environment::Prod,
        status: FleetRunStatus::Succeeded,
        exit_code: Some(0),
        elapsed_ms: 42,
        stdout: "ok\npassword=super-secret".to_owned(),
        stderr: "".to_owned(),
        stdout_truncated: false,
        stderr_truncated: false,
    }
}

#[test]
fn snippet_variables_are_expanded_and_unknown_variables_fail_closed() {
    assert_eq!(
        expand_snippet_variables(
            "deploy {{release}} to {{region}}",
            &[
                ("release".into(), "42".into()),
                ("region".into(), "eu".into())
            ]
        )
        .unwrap(),
        "deploy 42 to eu"
    );
    assert!(expand_snippet_variables("echo {{missing}}", &[]).is_err());
}

#[test]
fn fleet_reports_redact_secrets_in_all_supported_formats() {
    let result = result();
    assert_eq!(
        redact_report_text("token=abc\nhealthy"),
        "[已脱敏]\nhealthy"
    );
    assert!(
        !fleet_results_json(std::slice::from_ref(&result))
            .unwrap()
            .contains("super-secret")
    );
    let csv = fleet_results_csv(std::slice::from_ref(&result));
    assert!(!csv.contains("super-secret"));
    assert!(csv.contains("\"prod-db\",\"生产\",\"成功\""));
    let markdown = fleet_results_markdown(std::slice::from_ref(&result));
    assert!(markdown.contains("| 主机 | 环境 | 状态 | 退出码 | 耗时 |"));
    assert!(markdown.contains("| prod-db | 生产 | 成功 |"));
    assert!(markdown.contains("[已脱敏]"));
    assert!(!markdown.contains("super-secret"));

    // CSV quotes commas, neutralizes spreadsheet formula prefixes, and Markdown escapes inner fences.
    let hostile = FleetHostResult {
        host_id: HostId(9),
        host_label: "=CMD(\"calc\"),db|1".to_owned(),
        environment: Environment::Dev,
        status: FleetRunStatus::TimedOut,
        exit_code: None,
        elapsed_ms: 1000,
        stdout: "before\n```\ninjected\n```\nafter".to_owned(),
        stderr: "+SUM(A1:A2)".to_owned(),
        stdout_truncated: false,
        stderr_truncated: false,
    };
    let hostile_csv = fleet_results_csv(std::slice::from_ref(&hostile));
    assert!(hostile_csv.contains("\"'=CMD(\"\"calc\"\"),db|1\""));
    assert!(hostile_csv.contains("\"'+SUM(A1:A2)\""));
    assert!(hostile_csv.contains("\"开发\",\"已超时\""));
    let hostile_md = fleet_results_markdown(std::slice::from_ref(&hostile));
    assert!(hostile_md.contains("````text\n"));
    assert!(hostile_md.contains("db\\|1"));

    // Expanded secret redaction: PEM private key blocks, Bearer JWT, API keys, URL credentials,
    // while preserving operational IP addresses in local fleet reports.
    let mixed = "node=10.20.30.40\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\nkey=sk-1234567890abcdef\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\nurl=https://admin:hunter2@db.internal:5432/app";
    let redacted = redact_report_text(mixed);
    assert!(
        redacted.contains("10.20.30.40"),
        "operational IP should stay visible"
    );
    assert!(!redacted.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert!(!redacted.contains("sk-1234567890abcdef"));
    assert!(!redacted.contains("MIIEowIBAAKCAQEA"));
    assert!(!redacted.contains("hunter2"));
}

#[test]
fn fleet_preflight_fails_closed_and_lists_all_hosts_until_confirmed() {
    let verdict = FleetDangerPreflight::evaluate(
        "kubectl get pods",
        [
            ("dev-1".into(), Environment::Dev, false),
            ("prod-a".into(), Environment::Prod, true),
        ],
    );
    assert!(verdict.requires_confirmation);
    assert_eq!(verdict.affected_hosts, ["dev-1", "prod-a"]);
    assert!(!verdict.confirmed);
}
