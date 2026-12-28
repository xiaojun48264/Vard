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
    assert!(!fleet_results_csv(std::slice::from_ref(&result)).contains("super-secret"));
    let markdown = fleet_results_markdown(std::slice::from_ref(&result));
    assert!(markdown.contains("prod-db"));
    assert!(markdown.contains("[已脱敏]"));
    assert!(!markdown.contains("super-secret"));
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
