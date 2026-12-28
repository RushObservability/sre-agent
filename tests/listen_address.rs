//! A bad listen setting must stop the start before the agent connects to
//! query-api. No query-api runs here, so each start fails; the output shows
//! which check failed.

const CONFIG_ERROR: &str = "invalid listen configuration: ";
const QUERY_API_ERROR: &str = "query-api request failed";

fn failed_start(variable: &str, value: &str) -> String {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sre-agent"))
        .env_clear()
        // The agent loads `.env` from the working directory and its parents, so
        // a developer's file in the repository would change the result.
        .current_dir(std::env::temp_dir())
        .env("SRE_AGENT_INTERNAL_TOKEN", "test-internal-token")
        .env("QUERY_API_URL", "http://127.0.0.1:1")
        .env(variable, value)
        .output()
        .unwrap();
    assert!(!output.status.success(), "{variable}={value} must fail");
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn invalid_listen_settings_stop_the_start() {
    for (variable, value) in [
        ("SRE_AGENT_LISTEN_ADDR", "agent.example.com"),
        ("SRE_AGENT_LISTEN_ADDR", "127.0.0.1,::1"),
        ("SRE_AGENT_LISTEN_ADDR", "0.0.0.0:8081"),
        ("SRE_AGENT_PORT", "abc"),
        ("SRE_AGENT_PORT", "65536"),
    ] {
        let output = failed_start(variable, value);
        assert!(
            output.contains(&format!("{CONFIG_ERROR}{variable} must be")),
            "{variable}={value}: {output}"
        );
    }
}

#[test]
fn blank_settings_and_kubernetes_service_links_pass_the_listen_check() {
    for (variable, value) in [
        ("SRE_AGENT_LISTEN_ADDR", " "),
        ("SRE_AGENT_PORT", ""),
        ("SRE_AGENT_PORT", "tcp://10.96.0.12:8081"),
    ] {
        let output = failed_start(variable, value);
        assert!(
            !output.contains(CONFIG_ERROR),
            "{variable}={value}: {output}"
        );
        assert!(
            output.contains(QUERY_API_ERROR),
            "{variable}={value} must get to the query-api check: {output}"
        );
        assert_eq!(
            output.contains("ignoring the SRE_AGENT_PORT value"),
            value.starts_with("tcp://"),
            "{variable}={value}: {output}"
        );
    }
}
