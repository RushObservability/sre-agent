//! The TLS settings of the binary: a bad setting must stop the start before the
//! agent connects to query-api, and good settings must give HTTPS only.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const CONFIG_ERROR: &str = "invalid TLS configuration: ";
const QUERY_API_ERROR: &str = "query-api request failed";
const CERT_FILE: &str = "SRE_AGENT_TLS_CERT_FILE";
const KEY_FILE: &str = "SRE_AGENT_TLS_KEY_FILE";

struct Files(PathBuf);

impl Files {
    /// `tls.crt` and `tls.key` are a pair. `other.key` is a different key.
    fn new() -> (Self, String) {
        let directory = std::env::temp_dir().join(format!("sre-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let pair = || rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let (server, other) = (pair(), pair());
        std::fs::write(directory.join("tls.crt"), server.cert.pem()).unwrap();
        std::fs::write(
            directory.join("tls.key"),
            server.signing_key.serialize_pem(),
        )
        .unwrap();
        std::fs::write(
            directory.join("other.key"),
            other.signing_key.serialize_pem(),
        )
        .unwrap();
        (Self(directory), server.cert.pem())
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn agent(query_api: &str, directory: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sre-agent"));
    command
        .env_clear()
        // The agent loads `.env` from the working directory and its parents.
        .current_dir(directory)
        .env("NO_COLOR", "1")
        .env("SRE_AGENT_INTERNAL_TOKEN", "test-internal-token")
        .env("QUERY_API_URL", query_api);
    command
}

fn failed_start(files: &Files, variables: &[(&str, &str)]) -> String {
    let output = agent("http://127.0.0.1:1", &files.0)
        .envs(variables.iter().copied())
        .output()
        .unwrap();
    assert!(!output.status.success(), "{variables:?} must fail");
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn invalid_tls_settings_stop_the_start() {
    let (files, _) = Files::new();
    let cert = files.path("tls.crt");
    let key = files.path("tls.key");
    let missing = files.path("missing.key");
    let other = files.path("other.key");
    let mismatch =
        format!("{CERT_FILE} at {cert} and {KEY_FILE} at {other} cannot be used together: ");
    for (variables, expected) in [
        (
            vec![(CERT_FILE, cert.as_str())],
            "SRE_AGENT_TLS_CERT_FILE is set but SRE_AGENT_TLS_KEY_FILE is not",
        ),
        (
            vec![(CERT_FILE, " "), (KEY_FILE, &key)],
            "SRE_AGENT_TLS_KEY_FILE is set but SRE_AGENT_TLS_CERT_FILE is not",
        ),
        (
            vec![(CERT_FILE, &cert), (KEY_FILE, &missing)],
            "cannot read SRE_AGENT_TLS_KEY_FILE at ",
        ),
        (vec![(CERT_FILE, &cert), (KEY_FILE, &other)], &mismatch),
    ] {
        let output = failed_start(&files, &variables);
        assert!(
            output.contains(&format!("{CONFIG_ERROR}{expected}")),
            "{variables:?}: {output}"
        );
        assert!(!output.contains(QUERY_API_ERROR), "{variables:?}: {output}");
    }
}

#[test]
fn blank_tls_settings_are_the_same_as_no_settings() {
    let (files, _) = Files::new();
    let output = failed_start(&files, &[(CERT_FILE, ""), (KEY_FILE, " ")]);
    assert!(!output.contains(CONFIG_ERROR), "{output}");
    assert!(output.contains(QUERY_API_ERROR), "{output}");
}

struct Agent {
    process: Child,
    address: String,
}

impl Agent {
    /// Start the agent on a free port, and wait until it listens.
    fn start(mut command: Command) -> Self {
        let mut process = command
            .env("SRE_AGENT_PORT", "0")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = BufReader::new(process.stdout.take().unwrap()).lines();
        let address = output
            .by_ref()
            .map_while(Result::ok)
            .find_map(|line| {
                let (_, address) = line.split_once("listening on ")?;
                Some(address.split_whitespace().next()?.to_string())
            })
            .expect("the agent must listen");
        // Keep the pipe open and empty, so the agent can always write its log.
        std::thread::spawn(move || output.for_each(drop));
        Self { process, address }
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_agent_serves_only_the_selected_protocol() {
    let query_api = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let query_api_url = format!("http://{}", query_api.local_addr().unwrap());
    let app = axum::Router::new().route(
        "/healthz",
        axum::routing::get(|| async { axum::Json(serde_json::json!({ "status": "ok" })) }),
    );
    tokio::spawn(async move { axum::serve(query_api, app).await.unwrap() });

    let (files, cert) = Files::new();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .tls_certs_only([reqwest::Certificate::from_pem(cert.as_bytes()).unwrap()])
        .build()
        .unwrap();
    for (tls, selected, refused) in [(true, "https", "http"), (false, "http", "https")] {
        let mut command = agent(&query_api_url, &files.0);
        if tls {
            command
                .env(CERT_FILE, files.path("tls.crt"))
                .env(KEY_FILE, files.path("tls.key"));
        }
        let agent = tokio::task::spawn_blocking(move || Agent::start(command))
            .await
            .unwrap();
        let get = |scheme: &str| {
            client
                .get(format!("{scheme}://{}/healthz", agent.address))
                .send()
        };
        assert!(get(selected).await.unwrap().status().is_success());
        assert!(get(refused).await.is_err(), "{refused} must fail");
    }
}
