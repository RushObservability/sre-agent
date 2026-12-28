//! Optional TLS for the agent listener.
//!
//! TLS starts only when both files are configured, and then the port never
//! serves plain HTTP. The agent reads the files again at a fixed interval, so a
//! renewed certificate needs no restart. If the new files are invalid, the
//! current certificate stays in use.
use crate::listen::env_value;
use crate::metrics::AgentMetrics;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::pem::{self, PemObject};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::version::{TLS12, TLS13};
use tokio_rustls::rustls::{self, ServerConfig};
use tokio_rustls::server::TlsStream;

const CERT_FILE: &str = "SRE_AGENT_TLS_CERT_FILE";
const KEY_FILE: &str = "SRE_AGENT_TLS_KEY_FILE";

const RELOAD_INTERVAL: Duration = Duration::from_secs(10);

/// A client that connects and sends nothing holds a socket for this time.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// A valid certificate and key, and the files that they came from.
pub struct Tls {
    files: CertificateFiles,
    current: Loaded,
}

struct CertificateFiles {
    cert: PathBuf,
    key: PathBuf,
}

struct Loaded {
    chain: Vec<CertificateDer<'static>>,
    config: Arc<ServerConfig>,
}

/// The TLS settings from `SRE_AGENT_TLS_CERT_FILE` and `SRE_AGENT_TLS_KEY_FILE`,
/// or `None` if the agent must serve plain HTTP.
pub async fn from_env() -> Result<Option<Tls>, String> {
    let files = match (env_value(CERT_FILE)?, env_value(KEY_FILE)?) {
        (None, None) => return Ok(None),
        (Some(cert), Some(key)) => CertificateFiles {
            cert: cert.into(),
            key: key.into(),
        },
        (Some(_), None) => return Err(only_one_is_set(CERT_FILE, KEY_FILE)),
        (None, Some(_)) => return Err(only_one_is_set(KEY_FILE, CERT_FILE)),
    };
    let current = files.load().await?;
    Ok(Some(Tls { files, current }))
}

fn only_one_is_set(set: &str, missing: &str) -> String {
    format!("{set} is set but {missing} is not; set both to serve HTTPS, or neither to serve HTTP")
}

impl CertificateFiles {
    /// Read the files, and check that the key belongs to the certificate.
    ///
    /// Parser errors can contain bytes of the file, so the error text for bad
    /// PEM gives no detail: the file can be a private key.
    async fn load(&self) -> Result<Loaded, String> {
        let cert_pem = read(CERT_FILE, &self.cert).await?;
        let key_pem = read(KEY_FILE, &self.key).await?;

        let chain = CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| describe(CERT_FILE, &self.cert, "is not valid PEM"))?;
        if chain.is_empty() {
            return Err(describe(
                CERT_FILE,
                &self.cert,
                "contains no PEM certificate",
            ));
        }
        let key = PrivateKeyDer::from_pem_slice(&key_pem).map_err(|error| {
            let problem = match error {
                pem::Error::NoItemsFound => "contains no unencrypted PEM private key",
                _ => "is not valid PEM",
            };
            describe(KEY_FILE, &self.key, problem)
        })?;

        let config = server_config(chain.clone(), key).map_err(|error| {
            format!(
                "{CERT_FILE} at {} and {KEY_FILE} at {} cannot be used together: {error}",
                self.cert.display(),
                self.key.display()
            )
        })?;
        Ok(Loaded {
            chain,
            config: Arc::new(config),
        })
    }
}

async fn read(variable: &str, path: &Path) -> Result<Vec<u8>, String> {
    tokio::fs::read(path)
        .await
        .map_err(|error| format!("cannot read {variable} at {}: {error}", path.display()))
}

fn describe(variable: &str, path: &Path, problem: &str) -> String {
    format!("{variable} at {} {problem}", path.display())
}

fn server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, rustls::Error> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&TLS13, &TLS12])?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

impl Tls {
    /// Serve TLS on an open listener, and load renewed certificates until the
    /// listener is dropped.
    pub fn listener(self, tcp: TcpListener, metrics: Arc<AgentMetrics>) -> TlsListener {
        let (listener, reloader) = self.split(tcp, metrics);
        tokio::spawn(reloader.run());
        listener
    }

    fn split(self, tcp: TcpListener, metrics: Arc<AgentMetrics>) -> (TlsListener, Reloader) {
        let (sender, receiver) = watch::channel(self.current.config);
        let listener = TlsListener {
            tcp,
            config: receiver,
            handshakes: JoinSet::new(),
        };
        let reloader = Reloader {
            files: self.files,
            chain: self.current.chain,
            config: sender,
            metrics,
            last_error: None,
        };
        (listener, reloader)
    }
}

struct Reloader {
    files: CertificateFiles,
    chain: Vec<CertificateDer<'static>>,
    config: watch::Sender<Arc<ServerConfig>>,
    metrics: Arc<AgentMetrics>,
    last_error: Option<String>,
}

impl Reloader {
    async fn run(mut self) {
        let mut interval = tokio::time::interval(RELOAD_INTERVAL);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = self.config.closed() => return,
                _ = interval.tick() => {}
            }
            self.check().await;
        }
    }

    /// Read the files one time. The metric counts each failure, but the log gets
    /// one entry for each different error.
    async fn check(&mut self) {
        match self.files.load().await {
            Ok(loaded) => {
                self.last_error = None;
                if loaded.chain != self.chain {
                    self.chain = loaded.chain;
                    self.config.send_replace(loaded.config);
                    tracing::info!(
                        certificate = %self.files.cert.display(),
                        "loaded a renewed TLS certificate"
                    );
                }
            }
            Err(error) => {
                self.metrics.tls_certificate_reload_failed();
                if self.last_error.as_ref() != Some(&error) {
                    tracing::warn!(
                        %error,
                        "could not reload the TLS certificate; the current certificate stays in use"
                    );
                    self.last_error = Some(error);
                }
            }
        }
    }
}

type Connection = (TlsStream<TcpStream>, SocketAddr);

/// A listener that gives `axum::serve` only connections with a completed TLS
/// handshake.
pub struct TlsListener {
    tcp: TcpListener,
    config: watch::Receiver<Arc<ServerConfig>>,
    handshakes: JoinSet<Option<Connection>>,
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    /// `axum::serve` accepts one connection at a time, so each handshake runs in
    /// its own task. If not, one silent client would block all other clients.
    async fn accept(&mut self) -> Connection {
        loop {
            tokio::select! {
                (stream, peer) = axum::serve::Listener::accept(&mut self.tcp) => {
                    let acceptor = TlsAcceptor::from(self.config.borrow().clone());
                    self.handshakes.spawn(handshake(acceptor, stream, peer));
                }
                // Match only `Some` here. A pattern that also rejects a failed
                // handshake would stop this branch until the next connection.
                Some(result) = self.handshakes.join_next() => {
                    if let Ok(Some(connection)) = result {
                        return connection;
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

/// TCP probes and port scanners cause failures here, so the log level is debug.
async fn handshake(
    acceptor: TlsAcceptor,
    stream: TcpStream,
    peer: SocketAddr,
) -> Option<Connection> {
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(stream)) => Some((stream, peer)),
        Ok(Err(error)) => {
            tracing::debug!(%peer, %error, "TLS handshake failed");
            None
        }
        Err(_) => {
            tracing::debug!(%peer, "TLS handshake timed out");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::{Router, routing::get};
    use tokio::sync::mpsc;

    /// A directory with a certificate and a key, removed at the end of the test.
    struct TestFiles(PathBuf);

    impl TestFiles {
        fn new() -> Self {
            let directory = std::env::temp_dir().join(format!("sre-tls-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&directory).unwrap();
            Self(directory)
        }

        fn files(&self) -> CertificateFiles {
            CertificateFiles {
                cert: self.0.join("tls.crt"),
                key: self.0.join("tls.key"),
            }
        }

        fn write(&self, cert: &str, key: &str) {
            std::fs::write(self.files().cert, cert).unwrap();
            std::fs::write(self.files().key, key).unwrap();
        }

        async fn load_error(&self) -> String {
            self.files().load().await.err().expect("load must fail")
        }
    }

    impl Drop for TestFiles {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A new self-signed certificate and its key, as PEM.
    fn certificate() -> (String, String) {
        let names = vec!["127.0.0.1".to_string(), "::1".to_string()];
        let pair = rcgen::generate_simple_self_signed(names).unwrap();
        (pair.cert.pem(), pair.signing_key.serialize_pem())
    }

    struct Server {
        files: TestFiles,
        cert: String,
        port: u16,
        reloader: Reloader,
        metrics: Arc<AgentMetrics>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Serve `app` with a new certificate. The reload task does not run: a test
    /// calls `reloader.check()`.
    async fn serve(listen: &str, app: Router) -> Server {
        let files = TestFiles::new();
        let (cert, key) = certificate();
        files.write(&cert, &key);
        let tls = Tls {
            current: files.files().load().await.unwrap(),
            files: files.files(),
        };
        let tcp = crate::listen::bind(SocketAddr::new(listen.parse().unwrap(), 0))
            .await
            .unwrap();
        let port = tcp.local_addr().unwrap().port();
        let metrics = Arc::new(AgentMetrics::new());
        let (listener, reloader) = tls.split(tcp, metrics.clone());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Server {
            files,
            cert,
            port,
            reloader,
            metrics,
            task,
        }
    }

    fn hello() -> Router {
        Router::new().route("/", get(|| async { "ok" }))
    }

    impl Server {
        fn url(&self, scheme: &str, host: &str) -> String {
            let address = SocketAddr::new(host.parse().unwrap(), self.port);
            format!("{scheme}://{address}/")
        }

        /// Whether a new client that trusts only `cert` gets a response.
        async fn accepts(&self, cert: &str) -> bool {
            let url = self.url("https", "127.0.0.1");
            let response = trusting(cert).build().unwrap().get(url).send().await;
            response.is_ok_and(|response| response.status().is_success())
        }

        fn has_reload_errors(&self, count: u64) -> bool {
            self.metrics.render().contains(&format!(
                "\nsre_agent_tls_certificate_reload_errors_total {count}\n"
            ))
        }
    }

    fn trusting(cert: &str) -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .tls_certs_only([reqwest::Certificate::from_pem(cert.as_bytes()).unwrap()])
    }

    #[tokio::test]
    async fn https_works_on_each_address_family() {
        let has_ipv6 = std::net::TcpListener::bind("[::1]:0").is_ok();
        if !has_ipv6 {
            eprintln!("this host has no ::1 address; the IPv6 client checks do not run");
        }
        for (listen, client) in [
            ("127.0.0.1", "127.0.0.1"),
            ("::", "127.0.0.1"),
            ("::", "::1"),
            ("::1", "::1"),
        ] {
            if client == "::1" && !has_ipv6 {
                continue;
            }
            let server = serve(listen, hello()).await;
            let response = trusting(&server.cert)
                .build()
                .unwrap()
                .get(server.url("https", client))
                .send()
                .await
                .unwrap();
            assert!(response.status().is_success(), "{listen} {client}");
            // The client also offers HTTP/2.
            assert_eq!(response.version(), reqwest::Version::HTTP_11);
        }
    }

    #[tokio::test]
    async fn tls_1_2_and_tls_1_3_clients_connect_but_plain_http_fails() {
        let server = serve("127.0.0.1", hello()).await;
        for version in [
            reqwest::tls::Version::TLS_1_2,
            reqwest::tls::Version::TLS_1_3,
        ] {
            let client = trusting(&server.cert)
                .tls_version_min(version)
                .tls_version_max(version)
                .build()
                .unwrap();
            let response = client.get(server.url("https", "127.0.0.1")).send().await;
            assert!(response.unwrap().status().is_success(), "{version:?}");
        }
        let client = trusting(&server.cert).build().unwrap();
        let plain = client.get(server.url("http", "127.0.0.1")).send().await;
        assert!(plain.is_err());
    }

    #[tokio::test]
    async fn a_silent_client_does_not_block_other_clients() {
        let server = serve("127.0.0.1", hello()).await;
        let _silent = TcpStream::connect(("127.0.0.1", server.port))
            .await
            .unwrap();
        assert!(server.accepts(&server.cert).await);
    }

    #[tokio::test]
    async fn a_stream_arrives_in_parts_and_stops_when_the_client_disconnects() {
        // The body waits for `parts`, and closes the channel when it is dropped.
        let (parts, receiver) = mpsc::channel::<&'static str>(1);
        let receiver = Arc::new(tokio::sync::Mutex::new(Some(receiver)));
        let app = Router::new().route(
            "/",
            get(move || async move {
                let receiver = receiver.lock().await.take().unwrap();
                Body::from_stream(futures_util::StreamExt::map(
                    tokio_stream::wrappers::ReceiverStream::new(receiver),
                    Ok::<_, io::Error>,
                ))
            }),
        );
        let server = serve("127.0.0.1", app).await;
        let client = trusting(&server.cert).build().unwrap();
        let mut response = client
            .get(server.url("https", "127.0.0.1"))
            .send()
            .await
            .unwrap();
        for part in ["one", "two"] {
            parts.send(part).await.unwrap();
            assert_eq!(response.chunk().await.unwrap().unwrap(), part);
        }
        drop(response);
        tokio::time::timeout(Duration::from_secs(5), parts.closed())
            .await
            .expect("the server must drop the body");
    }

    #[tokio::test]
    async fn a_renewed_certificate_replaces_the_old_one() {
        let mut server = serve("127.0.0.1", hello()).await;
        let old = server.cert.clone();
        server.reloader.check().await;
        assert!(server.accepts(&old).await);

        let (new, key) = certificate();
        server.files.write(&new, &key);
        server.reloader.check().await;
        assert!(server.accepts(&new).await);
        assert!(!server.accepts(&old).await);
        assert!(server.has_reload_errors(0));
    }

    #[tokio::test]
    async fn invalid_renewals_keep_the_certificate_until_the_files_are_correct() {
        let mut server = serve("127.0.0.1", hello()).await;
        let current = server.cert.clone();
        let (new, key) = certificate();

        server.files.write(&new, "not a key");
        server.reloader.check().await;
        assert!(server.accepts(&current).await);

        // The state between the two writes of a renewal.
        server.files.write(&new, &certificate().1);
        server.reloader.check().await;
        assert!(server.accepts(&current).await);

        std::fs::remove_file(server.files.files().cert).unwrap();
        server.reloader.check().await;
        assert!(server.accepts(&current).await);
        assert!(server.has_reload_errors(3));

        server.files.write(&new, &key);
        server.reloader.check().await;
        assert!(server.accepts(&new).await);
        assert!(server.has_reload_errors(3));
    }

    #[tokio::test]
    async fn the_reload_task_stops_with_the_listener() {
        let files = TestFiles::new();
        let (cert, key) = certificate();
        files.write(&cert, &key);
        let tls = Tls {
            current: files.files().load().await.unwrap(),
            files: files.files(),
        };
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (listener, reloader) = tls.split(tcp, Arc::new(AgentMetrics::new()));
        let task = tokio::spawn(reloader.run());
        drop(listener);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the task must stop")
            .unwrap();
    }

    #[tokio::test]
    async fn load_errors_name_the_file_and_the_problem() {
        let files = TestFiles::new();
        let (cert, key) = certificate();
        let encrypted = key.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
        for (cert, key, expected) in [
            ("", key.as_str(), "tls.crt contains no PEM certificate"),
            // The two variables are exchanged.
            (&key, &cert, "tls.crt contains no PEM certificate"),
            ("-----BEGIN X\n", &key, "tls.crt is not valid PEM"),
            (&cert, "", "tls.key contains no unencrypted PEM private key"),
            (
                &cert,
                &encrypted,
                "tls.key contains no unencrypted PEM private key",
            ),
            (&cert, &certificate().1, "tls.key cannot be used together: "),
        ] {
            files.write(cert, key);
            let error = files.load_error().await;
            assert!(error.contains(expected), "{expected}: {error}");
        }

        std::fs::remove_file(files.files().key).unwrap();
        let error = files.load_error().await;
        assert!(
            error.starts_with("cannot read SRE_AGENT_TLS_KEY_FILE at "),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_key_error_does_not_contain_bytes_of_the_file() {
        let files = TestFiles::new();
        files.write(&certificate().0, "-----BEGIN SECRET\n");
        let error = files.load_error().await;
        assert_eq!(
            error,
            format!(
                "SRE_AGENT_TLS_KEY_FILE at {} is not valid PEM",
                files.files().key.display()
            )
        );
    }
}
