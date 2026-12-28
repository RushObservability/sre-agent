//! The listen address of the agent.
//!
//! The default is loopback, so a process outside a container is not reachable
//! from the network until an operator selects an address. Addresses are never
//! resolved through DNS: the socket that opens is the one that was configured.
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::net::{TcpListener, TcpSocket};

pub const DEFAULT_LISTEN_ADDR: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
pub const DEFAULT_PORT: u16 = 8081;

/// Same value as `TcpListener::bind`, so `::` queues connections like any
/// other address.
const LISTEN_BACKLOG: u32 = 128;

/// The listen address from `SRE_AGENT_LISTEN_ADDR` and `SRE_AGENT_PORT`.
pub fn address_from_env() -> Result<SocketAddr, String> {
    let address = env_value("SRE_AGENT_LISTEN_ADDR")?;
    let port = env_value("SRE_AGENT_PORT")?;
    Ok(SocketAddr::new(
        parse_listen_addr(address.as_deref())?,
        parse_port(port.as_deref())?,
    ))
}

/// Read a variable, and report a value that is not UTF-8 instead of ignoring it.
/// A blank value is the same as no value.
pub(crate) fn env_value(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value.trim().to_string()).filter(|value| !value.is_empty())),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} must contain valid UTF-8")),
    }
}

/// `localhost` always means `127.0.0.1`. An IPv4-mapped address becomes the
/// IPv4 address that it contains.
fn parse_listen_addr(raw: Option<&str>) -> Result<IpAddr, String> {
    match raw {
        None => Ok(DEFAULT_LISTEN_ADDR),
        Some(raw) if raw.eq_ignore_ascii_case("localhost") => Ok(DEFAULT_LISTEN_ADDR),
        Some(raw) => raw
            .parse::<IpAddr>()
            .map(|ip| ip.to_canonical())
            .map_err(|_| {
                format!(
                    "SRE_AGENT_LISTEN_ADDR must be one IP address without a port, or localhost \
                     (examples: 127.0.0.1, ::1, 0.0.0.0, ::), got {raw:?}"
                )
            }),
    }
}

fn parse_port(raw: Option<&str>) -> Result<u16, String> {
    match raw {
        None => Ok(DEFAULT_PORT),
        // Kubernetes injects `<SERVICE>_PORT=tcp://ip:port` into every pod in
        // the namespace, so a Service named `sre-agent` collides with this
        // variable. The operator did not set the value, and its port is the
        // Service port, not the port of this process.
        Some(raw) if raw.starts_with("tcp://") => {
            tracing::warn!(
                value = raw,
                port = DEFAULT_PORT,
                "ignoring the SRE_AGENT_PORT value that Kubernetes sets for a Service named \
                 \"sre-agent\"; to select a port, set SRE_AGENT_PORT in the pod spec"
            );
            Ok(DEFAULT_PORT)
        }
        Some(raw) => raw.parse().map_err(|_| {
            format!("SRE_AGENT_PORT must be a port number from 0 to 65535, got {raw:?}")
        }),
    }
}

/// Open a listener on exactly one address.
///
/// `::` accepts IPv6 and IPv4 clients on every system. If the host has no IPv6
/// support, `::` becomes `0.0.0.0`: this is the IPv4 part of the same request,
/// so it exposes nothing that the operator did not select.
pub async fn bind(address: SocketAddr) -> anyhow::Result<TcpListener> {
    let result = if is_ipv6_wildcard(address) {
        bind_dual_stack(address)
    } else {
        TcpListener::bind(address).await
    };
    let error = match result {
        Ok(listener) => return Ok(listener),
        Err(error) => error,
    };
    let Some(fallback) = ipv4_fallback(address, &error) else {
        return Err(anyhow::Error::new(error).context(format!("could not listen on {address}")));
    };
    tracing::warn!(
        %address,
        %fallback,
        "this host does not support IPv6; listening on IPv4 only"
    );
    TcpListener::bind(fallback).await.map_err(|error| {
        anyhow::Error::new(error).context(format!("could not listen on {fallback}"))
    })
}

fn is_ipv6_wildcard(address: SocketAddr) -> bool {
    address.is_ipv6() && address.ip().is_unspecified()
}

/// `TcpListener::bind` leaves `IPV6_V6ONLY` at the system default, which can
/// refuse IPv4 clients (for example `net.ipv6.bindv6only=1`).
fn bind_dual_stack(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = TcpSocket::new_v6()?;
    socket2::SockRef::from(&socket).set_only_v6(false)?;
    // As in `TcpListener::bind`: on Unix this permits a fast restart. On
    // Windows it would permit another process to take the port.
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    socket.bind(address)?;
    socket.listen(LISTEN_BACKLOG)
}

fn ipv4_fallback(address: SocketAddr, error: &io::Error) -> Option<SocketAddr> {
    // `ErrorKind` has no stable value for this error.
    (is_ipv6_wildcard(address) && error.raw_os_error() == Some(libc::EAFNOSUPPORT))
        .then(|| SocketAddr::from((Ipv4Addr::UNSPECIFIED, address.port())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};

    #[test]
    fn the_default_is_ipv4_loopback_on_port_8081() {
        assert_eq!(parse_listen_addr(None).unwrap().to_string(), "127.0.0.1");
        assert_eq!(parse_port(None).unwrap(), 8081);
    }

    #[test]
    fn listen_addr_accepts_one_ip_address_or_localhost() {
        for (raw, expected) in [
            ("127.0.0.1", "127.0.0.1"),
            ("10.0.0.5", "10.0.0.5"),
            ("0.0.0.0", "0.0.0.0"),
            ("::", "::"),
            ("::1", "::1"),
            ("2001:db8::5", "2001:db8::5"),
            ("localhost", "127.0.0.1"),
            ("LocalHost", "127.0.0.1"),
            ("::ffff:10.0.0.5", "10.0.0.5"),
        ] {
            let ip = parse_listen_addr(Some(raw)).unwrap();
            assert_eq!(ip.to_string(), expected, "{raw}");
        }
    }

    #[test]
    fn listen_addr_rejects_everything_else() {
        for raw in [
            "agent.example.com",
            "127.0.0.1,::1",
            "127.0.0.1:8081",
            "[::]",
            "[::]:8081",
            "10.0.0.0/8",
            "*",
        ] {
            let error = parse_listen_addr(Some(raw)).unwrap_err();
            assert!(error.starts_with("SRE_AGENT_LISTEN_ADDR "), "{error}");
            assert!(error.contains(raw), "{error}");
        }
    }

    #[test]
    fn invalid_ports_are_errors() {
        for raw in ["abc", "-1", "65536", "80 80", "8081/tcp", "http://[::1]:80"] {
            let error = parse_port(Some(raw)).unwrap_err();
            assert!(error.starts_with("SRE_AGENT_PORT "), "{error}");
            assert!(error.contains(raw), "{error}");
        }
        assert_eq!(parse_port(Some("0")).unwrap(), 0);
        assert_eq!(parse_port(Some("65535")).unwrap(), 65535);
    }

    #[test]
    fn kubernetes_service_link_uses_the_default_port_not_the_service_port() {
        for raw in ["tcp://10.96.0.12:80", "tcp://[fd00::12]:80"] {
            assert_eq!(parse_port(Some(raw)).unwrap(), DEFAULT_PORT, "{raw}");
        }
    }

    #[test]
    fn only_the_ipv6_wildcard_without_ipv6_support_falls_back() {
        let unsupported = io::Error::from_raw_os_error(libc::EAFNOSUPPORT);
        let in_use = io::Error::from_raw_os_error(libc::EADDRINUSE);
        let address = |raw: &str| raw.parse::<SocketAddr>().unwrap();
        assert_eq!(
            ipv4_fallback(address("[::]:8081"), &unsupported),
            Some(address("0.0.0.0:8081"))
        );
        assert_eq!(ipv4_fallback(address("[::]:8081"), &in_use), None);
        for raw in ["[::1]:8081", "[2001:db8::5]:8081", "0.0.0.0:8081"] {
            assert_eq!(ipv4_fallback(address(raw), &unsupported), None, "{raw}");
        }
    }

    /// Listen on `listen`, and report if a client that connects to `client`
    /// gets a response.
    async fn serves(listen: &str, client: &str) -> bool {
        let listener = bind(SocketAddr::new(listen.parse().unwrap(), 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = Router::new().route("/", get(|| async { "ok" }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let url = format!("http://{}/", SocketAddr::new(client.parse().unwrap(), port));
        let response = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap()
            .get(url)
            .send()
            .await;
        server.abort();
        response.is_ok_and(|response| response.status().is_success())
    }

    fn host_has_ipv6_loopback() -> bool {
        let available = std::net::TcpListener::bind("[::1]:0").is_ok();
        if !available {
            eprintln!("this host has no ::1 address; the IPv6 client checks do not run");
        }
        available
    }

    #[tokio::test]
    async fn ipv4_address_serves_ipv4_clients_only() {
        assert!(serves("127.0.0.1", "127.0.0.1").await);
        assert!(!serves("127.0.0.1", "::1").await);
    }

    #[tokio::test]
    async fn ipv6_address_serves_ipv6_clients_only() {
        if host_has_ipv6_loopback() {
            assert!(serves("::1", "::1").await);
            assert!(!serves("::1", "127.0.0.1").await);
        }
    }

    #[tokio::test]
    async fn ipv6_wildcard_serves_both_families() {
        assert!(serves("::", "127.0.0.1").await);
        if host_has_ipv6_loopback() {
            assert!(serves("::", "::1").await);
        }
    }

    #[tokio::test]
    async fn bind_errors_name_the_address() {
        for listen in ["127.0.0.1:0", "[::]:0"] {
            let first = bind(listen.parse().unwrap()).await.unwrap();
            let address = first.local_addr().unwrap();
            let error = bind(address).await.unwrap_err();
            assert!(format!("{error:#}").contains(&address.to_string()));
        }
    }
}
