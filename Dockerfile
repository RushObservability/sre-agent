# Match or exceed the Rust version in rust-toolchain.toml.
FROM rust:1.100-slim@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS builder

RUN apt-get update && apt-get install -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY contracts ./contracts

RUN cargo build --locked --release --bin sre-agent

# Minimal glibc runtime with CA certificates, without a shell or package manager.
# Pin the multi-architecture index; Dependabot tracks updates to the latest tag.
FROM cgr.dev/chainguard/glibc-dynamic:latest@sha256:b5a44dcc898ff8303843118ace1c0ff7be53b260915e3fae8a38112528de4c22

COPY --from=builder /app/target/release/sre-agent /usr/local/bin/sre-agent

USER 65532:65532

# The program listens on loopback by default, which published ports and
# Kubernetes probes cannot reach. `::` accepts IPv6 and IPv4 clients; the
# container network and the published ports control the exposure.
ENV SRE_AGENT_LISTEN_ADDR=::
EXPOSE 8081

CMD ["sre-agent"]
