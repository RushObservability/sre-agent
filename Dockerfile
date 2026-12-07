# Match or exceed the Rust version in rust-toolchain.toml.
FROM rust:1.100-slim@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS builder

RUN apt-get update && apt-get install -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY contracts ./contracts

RUN cargo build --locked --release --bin sre-agent

# Minimal glibc runtime with CA certificates, without a shell or package manager.
# Pin the multi-architecture index; Dependabot tracks updates to the latest tag.
FROM cgr.dev/chainguard/glibc-dynamic:latest@sha256:92f18a7d6956f570a5ebe603c65a7d44ed936f25bed1e392456fbeb74a5ab53a

COPY --from=builder /app/target/release/sre-agent /usr/local/bin/sre-agent

USER 65532:65532

EXPOSE 8081

CMD ["sre-agent"]
