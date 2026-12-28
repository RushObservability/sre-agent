use std::sync::Arc;
use tracing_subscriber::EnvFilter;

use sre_agent::AppState;
use sre_agent::metrics::AgentMetrics;
use sre_agent::query_api::QueryApiClient;
use sre_agent::state::InvestigationAdmission;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("sre_agent=debug,tower_http=debug")),
        )
        .init();

    let internal_auth_token = std::env::var("SRE_AGENT_INTERNAL_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!(
            "SRE_AGENT_INTERNAL_TOKEN must be set; refusing to expose the SRE agent without internal authentication"
        ))?;
    let metrics_auth_token = std::env::var("SRE_AGENT_METRICS_TOKEN")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    anyhow::ensure!(
        metrics_auth_token.as_deref().map(str::trim) != Some(internal_auth_token.trim()),
        "SRE_AGENT_METRICS_TOKEN must differ from SRE_AGENT_INTERNAL_TOKEN"
    );
    let query_api_url = std::env::var("QUERY_API_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "QUERY_API_URL must be set; the SRE agent does not connect to ClickHouse directly"
            )
        })?;
    let listen_address = sre_agent::listen::address_from_env()
        .map_err(|error| anyhow::anyhow!("invalid listen configuration: {error}"))?;
    let tls = sre_agent::tls::from_env()
        .await
        .map_err(|error| anyhow::anyhow!("invalid TLS configuration: {error}"))?;
    let metrics = Arc::new(AgentMetrics::new());
    let query_api = Arc::new(
        QueryApiClient::new(&query_api_url, internal_auth_token.clone())?
            .with_metrics(metrics.clone()),
    );
    query_api.ready("default").await?;
    tracing::info!(query_api = %query_api.base_url(), "sre-agent data plane connected");

    sre_agent::process_metrics::sample(&metrics);
    sre_agent::process_metrics::spawn(metrics.clone());
    let state = AppState {
        query_api,
        internal_auth_token,
        metrics_auth_token,
        caches: Arc::new(Default::default()),
        admission: Arc::new(InvestigationAdmission::from_env(metrics.clone())),
        metrics: metrics.clone(),
    };

    let app = sre_agent::http::router(state);

    let listener = sre_agent::listen::bind(listen_address).await?;
    tracing::info!(
        tls = tls.is_some(),
        "sre-agent listening on {}",
        listener.local_addr()?
    );
    match tls {
        Some(tls) => axum::serve(tls.listener(listener, metrics), app).await?,
        None => axum::serve(listener, app).await?,
    }

    Ok(())
}
