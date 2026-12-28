//! The Kubernetes tools need a `rustls` crypto provider. If the dependency
//! features enable two providers, `rustls` selects none and the client panics.
//!
//! This test has its own file, thus its own process: no other test can install
//! a provider first and hide the defect.

#[tokio::test]
async fn an_https_kubernetes_client_can_be_created() {
    let config = kube::Config::new("https://127.0.0.1:1".parse().unwrap());
    kube::Client::try_from(config).unwrap();
}
