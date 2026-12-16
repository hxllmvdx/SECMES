use std::{env, path::PathBuf, time::Duration};
use tokio::net::TcpListener;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint};
use tonic_health::pb::{
    HealthCheckRequest, health_check_response::ServingStatus, health_client::HealthClient,
};

async fn check(addr: &str) -> anyhow::Result<()> {
    let ca = tokio::fs::read(PathBuf::from(env::var("TLS_DIR")?).join("ca.pem")).await?;
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca))
        .domain_name("localhost");
    let channel = Endpoint::from_shared(format!("https://{addr}"))?
        .tls_config(tls)?
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(3))
        .connect()
        .await?;
    let status = HealthClient::new(channel)
        .check(HealthCheckRequest::default())
        .await?
        .into_inner()
        .status();
    println!("{addr} · {}", status.as_str_name());
    anyhow::ensure!(status == ServingStatus::Serving, "server unavailable");
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_target(false).init();
    let addr = env::var("GRPC_ADDR").unwrap_or_else(|_| "127.0.0.1:50051".into());
    if env::args().nth(1).as_deref() == Some("health") {
        return check(&addr).await;
    }
    let listener = TcpListener::bind(&addr).await?;
    server::serve(listener, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}
