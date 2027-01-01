use hdns::{AppState, config::Config, security::Crypto};
use sqlx::postgres::PgPoolOptions;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "hdns=info,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();
    if std::env::args().any(|argument| argument == "--healthcheck") {
        let port = std::env::var("HDNS_PORT").unwrap_or_else(|_| "8080".into());
        reqwest::Client::new()
            .get(format!("http://127.0.0.1:{port}/api/v1/health"))
            .timeout(Duration::from_secs(4))
            .send()
            .await?
            .error_for_status()?;
        return Ok(());
    }
    let config = Arc::new(Config::from_env()?);
    let db = PgPoolOptions::new()
        .max_connections(15)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await
        .map_err(
            |_| "Cannot connect to PostgreSQL; check database availability and configuration",
        )?;
    sqlx::migrate!("./migrations").run(&db).await?;
    let has_integrations: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM integrations)")
        .fetch_one(&db)
        .await?;
    if has_integrations && !config.encryption_key_file.exists() {
        return Err("Encryption key is missing for an existing installation; restore the original key before starting HDNS".into());
    }
    let crypto = Arc::new(Crypto::load_or_create(&config.encryption_key_file)?);
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("HDNS/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let state = AppState {
        db,
        crypto,
        http,
        config: config.clone(),
    };
    let worker = tokio::spawn(hdns::integrations::background_sync(state.clone()));
    let address = SocketAddr::new(config.host, config.port);
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!(%address, "HDNS API ready");
    axum::serve(
        listener,
        hdns::router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown())
    .await?;
    worker.abort();
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("signal handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
