//! `aqi-pwa` server binary entrypoint.

use std::process::ExitCode;
use std::sync::Arc;

use tokio::sync::watch;

use aqi_pwa::aqicn::AqicnClient;
use aqi_pwa::config::{AppConfig, ConfigError, ListenAddr};
use aqi_pwa::domain::{AlertPolicy, Clock, SystemClock};
use aqi_pwa::http::{HttpAppState, build_router};
use aqi_pwa::poller::{Poller, PollerConfig};
use aqi_pwa::push::WebPushSender;
use aqi_pwa::server::{ServerError, ShutdownSignals, wait_for_shutdown};
use aqi_pwa::store::{StateManager, VapidStore};

#[tokio::main]
async fn main() -> ExitCode {
    let config = match AppConfig::parse_from_iter(std::env::args_os()) {
        Ok(cfg) => cfg,
        Err(ConfigError::CliParse(err)) => {
            let _ = err.print();
            return ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2));
        }
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    tracing_subscriber::fmt().with_target(false).init();

    match run(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(config: AppConfig) -> Result<(), String> {
    let vapid_key = VapidStore::load_or_generate_async(config.data_dir.clone())
        .await
        .map_err(|err| err.to_string())?;
    let vapid_public_key = vapid_key.public_key_b64().to_owned();

    let state = Arc::new(
        StateManager::load_or_init(config.data_dir.clone(), config.min_alert_tier)
            .await
            .map_err(|err| err.to_string())?,
    );

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let provider = Arc::new(
        AqicnClient::new(
            config.aqicn_token.clone(),
            config.location.clone(),
            Arc::clone(&clock),
        )
        .map_err(|err| err.to_string())?,
    );
    let push_sender = Arc::new(
        WebPushSender::new(vapid_key, config.vapid_subject.clone(), config.poll_interval)
            .map_err(|err| err.to_string())?,
    );

    let poller = Poller::new(
        provider,
        push_sender.clone(),
        Arc::clone(&clock),
        Arc::clone(&state),
        PollerConfig {
            policy: AlertPolicy {
                min_alert_tier: config.min_alert_tier,
                hysteresis: config.hysteresis,
                quiet_hours: config.quiet_hours,
                tz: config.tz,
            },
            poll_interval: config.poll_interval,
            public_url: config.public_url.clone(),
            configured_location_name: config.location_name.clone(),
        },
    )
    .await;

    let router = build_router(HttpAppState {
        poller: poller.clone(),
        state,
        push_sender,
        clock,
        vapid_public_key,
        public_url: config.public_url,
    });

    match config.listen {
        ListenAddr::Tcp(addr) => {
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|source| ServerError::TcpBind { addr, source }.to_string())?;
            tracing::info!(%addr, "listening on TCP");
            serve_with_poller(listener, router, poller).await
        }
        ListenAddr::Unix { path, mode } => serve_unix(path, mode, router, poller).await,
    }
}

#[cfg(unix)]
async fn serve_unix(
    path: std::path::PathBuf,
    mode: u32,
    router: axum::Router,
    poller: Poller,
) -> Result<(), String> {
    let (listener, _socket_guard) = aqi_pwa::server::bind_unix_socket(&path, mode)
        .await
        .map_err(|err| err.to_string())?;
    tracing::info!(
        path = %path.display(),
        mode = format_args!("{mode:04o}"),
        "listening on Unix socket"
    );
    serve_with_poller(listener, router, poller).await
}

#[cfg(not(unix))]
async fn serve_unix(
    _path: std::path::PathBuf,
    _mode: u32,
    _router: axum::Router,
    _poller: Poller,
) -> Result<(), String> {
    Err(ServerError::UnsupportedPlatform.to_string())
}

async fn serve_with_poller<L>(
    listener: L,
    router: axum::Router,
    poller: Poller,
) -> Result<(), String>
where
    L: axum::serve::Listener,
    L::Addr: std::fmt::Debug,
{
    let signals = ShutdownSignals::install()
        .map_err(|err| format!("failed to install shutdown signal handlers: {err}"))?;

    let (shutdown_tx, poller_shutdown_rx) = watch::channel(false);
    let mut server_shutdown_rx = shutdown_tx.subscribe();

    let poller_handle = tokio::spawn(async move {
        poller.run_loop(poller_shutdown_rx).await;
    });

    let signal_tx = shutdown_tx.clone();
    let signal_handle = tokio::spawn(async move {
        signals.wait().await;
        tracing::info!("shutdown signal received");
        let _ = signal_tx.send(true);
    });

    let serve_result = axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            wait_for_shutdown(&mut server_shutdown_rx).await;
        })
        .await
        .map_err(|err| format!("HTTP server error: {err}"));

    let _ = shutdown_tx.send(true);
    signal_handle.abort();
    let _ = poller_handle.await;

    serve_result
}
