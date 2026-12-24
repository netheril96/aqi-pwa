//! Decoupled integration tests for the real `aqi-pwa` binary, Unix/TCP servers, and restart persistence.

use std::collections::VecDeque;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::rand_core::OsRng;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use url::Url;

use aqi_pwa::aqicn::AqicnClient;
use aqi_pwa::config::{
    AqicnLocation, AqicnToken, Hysteresis, LocationName, MinAlertTier, PollInterval, PublicUrl,
    QuietSchedule,
};
use aqi_pwa::domain::{AlertPolicy, AlertTier, Clock, SystemClock};
use aqi_pwa::http::{HttpAppState, build_router};
use aqi_pwa::poller::{Poller, PollerConfig};
use aqi_pwa::push::{
    DeclarativePushPayload, PushOutcome, PushSender, PushSubscription, PushUrgency,
};
use aqi_pwa::server::wait_for_shutdown;
use aqi_pwa::store::{StateManager, VapidStore};

const BIN_PATH: &str = env!("CARGO_BIN_EXE_aqi-pwa");

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn spawn(cmd: &mut Command) -> Self {
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn aqi-pwa binary");
        Self { child: Some(child) }
    }

    #[cfg(unix)]
    fn terminate_and_wait(&mut self, timeout: Duration) -> ExitStatus {
        let mut child = self.child.take().expect("child already waited");
        let pid = child.id().to_string();
        let kill_status = Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .expect("run kill -TERM");
        assert!(kill_status.success(), "kill -TERM failed");

        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for child process {pid} to exit after SIGTERM"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

async fn http_get_tcp(addr: std::net::SocketAddr, path: &str) -> (u16, String, String) {
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect tcp");
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");
    parse_raw_http_response(&raw)
}

#[cfg(unix)]
async fn http_get_unix(sock_path: &Path, path: &str) -> Result<(u16, String, String), std::io::Error> {
    let mut stream = tokio::net::UnixStream::connect(sock_path).await?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    Ok(parse_raw_http_response(&raw))
}

fn parse_raw_http_response(raw: &[u8]) -> (u16, String, String) {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .expect("HTTP response header/body separator");
    let status_code = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("valid HTTP status line");
    (status_code, head.to_owned(), body.to_owned())
}

#[test]
fn cli_fail_fast_exits_nonzero_on_invalid_flags_and_readonly_data_dir() {
    // --help exits 0.
    let help = Command::new(BIN_PATH)
        .arg("--help")
        .output()
        .expect("run --help");
    assert!(help.status.success());

    // Missing required flags -> non-zero.
    let missing = Command::new(BIN_PATH).output().expect("run missing");
    assert!(!missing.status.success());

    // --quiet-hours without --tz -> non-zero.
    let no_tz = Command::new(BIN_PATH)
        .args([
            "--aqicn-token",
            "tok",
            "--location",
            "@1451",
            "--public-url",
            "https://aqi.example.com",
            "--quiet-hours",
            "22:30-07:00",
        ])
        .output()
        .expect("run no_tz");
    assert!(!no_tz.status.success());
    assert!(String::from_utf8_lossy(&no_tz.stderr).contains("--tz"));

    // --unix-socket-mode with TCP -> non-zero.
    let mode_tcp = Command::new(BIN_PATH)
        .args([
            "--aqicn-token",
            "tok",
            "--location",
            "@1451",
            "--public-url",
            "https://aqi.example.com",
            "--listen",
            "127.0.0.1:8080",
            "--unix-socket-mode",
            "0660",
        ])
        .output()
        .expect("run mode_tcp");
    assert!(!mode_tcp.status.success());

    // Invalid --location -> non-zero.
    let bad_loc = Command::new(BIN_PATH)
        .args([
            "--aqicn-token",
            "tok",
            "--location",
            "beijing/../etc",
            "--public-url",
            "https://aqi.example.com",
        ])
        .output()
        .expect("run bad_loc");
    assert!(!bad_loc.status.success());

    // Combined quiet-hours covering full 24h day -> non-zero.
    let full_day = Command::new(BIN_PATH)
        .args([
            "--aqicn-token",
            "tok",
            "--location",
            "@1451",
            "--public-url",
            "https://aqi.example.com",
            "--quiet-hours=00:00-12:00",
            "--quiet-hours=12:00-00:00",
            "--tz",
            "UTC",
        ])
        .output()
        .expect("run full_day");
    assert!(!full_day.status.success());

    // Read-only --data-dir with pre-existing vapid.json and state.json -> non-zero.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path();
        let _vapid = VapidStore::load_or_generate(dir).expect("init vapid");
        std::fs::write(
            dir.join("state.json"),
            br#"{"schema_version":1,"last_notified_level":{"kind":"below_threshold"},"subscriptions":[]}"#,
        )
        .expect("write state");

        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).expect("chmod 0555");
        let ro_out = Command::new(BIN_PATH)
            .args([
                "--aqicn-token",
                "tok",
                "--location",
                "@1451",
                "--public-url",
                "https://aqi.example.com",
                "--data-dir",
                dir.to_str().expect("utf8 path"),
                "--listen",
                "127.0.0.1:0",
            ])
            .output()
            .expect("run readonly");
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        assert!(!ro_out.status.success(), "read-only data-dir must fail fast");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn binary_serves_http_on_tcp_and_exits_cleanly_on_sigterm() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("tcp data dir");

    // Pick an ephemeral free TCP port on loopback.
    let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind probe");
    let addr = probe_listener.local_addr().expect("addr");
    drop(probe_listener);

    let mut cmd = Command::new(BIN_PATH);
    cmd.args([
        "--aqicn-token",
        "test-token-tcp",
        "--location",
        "@1451",
        "--location-name",
        "测试之家",
        "--quiet-hours=22:30-07:00,12:30-14:00",
        "--tz",
        "Asia/Shanghai",
        "--public-url",
        "https://aqi.example.com/",
        "--data-dir",
        data_dir.to_str().expect("utf8"),
        "--listen",
        &addr.to_string(),
    ]);
    let mut guard = ChildGuard::spawn(&mut cmd);

    // Wait for TCP listener readiness with bounded timeout.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "TCP server failed to become ready");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let (status_idx, head_idx, body_idx) = http_get_tcp(addr, "/").await;
    assert_eq!(status_idx, 200);
    assert!(head_idx.to_ascii_lowercase().contains("text/html"));
    assert!(body_idx.contains("家庭空气质量"));

    let (status_api, _head_api, body_api) = http_get_tcp(addr, "/api/status").await;
    assert_eq!(status_api, 200);
    let json: Value = serde_json::from_str(&body_api).expect("status json");
    assert_eq!(json["location_name"], "测试之家");
    assert_eq!(
        json["alert_config"]["quiet_hours"],
        serde_json::json!(["22:30-07:00", "12:30-14:00"])
    );
    assert!(json["vapid_public_key"].as_str().is_some_and(|s| !s.is_empty()));

    let exit = guard.terminate_and_wait(Duration::from_secs(5));
    assert!(exit.success(), "expected clean exit 0 on SIGTERM, got {exit}");
}

#[cfg(unix)]
#[tokio::test]
async fn binary_serves_unix_socket_with_mode_blocks_live_hijack_and_cleans_up_on_sigterm() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().expect("tempdir");
    let spaced_root = tmp.path().join("aqi test dir");
    let data_dir = spaced_root.join("data");
    let sock_path = spaced_root.join("run").join("aqi.sock");
    let listen_arg = format!("unix:{}", sock_path.display());

    let mut cmd1 = Command::new(BIN_PATH);
    cmd1.args([
        "--aqicn-token",
        "test-token-unix",
        "--location",
        "@1451",
        "--public-url",
        "https://aqi.example.com/",
        "--data-dir",
        data_dir.to_str().expect("utf8"),
        "--listen",
        &listen_arg,
        "--unix-socket-mode",
        "0660",
    ]);
    let mut guard1 = ChildGuard::spawn(&mut cmd1);

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok((200, _, body)) = http_get_unix(&sock_path, "/api/status").await {
            let json: Value = serde_json::from_str(&body).expect("json");
            assert_eq!(json["alert_config"]["quiet_hours"], serde_json::json!([]));
            assert!(json["vapid_public_key"].as_str().is_some_and(|s| !s.is_empty()));
            break;
        }
        assert!(Instant::now() < deadline, "Unix socket server failed to become ready");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let mode = std::fs::symlink_metadata(&sock_path)
        .expect("sock meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o660, "Unix socket mode must be 0660");

    // Second instance targeting the SAME active Unix socket must fail fast and NOT hijack/unlink it.
    let second_out = Command::new(BIN_PATH)
        .args([
            "--aqicn-token",
            "test-token-unix",
            "--location",
            "@1451",
            "--public-url",
            "https://aqi.example.com/",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--listen",
            &listen_arg,
        ])
        .output()
        .expect("run second instance");
    assert!(
        !second_out.status.success(),
        "second binary on active Unix socket must fail fast"
    );

    // First listener must STILL be healthy and serving 200 OK.
    let (status_after, _, _) = http_get_unix(&sock_path, "/api/status")
        .await
        .expect("first listener still serving");
    assert_eq!(status_after, 200);

    // SIGTERM stops first binary cleanly and removes the socket file.
    let exit = guard1.terminate_and_wait(Duration::from_secs(5));
    assert!(exit.success(), "expected clean exit 0 on SIGTERM, got {exit}");
    assert!(
        !sock_path.exists(),
        "Unix socket file must be cleaned up on graceful shutdown"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn binary_replaces_stale_unix_socket_and_refuses_non_sockets() {
    use std::os::unix::net::UnixListener as StdUnixListener;

    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("data");

    // 1. Stale Unix socket (created and dropped without unlink) is cleanly replaced.
    let stale_sock = tmp.path().join("stale.sock");
    let stale_listener = StdUnixListener::bind(&stale_sock).expect("bind stale");
    drop(stale_listener);
    assert!(stale_sock.exists());

    let listen_stale = format!("unix:{}", stale_sock.display());
    let mut cmd = Command::new(BIN_PATH);
    cmd.args([
        "--aqicn-token",
        "test-token-stale",
        "--location",
        "@1451",
        "--public-url",
        "https://aqi.example.com/",
        "--data-dir",
        data_dir.to_str().expect("utf8"),
        "--listen",
        &listen_stale,
    ]);
    let mut guard = ChildGuard::spawn(&mut cmd);

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok((200, _, _)) = http_get_unix(&stale_sock, "/api/status").await {
            break;
        }
        assert!(Instant::now() < deadline, "stale socket replacement failed");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let exit = guard.terminate_and_wait(Duration::from_secs(5));
    assert!(exit.success());
    assert!(!stale_sock.exists());

    // 2. Regular file at socket path is refused and untouched.
    let regular_file = tmp.path().join("regular.sock");
    std::fs::write(&regular_file, b"important-data").expect("write regular");
    let out_reg = Command::new(BIN_PATH)
        .args([
            "--aqicn-token",
            "tok",
            "--location",
            "@1451",
            "--public-url",
            "https://aqi.example.com/",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--listen",
            &format!("unix:{}", regular_file.display()),
        ])
        .output()
        .expect("run regular");
    assert!(!out_reg.status.success());
    assert_eq!(std::fs::read(&regular_file).expect("read"), b"important-data");

    // 3. Symlink at socket path is refused and untouched.
    let symlink_path = tmp.path().join("link.sock");
    std::os::unix::fs::symlink(&regular_file, &symlink_path).expect("symlink");
    let out_sym = Command::new(BIN_PATH)
        .args([
            "--aqicn-token",
            "tok",
            "--location",
            "@1451",
            "--public-url",
            "https://aqi.example.com/",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--listen",
            &format!("unix:{}", symlink_path.display()),
        ])
        .output()
        .expect("run symlink");
    assert!(!out_sym.status.success());
    assert!(
        std::fs::symlink_metadata(&symlink_path)
            .expect("symlink meta")
            .file_type()
            .is_symlink()
    );
}

struct RecordingSender {
    sent: StdMutex<Vec<DeclarativePushPayload>>,
}

impl RecordingSender {
    fn new() -> Self {
        Self {
            sent: StdMutex::new(Vec::new()),
        }
    }

    fn take(&self) -> Vec<DeclarativePushPayload> {
        std::mem::take(&mut *self.sent.lock().expect("lock"))
    }
}

#[async_trait]
impl PushSender for RecordingSender {
    async fn send(
        &self,
        _sub: &PushSubscription,
        payload: &DeclarativePushPayload,
        _urgency: PushUrgency,
    ) -> PushOutcome {
        self.sent.lock().expect("lock").push(payload.clone());
        PushOutcome::Delivered
    }
}

async fn spawn_mock_aqicn_server(bodies: Vec<String>) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock aqicn");
    let addr = listener.local_addr().expect("addr");
    let queue = Arc::new(StdMutex::new(VecDeque::from(bodies)));

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let next_body = queue.lock().expect("q").pop_front();
            let Some(body) = next_body else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    Url::parse(&format!("http://{addr}")).expect("mock aqicn url")
}

async fn start_app_instance(
    data_dir: std::path::PathBuf,
    aqicn_base_url: Url,
    push_sender: Arc<RecordingSender>,
) -> (std::net::SocketAddr, String, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let vapid = VapidStore::load_or_generate_async(data_dir.clone())
        .await
        .expect("vapid");
    let vapid_pub = vapid.public_key_b64().to_owned();
    let state = Arc::new(
        StateManager::load_or_init(data_dir, AlertTier::Usg)
            .await
            .expect("state"),
    );
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let provider = Arc::new(
        AqicnClient::with_base_url(
            aqicn_base_url,
            AqicnToken::parse("integration-token").expect("tok"),
            AqicnLocation::StationId(1451),
            Duration::from_secs(5),
            Arc::clone(&clock),
        )
        .expect("client"),
    );
    let public_url = PublicUrl::parse("https://aqi.example.com/").expect("url");
    let poller = Poller::new(
        provider,
        Arc::clone(&push_sender) as Arc<dyn PushSender>,
        Arc::clone(&clock),
        Arc::clone(&state),
        PollerConfig {
            policy: AlertPolicy {
                min_alert_tier: MinAlertTier::Usg,
                hysteresis: Hysteresis::default(),
                quiet_hours: QuietSchedule::empty(),
                tz: chrono_tz::UTC,
            },
            poll_interval: PollInterval::parse("15m").expect("15m"),
            public_url: public_url.clone(),
            configured_location_name: Some(LocationName::parse("家").expect("name")),
        },
    )
    .await;

    let router = build_router(HttpAppState {
        poller,
        state,
        push_sender,
        clock,
        vapid_public_key: vapid_pub.clone(),
        public_url,
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind app");
    let addr = listener.local_addr().expect("app addr");
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                wait_for_shutdown(&mut shutdown_rx).await;
            })
            .await
            .expect("serve");
    });

    (addr, vapid_pub, shutdown_tx, handle)
}

async fn post_refresh_json(http: &reqwest::Client, addr: std::net::SocketAddr) -> Value {
    let bytes = http
        .post(format!("http://{addr}/api/refresh"))
        .send()
        .await
        .expect("refresh")
        .bytes()
        .await
        .expect("bytes");
    serde_json::from_slice(&bytes).expect("refresh json")
}

#[tokio::test]
async fn end_to_end_axum_mock_aqicn_and_restart_persistence_in_dir_with_spaces() {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join("family aqi data");
    let now_iso = Utc::now().to_rfc3339();

    let mock_aqicn_url = spawn_mock_aqicn_server(vec![
        format!(r#"{{"status":"ok","data":{{"aqi":132,"dominentpol":"pm25","time":{{"iso":"{now_iso}"}}}}}}"#),
        format!(r#"{{"status":"ok","data":{{"aqi":165,"dominentpol":"pm25","time":{{"iso":"{now_iso}"}}}}}}"#),
        format!(r#"{{"status":"ok","data":{{"aqi":165,"dominentpol":"pm25","time":{{"iso":"{now_iso}"}}}}}}"#),
        format!(r#"{{"status":"ok","data":{{"aqi":80,"dominentpol":"o3","time":{{"iso":"{now_iso}"}}}}}}"#),
    ])
    .await;

    let http = reqwest::Client::new();

    // --- Phase 1: Initial startup ---
    let sender1 = Arc::new(RecordingSender::new());
    let (addr1, vapid_pub1, shutdown1, handle1) =
        start_app_instance(data_dir.clone(), mock_aqicn_url.clone(), Arc::clone(&sender1)).await;

    // Poll 1: AQI 132 (0 subscribers -> persists Alerted(Usg)).
    let r1 = post_refresh_json(&http, addr1).await;
    assert_eq!(r1["reading"]["aqi"], 132);
    assert_eq!(sender1.take(), Vec::new());

    // Register a valid P-256 push subscription via POST /api/subscribe.
    let sk = SigningKey::random(&mut OsRng);
    let p256dh = URL_SAFE_NO_PAD.encode(sk.verifying_key().to_encoded_point(false).as_bytes());
    let auth = URL_SAFE_NO_PAD.encode([0x33u8; 16]);
    let sub_body = serde_json::to_vec(&serde_json::json!({
        "endpoint": "https://web.push.apple.com/family-iphone",
        "p256dh": p256dh,
        "auth": auth,
    }))
    .expect("sub json");
    let sub_resp = http
        .post(format!("http://{addr1}/api/subscribe"))
        .header("content-type", "application/json")
        .body(sub_body)
        .send()
        .await
        .expect("subscribe");
    assert_eq!(sub_resp.status(), reqwest::StatusCode::OK);

    // Poll 2: AQI 165 -> worsens to Unhealthy, sends push with app_badge = 165.
    let r2 = post_refresh_json(&http, addr1).await;
    assert_eq!(r2["reading"]["aqi"], 165);
    let pushed1 = sender1.take();
    assert_eq!(pushed1.len(), 1);
    assert_eq!(pushed1[0].app_badge, Some(165));
    assert_eq!(pushed1[0].notification.title, "🔴 家 空气质量：中度污染 (AQI 165)");

    // Gracefully shut down Phase 1 instance.
    shutdown1.send(true).expect("shutdown 1");
    handle1.await.expect("join 1");

    // --- Phase 2: Simulated restart against the same data_dir ---
    let sender2 = Arc::new(RecordingSender::new());
    let (addr2, vapid_pub2, shutdown2, handle2) =
        start_app_instance(data_dir, mock_aqicn_url, Arc::clone(&sender2)).await;
    assert_eq!(vapid_pub2, vapid_pub1, "VAPID key pair must persist across restarts");

    // Poll 3: AQI still 165 -> MUST NOT re-notify because Alerted(Unhealthy) persisted!
    let r3 = post_refresh_json(&http, addr2).await;
    assert_eq!(r3["reading"]["aqi"], 165);
    assert_eq!(sender2.take(), Vec::new());

    // Verify POST /api/test-push works against the persisted subscription after restart
    // and omits app_badge (None) so active alert badges are never clobbered.
    let test_push_body = serde_json::to_vec(&serde_json::json!({
        "endpoint": "https://web.push.apple.com/family-iphone",
    }))
    .expect("test push json");
    let test_push_resp = http
        .post(format!("http://{addr2}/api/test-push"))
        .header("content-type", "application/json")
        .body(test_push_body)
        .send()
        .await
        .expect("test push after restart");
    assert_eq!(test_push_resp.status(), reqwest::StatusCode::OK);
    let pushed_test = sender2.take();
    assert_eq!(pushed_test.len(), 1);
    assert_eq!(pushed_test[0].app_badge, None);
    assert!(pushed_test[0].notification.title.contains("测试通知"));

    // Poll 4: AQI drops to 80 (<= 140) -> notifies recovery to persisted subscriber with app_badge: Some(0)!
    let r4 = post_refresh_json(&http, addr2).await;
    assert_eq!(r4["reading"]["aqi"], 80);
    let pushed2 = sender2.take();
    assert_eq!(pushed2.len(), 1);
    assert_eq!(pushed2[0].app_badge, Some(0));
    assert_eq!(pushed2[0].notification.title, "🟡 家 空气质量恢复：良 (AQI 80)");
    assert!(pushed2[0].notification.body.contains("主要污染物 O₃。"));

    shutdown2.send(true).expect("shutdown 2");
    handle2.await.expect("join 2");
}
