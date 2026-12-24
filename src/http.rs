//! Axum HTTP router, embedded static Simplified Chinese PWA assets, and JSON API handlers.

use std::fmt;
use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::aqicn::{AqiReading, Pollutants};
use crate::config::PublicUrl;
use crate::domain::{AqiTier, AqiValue, Clock, Pollutant, build_test_copy};
use crate::poller::{PollSnapshot, Poller};
use crate::push::{
    AuthSecretB64, DEFAULT_NOTIFICATION_TAG, DeclarativePushPayload, P256PublicKeyB64,
    PushEndpoint, PushOutcome, PushSender, PushSubscription, PushUrgency, PushValidationError,
};
use crate::store::StateManager;

/// Maximum request body size accepted by API routes (16 KiB).
pub const MAX_API_BODY_BYTES: usize = 16 * 1024;

const ASSET_INDEX_HTML: &[u8] = include_bytes!("../assets/index.html");
const ASSET_APP_JS: &[u8] = include_bytes!("../assets/app.js");
const ASSET_STYLES_CSS: &[u8] = include_bytes!("../assets/styles.css");
const ASSET_MANIFEST: &[u8] = include_bytes!("../assets/manifest.webmanifest");
const ASSET_ICON_192: &[u8] = include_bytes!("../assets/icons/icon-192.png");
const ASSET_ICON_512: &[u8] = include_bytes!("../assets/icons/icon-512.png");
const ASSET_APPLE_TOUCH_ICON: &[u8] = include_bytes!("../assets/icons/apple-touch-icon.png");

/// Shared application state injected into Axum handlers.
#[derive(Clone)]
pub struct HttpAppState {
    /// Single-flight AQI polling coordinator.
    pub poller: Poller,
    /// Atomic persistent subscription & alert-level store.
    pub state: Arc<StateManager>,
    /// Outbound Declarative Web Push sender.
    pub push_sender: Arc<dyn PushSender>,
    /// Wall clock for staleness & quiet-hours status calculation.
    pub clock: Arc<dyn Clock>,
    /// Base64url uncompressed VAPID public key served to the PWA client.
    pub vapid_public_key: String,
    /// Public HTTPS URL used for Declarative Web Push `navigate`.
    pub public_url: PublicUrl,
}

impl fmt::Debug for HttpAppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpAppState")
            .field("vapid_public_key", &self.vapid_public_key)
            .field("public_url", &self.public_url)
            .finish_non_exhaustive()
    }
}

/// Build the complete Axum [`Router`] with embedded PWA assets, API routes, body limit, and security headers.
pub fn build_router(app_state: HttpAppState) -> Router {
    let api_router = Router::new()
        .route("/status", get(get_status))
        .route("/refresh", post(post_refresh))
        .route("/subscribe", post(post_subscribe).delete(delete_subscribe))
        .route("/test-push", post(post_test_push))
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES))
        .layer(middleware::from_fn(api_no_store_header));

    Router::new()
        .route("/", get(serve_index))
        .route("/app.js", get(serve_app_js))
        .route("/styles.css", get(serve_styles_css))
        .route("/manifest.webmanifest", get(serve_manifest))
        .route("/icons/icon-192.png", get(serve_icon_192))
        .route("/icons/icon-512.png", get(serve_icon_512))
        .route("/icons/apple-touch-icon.png", get(serve_apple_touch_icon))
        .nest("/api", api_router)
        .with_state(app_state)
        .layer(middleware::from_fn(security_headers))
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

async fn api_no_store_header(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn static_asset(
    bytes: &'static [u8],
    content_type: &'static str,
    cache_control: &'static str,
) -> Response {
    (
        [
            (CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (CACHE_CONTROL, HeaderValue::from_static(cache_control)),
        ],
        bytes,
    )
        .into_response()
}

async fn serve_index() -> Response {
    static_asset(ASSET_INDEX_HTML, "text/html; charset=utf-8", "no-cache")
}

async fn serve_app_js() -> Response {
    static_asset(
        ASSET_APP_JS,
        "application/javascript; charset=utf-8",
        "no-cache",
    )
}

async fn serve_styles_css() -> Response {
    static_asset(ASSET_STYLES_CSS, "text/css; charset=utf-8", "no-cache")
}

async fn serve_manifest() -> Response {
    static_asset(
        ASSET_MANIFEST,
        "application/manifest+json; charset=utf-8",
        "no-cache",
    )
}

async fn serve_icon_192() -> Response {
    static_asset(ASSET_ICON_192, "image/png", "public, max-age=86400")
}

async fn serve_icon_512() -> Response {
    static_asset(ASSET_ICON_512, "image/png", "public, max-age=86400")
}

async fn serve_apple_touch_icon() -> Response {
    static_asset(ASSET_APPLE_TOUCH_ICON, "image/png", "public, max-age=86400")
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(ErrorResponse {
            error: message.into(),
        }),
    )
        .into_response()
}

fn map_json_rejection(rejection: &JsonRejection) -> Response {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        json_error(StatusCode::PAYLOAD_TOO_LARGE, "请求体过大，超过 16 KiB 限制")
    } else {
        json_error(StatusCode::BAD_REQUEST, "请求 JSON 格式无效或缺少必要字段")
    }
}

fn map_validation_error(err: &PushValidationError) -> Response {
    let msg = match err {
        PushValidationError::InvalidEndpoint(_) => "推送端点地址无效或不安全",
        PushValidationError::InvalidP256dh(_) => "推送公钥 (p256dh) 格式无效或不在 P-256 曲线上",
        PushValidationError::InvalidAuth(_) => "推送认证密钥 (auth) 格式无效",
    };
    json_error(StatusCode::BAD_REQUEST, msg)
}

#[derive(Serialize)]
struct TierResponse {
    code: &'static str,
    label: &'static str,
    emoji: &'static str,
    color: &'static str,
    advice: &'static str,
}

#[derive(Serialize)]
struct ReadingResponse {
    aqi: AqiValue,
    tier: TierResponse,
    dominant_pollutant: Option<Pollutant>,
    pollutants: Pollutants,
    station_name: Option<String>,
    station_url: Option<Url>,
    measured_at: Option<DateTime<Utc>>,
    fetched_at: DateTime<Utc>,
}

#[derive(Serialize)]
struct PollStatusResponse {
    last_attempt_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    stale: bool,
    poll_interval_secs: u64,
}

#[derive(Serialize)]
struct AlertConfigResponse {
    min_alert_tier: u16,
    min_alert_tier_label: &'static str,
    hysteresis: u16,
    quiet_hours: Vec<String>,
    tz: String,
    in_quiet_hours: bool,
}

#[derive(Serialize)]
struct StatusResponse {
    location_name: String,
    reading: Option<ReadingResponse>,
    poll_status: PollStatusResponse,
    alert_config: AlertConfigResponse,
    vapid_public_key: String,
}

fn build_status_response(app: &HttpAppState, snapshot: &PollSnapshot) -> StatusResponse {
    let now = app.clock.now_utc();
    let policy = app.poller.policy();
    let poll_interval = app.poller.poll_interval();
    let min_tier = AqiTier::from(policy.min_alert_tier);

    let reading = snapshot.last_reading.as_ref().map(reading_to_response);
    let location_name = app
        .poller
        .display_location_name(snapshot.last_reading.as_ref());

    StatusResponse {
        location_name,
        reading,
        poll_status: PollStatusResponse {
            last_attempt_at: snapshot.last_poll_attempt_at,
            last_error: snapshot.last_error.clone(),
            stale: snapshot.is_stale(now, poll_interval),
            poll_interval_secs: poll_interval.as_secs(),
        },
        alert_config: AlertConfigResponse {
            min_alert_tier: policy.min_alert_tier.min_aqi(),
            min_alert_tier_label: min_tier.label_zh(),
            hysteresis: policy.hysteresis.value(),
            quiet_hours: policy.quiet_hours.to_strings(),
            tz: policy.tz.name().to_owned(),
            in_quiet_hours: policy.is_quiet(now),
        },
        vapid_public_key: app.vapid_public_key.clone(),
    }
}

fn reading_to_response(reading: &AqiReading) -> ReadingResponse {
    let tier = AqiTier::from_aqi(reading.aqi);
    ReadingResponse {
        aqi: reading.aqi,
        tier: TierResponse {
            code: tier.code(),
            label: tier.label_zh(),
            emoji: tier.emoji(),
            color: tier.color_hex(),
            advice: tier.advice_zh(),
        },
        dominant_pollutant: reading.dominant_pollutant,
        pollutants: reading.pollutants.clone(),
        station_name: reading.station_name.clone(),
        station_url: reading.station_url.clone(),
        measured_at: reading.measured_at,
        fetched_at: reading.fetched_at,
    }
}

async fn get_status(State(app): State<HttpAppState>) -> Json<StatusResponse> {
    let snapshot = app.poller.latest_snapshot().await;
    Json(build_status_response(&app, &snapshot))
}

async fn post_refresh(State(app): State<HttpAppState>) -> Json<StatusResponse> {
    let snapshot = app.poller.poll_coalesced().await;
    Json(build_status_response(&app, &snapshot))
}

#[derive(Deserialize)]
struct SubscribeRequest {
    endpoint: String,
    p256dh: String,
    auth: String,
}

#[derive(Serialize)]
struct SubscribeResponse {
    status: &'static str,
    changed: bool,
    message: &'static str,
}

async fn post_subscribe(
    State(app): State<HttpAppState>,
    payload: Result<Json<SubscribeRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match payload {
        Ok(json) => json,
        Err(rejection) => return map_json_rejection(&rejection),
    };

    let endpoint = match PushEndpoint::parse(&req.endpoint) {
        Ok(ep) => ep,
        Err(err) => return map_validation_error(&err),
    };
    let p256dh = match P256PublicKeyB64::parse(&req.p256dh) {
        Ok(key) => key,
        Err(err) => return map_validation_error(&err),
    };
    let auth = match AuthSecretB64::parse(&req.auth) {
        Ok(secret) => secret,
        Err(err) => return map_validation_error(&err),
    };

    let sub = PushSubscription {
        endpoint,
        p256dh,
        auth,
    };

    match app.state.upsert_subscription(sub).await {
        Ok(changed) => (
            StatusCode::OK,
            Json(SubscribeResponse {
                status: "subscribed",
                changed,
                message: "通知订阅已保存",
            }),
        )
            .into_response(),
        Err(err) => {
            tracing::error!(error = %err, "failed to persist push subscription");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "保存通知订阅失败，请稍后重试")
        }
    }
}

#[derive(Deserialize)]
struct EndpointRequest {
    endpoint: String,
}

#[derive(Serialize)]
struct UnsubscribeResponse {
    status: &'static str,
    removed: bool,
    message: &'static str,
}

async fn delete_subscribe(
    State(app): State<HttpAppState>,
    payload: Result<Json<EndpointRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match payload {
        Ok(json) => json,
        Err(rejection) => return map_json_rejection(&rejection),
    };

    let endpoint = match PushEndpoint::parse(&req.endpoint) {
        Ok(ep) => ep,
        Err(err) => return map_validation_error(&err),
    };

    match app.state.remove_subscription_by_endpoint(&endpoint).await {
        Ok(removed) => (
            StatusCode::OK,
            Json(UnsubscribeResponse {
                status: "unsubscribed",
                removed,
                message: "已取消通知订阅",
            }),
        )
            .into_response(),
        Err(err) => {
            tracing::error!(error = %err, "failed to remove push subscription");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "取消通知订阅失败，请稍后重试")
        }
    }
}

#[derive(Serialize)]
struct TestPushResponse {
    status: &'static str,
    message: &'static str,
}

async fn post_test_push(
    State(app): State<HttpAppState>,
    payload: Result<Json<EndpointRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match payload {
        Ok(json) => json,
        Err(rejection) => return map_json_rejection(&rejection),
    };

    let endpoint = match PushEndpoint::parse(&req.endpoint) {
        Ok(ep) => ep,
        Err(err) => return map_validation_error(&err),
    };

    let Some(sub) = app.state.find_subscription(&endpoint).await else {
        return json_error(StatusCode::NOT_FOUND, "当前设备尚未订阅通知，请先开启通知");
    };

    let snapshot = app.poller.latest_snapshot().await;
    let location_name = app
        .poller
        .display_location_name(snapshot.last_reading.as_ref());
    let current = snapshot
        .last_reading
        .as_ref()
        .map(|r| (r.aqi, AqiTier::from_aqi(r.aqi), r.dominant_pollutant));
    let copy = build_test_copy(&location_name, current);
    let push_payload =
        DeclarativePushPayload::from_copy(copy, &app.public_url, DEFAULT_NOTIFICATION_TAG);

    match app
        .push_sender
        .send(&sub, &push_payload, PushUrgency::Normal)
        .await
    {
        PushOutcome::Delivered => (
            StatusCode::OK,
            Json(TestPushResponse {
                status: "delivered",
                message: "测试通知已发送",
            }),
        )
            .into_response(),
        PushOutcome::SubscriptionGone => {
            if let Err(err) = app.state.prune_exact_subscriptions(&[sub]).await {
                tracing::warn!(error = %err, "failed to prune gone subscription after test push");
            }
            json_error(StatusCode::GONE, "通知订阅已失效，请重新开启通知")
        }
        PushOutcome::TransientError(err) => {
            tracing::warn!(error = %err, "test push delivery failed transiently");
            json_error(StatusCode::BAD_GATEWAY, "推送服务暂时不可用，请稍后重试")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex as StdMutex;

    use async_trait::async_trait;
    use axum::body::Body;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use chrono::TimeZone;
    use http_body_util::BodyExt;
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::rand_core::OsRng;
    use serde_json::Value;
    use tempfile::TempDir;
    use tower::ServiceExt;

    use crate::aqicn::{AqiFetchError, AqiProvider};
    use crate::config::{Hysteresis, LocationName, MinAlertTier, PollInterval, QuietSchedule};
    use crate::domain::{AlertPolicy, AlertTier};
    use crate::poller::PollerConfig;
    use crate::push::VapidKeyPair;

    use super::*;

    struct FixedClock(DateTime<Utc>);

    impl Clock for FixedClock {
        fn now_utc(&self) -> DateTime<Utc> {
            self.0
        }
    }

    struct QueueProvider(StdMutex<VecDeque<Result<AqiReading, AqiFetchError>>>);

    #[async_trait]
    impl AqiProvider for QueueProvider {
        async fn fetch(&self) -> Result<AqiReading, AqiFetchError> {
            self.0
                .lock()
                .expect("provider lock")
                .pop_front()
                .expect("queued response")
        }
    }

    struct RecordingPushSender {
        outcomes: StdMutex<VecDeque<PushOutcome>>,
        sent: StdMutex<Vec<(PushSubscription, DeclarativePushPayload)>>,
    }

    impl RecordingPushSender {
        fn new(outcomes: Vec<PushOutcome>) -> Self {
            Self {
                outcomes: StdMutex::new(outcomes.into()),
                sent: StdMutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl PushSender for RecordingPushSender {
        async fn send(
            &self,
            sub: &PushSubscription,
            payload: &DeclarativePushPayload,
            _urgency: PushUrgency,
        ) -> PushOutcome {
            self.sent
                .lock()
                .expect("sent lock")
                .push((sub.clone(), payload.clone()));
            self.outcomes
                .lock()
                .expect("outcomes lock")
                .pop_front()
                .unwrap_or(PushOutcome::Delivered)
        }
    }

    fn fixed_now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0)
            .single()
            .expect("valid datetime")
    }

    fn valid_keys() -> (String, String) {
        let sk = SigningKey::random(&mut OsRng);
        let p256dh =
            URL_SAFE_NO_PAD.encode(sk.verifying_key().to_encoded_point(false).as_bytes());
        let auth = URL_SAFE_NO_PAD.encode([0x5Au8; 16]);
        (p256dh, auth)
    }

    async fn make_app_with_quiet(
        provider_responses: Vec<Result<AqiReading, AqiFetchError>>,
        push_outcomes: Vec<PushOutcome>,
        quiet_hours: QuietSchedule,
    ) -> (Router, Arc<StateManager>, Arc<RecordingPushSender>, TempDir) {
        let tmp = TempDir::new().expect("tempdir");
        let state = Arc::new(
            StateManager::load_or_init(tmp.path().to_path_buf(), AlertTier::Usg)
                .await
                .expect("state"),
        );
        let clock: Arc<dyn Clock> = Arc::new(FixedClock(fixed_now()));
        let provider: Arc<dyn AqiProvider> =
            Arc::new(QueueProvider(StdMutex::new(provider_responses.into())));
        let push_sender = Arc::new(RecordingPushSender::new(push_outcomes));
        let public_url = PublicUrl::parse("https://aqi.example.com/").expect("url");
        let vapid = VapidKeyPair::generate().expect("vapid");

        let poller = Poller::new(
            provider,
            Arc::clone(&push_sender) as Arc<dyn PushSender>,
            Arc::clone(&clock),
            Arc::clone(&state),
            PollerConfig {
                policy: AlertPolicy {
                    min_alert_tier: MinAlertTier::Usg,
                    hysteresis: Hysteresis::default(),
                    quiet_hours,
                    tz: chrono_tz::Asia::Shanghai,
                },
                poll_interval: PollInterval::parse("15m").expect("15m"),
                public_url: public_url.clone(),
                configured_location_name: Some(LocationName::parse("家").expect("name")),
            },
        )
        .await;

        let router = build_router(HttpAppState {
            poller,
            state: Arc::clone(&state),
            push_sender: Arc::clone(&push_sender) as Arc<dyn PushSender>,
            clock,
            vapid_public_key: vapid.public_key_b64().to_owned(),
            public_url,
        });
        (router, state, push_sender, tmp)
    }

    async fn make_app(
        provider_responses: Vec<Result<AqiReading, AqiFetchError>>,
        push_outcomes: Vec<PushOutcome>,
    ) -> (Router, Arc<StateManager>, Arc<RecordingPushSender>, TempDir) {
        let quiet_hours =
            QuietSchedule::parse_cli_values(["22:30-07:00", "12:30-14:00"]).expect("qh");
        make_app_with_quiet(provider_responses, push_outcomes, quiet_hours).await
    }

    async fn read_json(resp: Response) -> Value {
        let bytes = resp
            .into_body()
            .collect()
            .await
            .expect("collect body")
            .to_bytes();
        serde_json::from_slice(&bytes).expect("valid json")
    }

    fn assert_security_headers(resp: &Response) {
        assert_eq!(
            resp.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
    }

    #[tokio::test]
    async fn status_and_refresh_return_expected_json_and_handle_errors() {
        let reading = AqiReading {
            aqi: AqiValue::new(128),
            dominant_pollutant: Some(Pollutant::Pm25),
            pollutants: Pollutants {
                pm25: Some(128.0),
                pm10: Some(74.0),
                o3: Some(30.5),
                no2: None,
                so2: None,
                co: None,
            },
            station_name: Some("北京朝阳".to_owned()),
            station_url: Some(Url::parse("https://aqicn.org/city/beijing/").expect("url")),
            measured_at: Some(fixed_now()),
            fetched_at: fixed_now(),
        };
        let (router, _state, _sender, _tmp) = make_app(
            vec![
                Ok(reading),
                Err(AqiFetchError::RequestFailed("upstream timeout".to_owned())),
            ],
            vec![],
        )
        .await;

        // 1. Initial empty /api/status.
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_security_headers(&resp);
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let body = read_json(resp).await;
        assert_eq!(body["location_name"], "家");
        assert!(body["reading"].is_null());
        assert_eq!(body["poll_status"]["stale"], false);
        assert_eq!(body["alert_config"]["min_alert_tier"], 101);
        assert_eq!(body["alert_config"]["min_alert_tier_label"], "轻度污染");
        assert_eq!(
            body["alert_config"]["quiet_hours"],
            serde_json::json!(["22:30-07:00", "12:30-14:00"])
        );
        assert_eq!(body["alert_config"]["tz"], "Asia/Shanghai");

        // 2. POST /api/refresh populates reading.
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/refresh")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = read_json(resp).await;
        assert_eq!(body["reading"]["aqi"], 128);
        assert_eq!(body["reading"]["tier"]["code"], "usg");
        assert_eq!(body["reading"]["tier"]["label"], "轻度污染");
        assert_eq!(body["reading"]["tier"]["emoji"], "🟠");
        assert_eq!(body["reading"]["dominant_pollutant"], "pm25");
        assert_eq!(body["poll_status"]["stale"], false);

        // 3. Subsequent failed refresh preserves reading and marks stale with sanitized error.
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/refresh")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = read_json(resp).await;
        assert_eq!(body["reading"]["aqi"], 128);
        assert_eq!(body["poll_status"]["stale"], true);
        assert!(
            body["poll_status"]["last_error"]
                .as_str()
                .is_some_and(|e| e.contains("upstream timeout"))
        );

        // 4. /healthz does not exist.
        let healthz = router
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(healthz.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn status_serializes_empty_quiet_hours_as_empty_array() {
        let (empty_router, _, _, _tmp_empty) =
            make_app_with_quiet(vec![], vec![], QuietSchedule::empty()).await;
        let empty_resp = empty_router
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(empty_resp.status(), StatusCode::OK);
        let empty_body = read_json(empty_resp).await;
        assert_eq!(empty_body["alert_config"]["quiet_hours"], serde_json::json!([]));
        assert_eq!(empty_body["alert_config"]["in_quiet_hours"], false);
    }

    async fn send_json(router: &Router, method: &str, uri: &str, body: Vec<u8>) -> Response {
        router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .expect("req"),
            )
            .await
            .expect("resp")
    }

    #[tokio::test]
    async fn subscribe_unsubscribe_validation_idempotency_and_json_edge_cases() {
        let (router, state, _sender, _tmp) = make_app(vec![], vec![]).await;
        let (p256dh, auth) = valid_keys();
        let endpoint = "https://web.push.apple.com/device-http-1";

        // 1. Valid subscribe (with extra unknown field for forward compatibility) succeeds.
        let valid_body = serde_json::to_vec(&serde_json::json!({
            "endpoint": endpoint,
            "p256dh": p256dh,
            "auth": auth,
            "extra_future_field": true,
        }))
        .expect("json");
        let resp = send_json(&router, "POST", "/api/subscribe", valid_body.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json = read_json(resp).await;
        assert_eq!(json["status"], "subscribed");
        assert_eq!(json["changed"], true);

        // 2. Duplicate subscribe returns 200 with changed: false.
        let dup_resp = send_json(&router, "POST", "/api/subscribe", valid_body).await;
        assert_eq!(dup_resp.status(), StatusCode::OK);
        assert_eq!(read_json(dup_resp).await["changed"], false);

        // 3. Malformed JSON, missing fields, null fields, SSRF, off-curve p256dh, bad auth -> 400.
        let mut off_curve = [0u8; 65];
        off_curve[0] = 0x04;
        let bad_payloads: Vec<Vec<u8>> = vec![
            b"{malformed json".to_vec(),
            br#"{"endpoint":"https://web.push.apple.com/x"}"#.to_vec(),
            br#"{"endpoint":null,"p256dh":null,"auth":null}"#.to_vec(),
            serde_json::to_vec(&serde_json::json!({
                "endpoint": "https://127.0.0.1/push",
                "p256dh": p256dh,
                "auth": auth,
            }))
            .expect("json"),
            serde_json::to_vec(&serde_json::json!({
                "endpoint": endpoint,
                "p256dh": URL_SAFE_NO_PAD.encode(off_curve),
                "auth": auth,
            }))
            .expect("json"),
            serde_json::to_vec(&serde_json::json!({
                "endpoint": endpoint,
                "p256dh": p256dh,
                "auth": URL_SAFE_NO_PAD.encode([1u8; 8]),
            }))
            .expect("json"),
        ];
        for bad in bad_payloads {
            let resp = send_json(&router, "POST", "/api/subscribe", bad).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let err_json = read_json(resp).await;
            assert!(err_json["error"].as_str().is_some_and(|s| !s.is_empty()));
        }

        // 4. DELETE rejects invalid/SSRF endpoint with 400.
        let bad_del =
            serde_json::to_vec(&serde_json::json!({ "endpoint": "https://127.0.0.1/push" }))
                .expect("json");
        assert_eq!(
            send_json(&router, "DELETE", "/api/subscribe", bad_del)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );

        // 5. DELETE removes existing subscription, and second DELETE is idempotent.
        let del_body = serde_json::to_vec(&serde_json::json!({ "endpoint": endpoint })).expect("j");
        let resp1 = send_json(&router, "DELETE", "/api/subscribe", del_body.clone()).await;
        assert_eq!(resp1.status(), StatusCode::OK);
        assert_eq!(read_json(resp1).await["removed"], true);
        assert_eq!(
            state
                .find_subscription(&PushEndpoint::parse(endpoint).expect("ep"))
                .await,
            None
        );

        let resp2 = send_json(&router, "DELETE", "/api/subscribe", del_body).await;
        assert_eq!(resp2.status(), StatusCode::OK);
        assert_eq!(read_json(resp2).await["removed"], false);
    }

    #[tokio::test]
    async fn api_body_limit_enforces_exact_16kib_boundary() {
        let (router, _state, _sender, _tmp) = make_app(vec![], vec![]).await;
        let (p256dh, auth) = valid_keys();
        let base = serde_json::to_vec(&serde_json::json!({
            "endpoint": "https://web.push.apple.com/boundary-ok",
            "p256dh": p256dh,
            "auth": auth,
        }))
        .expect("json");
        assert!(base.len() < MAX_API_BODY_BYTES);

        // Exact MAX_API_BODY_BYTES (padded with trailing JSON whitespace) is accepted.
        let mut exact_limit = base.clone();
        exact_limit.resize(MAX_API_BODY_BYTES, b' ');
        let exact_resp = send_json(&router, "POST", "/api/subscribe", exact_limit).await;
        assert_eq!(exact_resp.status(), StatusCode::OK);

        // MAX_API_BODY_BYTES + 1 returns 413 Payload Too Large with Chinese JSON error.
        let mut over_limit = base;
        over_limit.resize(MAX_API_BODY_BYTES + 1, b' ');
        let over_resp = send_json(&router, "POST", "/api/subscribe", over_limit).await;
        assert_eq!(over_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let over_json = read_json(over_resp).await;
        assert!(
            over_json["error"]
                .as_str()
                .is_some_and(|msg| msg.contains("16 KiB"))
        );
    }

    #[tokio::test]
    async fn test_push_targets_only_requested_device_omits_badge_and_handles_outcomes() {
        let populated_reading = AqiReading {
            aqi: AqiValue::new(162),
            dominant_pollutant: Some(Pollutant::Pm25),
            pollutants: Pollutants::default(),
            station_name: Some("北京朝阳".to_owned()),
            station_url: None,
            measured_at: Some(fixed_now()),
            fetched_at: fixed_now(),
        };
        let (router, state, sender, _tmp) = make_app(
            vec![Ok(populated_reading)],
            vec![
                PushOutcome::Delivered,
                PushOutcome::TransientError("raw-upstream-503-internal".to_owned()),
                PushOutcome::SubscriptionGone,
            ],
        )
        .await;

        // Populate a live reading first (with 0 subscribers so no alert push is sent).
        let refresh_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/refresh")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(refresh_resp.status(), StatusCode::OK);

        let ep_a = "https://web.push.apple.com/device-a";
        let ep_b = "https://web.push.apple.com/device-b";
        let body_a = serde_json::to_vec(&serde_json::json!({ "endpoint": ep_a })).expect("json");

        // 1. Invalid/SSRF endpoint -> 400 Bad Request.
        let ssrf_body =
            serde_json::to_vec(&serde_json::json!({ "endpoint": "https://127.0.0.1/push" }))
                .expect("json");
        assert_eq!(
            send_json(&router, "POST", "/api/test-push", ssrf_body)
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );

        // 2. Unregistered subscription -> 404 Not Found.
        assert_eq!(
            send_json(&router, "POST", "/api/test-push", body_a.clone())
                .await
                .status(),
            StatusCode::NOT_FOUND
        );

        // Register 2 distinct devices: A and B.
        let (p256dh_a, auth_a) = valid_keys();
        let (p256dh_b, auth_b) = valid_keys();
        let sub_a = PushSubscription {
            endpoint: PushEndpoint::parse(ep_a).expect("ep_a"),
            p256dh: P256PublicKeyB64::parse(&p256dh_a).expect("p256dh_a"),
            auth: AuthSecretB64::parse(&auth_a).expect("auth_a"),
        };
        let sub_b = PushSubscription {
            endpoint: PushEndpoint::parse(ep_b).expect("ep_b"),
            p256dh: P256PublicKeyB64::parse(&p256dh_b).expect("p256dh_b"),
            auth: AuthSecretB64::parse(&auth_b).expect("auth_b"),
        };
        state.upsert_subscription(sub_a.clone()).await.expect("a");
        state.upsert_subscription(sub_b.clone()).await.expect("b");

        // 3. Delivered -> 200 OK, sent ONLY to device A, includes live AQI 162, omits app_badge in JSON.
        let resp = send_json(&router, "POST", "/api/test-push", body_a.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(read_json(resp).await["status"], "delivered");
        {
            let sent = sender.sent.lock().expect("sent");
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].0, sub_a);
            assert_eq!(sent[0].1.app_badge, None);
            assert!(sent[0].1.notification.body.contains("162"));
            assert!(sent[0].1.notification.body.contains("PM2.5"));
            let serialized = serde_json::to_value(&sent[0].1).expect("serialize");
            assert_eq!(serialized["web_push"], 8030);
            assert!(serialized.get("app_badge").is_none());
        }

        // 4. TransientError -> 502 Bad Gateway, raw upstream error does NOT leak, sub_a preserved.
        let resp = send_json(&router, "POST", "/api/test-push", body_a.clone()).await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        let err_json = read_json(resp).await;
        let err_msg = err_json["error"].as_str().expect("error string");
        assert!(!err_msg.contains("503"));
        assert!(!err_msg.contains("raw-upstream"));
        assert_eq!(state.find_subscription(&sub_a.endpoint).await, Some(sub_a.clone()));

        // 5. SubscriptionGone -> 410 Gone, prunes sub_a while keeping sub_b intact.
        let resp = send_json(&router, "POST", "/api/test-push", body_a).await;
        assert_eq!(resp.status(), StatusCode::GONE);
        assert_eq!(state.find_subscription(&sub_a.endpoint).await, None);
        assert_eq!(state.find_subscription(&sub_b.endpoint).await, Some(sub_b));
    }

    #[tokio::test]
    async fn static_assets_bundle_is_valid_chinese_no_sw_no_innerhtml_and_serves_security_headers()
    {
        // Validate UTF-8 without BOM and LF-only endings for all text assets.
        for (name, bytes) in [
            ("index.html", ASSET_INDEX_HTML),
            ("app.js", ASSET_APP_JS),
            ("styles.css", ASSET_STYLES_CSS),
            ("manifest.webmanifest", ASSET_MANIFEST),
        ] {
            assert!(
                !bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
                "{name} must not have UTF-8 BOM"
            );
            let text = std::str::from_utf8(bytes).expect("valid UTF-8");
            assert!(!text.contains('\r'), "{name} must use LF-only line endings");
        }

        let html = std::str::from_utf8(ASSET_INDEX_HTML).expect("utf8");
        let js = std::str::from_utf8(ASSET_APP_JS).expect("utf8");
        assert!(html.contains(r#"lang="zh-CN""#));
        assert!(html.contains("家庭空气质量"));
        assert!(html.contains("发送测试通知"));
        assert!(!html.to_ascii_lowercase().contains("serviceworker"));
        assert!(!js.to_ascii_lowercase().contains("serviceworker"));
        assert!(!html.contains("innerHTML"));
        assert!(!js.contains("innerHTML"));
        assert!(js.contains("window.pushManager"));
        assert!(js.contains("clearAppBadge"));

        // Validate manifest JSON schema & Simplified Chinese metadata.
        let manifest: Value = serde_json::from_slice(ASSET_MANIFEST).expect("valid manifest json");
        assert_eq!(manifest["lang"], "zh-CN");
        assert_eq!(manifest["name"], "家庭空气质量");
        assert_eq!(manifest["short_name"], "空气质量");
        assert_eq!(manifest["display"], "standalone");
        assert_eq!(manifest["start_url"], "/");

        // Validate PNG magic signature and IHDR dimensions for all 3 icons.
        for (name, bytes, exp_w, exp_h) in [
            ("icon-192.png", ASSET_ICON_192, 192u32, 192u32),
            ("icon-512.png", ASSET_ICON_512, 512u32, 512u32),
            ("apple-touch-icon.png", ASSET_APPLE_TOUCH_ICON, 180u32, 180u32),
        ] {
            assert!(bytes.len() > 24, "{name} too short");
            assert_eq!(&bytes[0..8], b"\x89PNG\r\n\x1a\n", "{name} PNG signature");
            assert_eq!(&bytes[12..16], b"IHDR", "{name} IHDR chunk");
            let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            assert_eq!((width, height), (exp_w, exp_h), "{name} dimensions");
        }

        // Verify all static asset routes return 200 OK with expected Content-Type & security headers.
        let (router, _state, _sender, _tmp) = make_app(vec![], vec![]).await;
        for (uri, expected_ct) in [
            ("/", "text/html; charset=utf-8"),
            ("/app.js", "application/javascript; charset=utf-8"),
            ("/styles.css", "text/css; charset=utf-8"),
            ("/manifest.webmanifest", "application/manifest+json; charset=utf-8"),
            ("/icons/icon-192.png", "image/png"),
            ("/icons/icon-512.png", "image/png"),
            ("/icons/apple-touch-icon.png", "image/png"),
        ] {
            let resp = router
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).expect("req"))
                .await
                .expect("resp");
            assert_eq!(resp.status(), StatusCode::OK, "uri={uri}");
            assert_security_headers(&resp);
            assert_eq!(
                resp.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
                Some(expected_ct),
                "uri={uri}"
            );
        }
    }
}
