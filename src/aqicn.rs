//! AQICN HTTP provider client and strict payload parser.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use url::Url;

use crate::config::{AqicnLocation, AqicnToken};
use crate::domain::{AqiValue, Clock, Pollutant};

/// Default AQICN API base URL.
pub const DEFAULT_BASE_URL: &str = "https://api.waqi.info";
/// Default HTTP request timeout for AQICN polls.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
/// Hard response size cap (256 KiB) for AQICN JSON payloads.
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
/// Maximum character length retained for sanitized upstream error messages.
const MAX_UPSTREAM_ERROR_CHARS: usize = 200;

/// Sanitized errors returned when fetching or parsing AQICN data.
///
/// Never embeds raw `reqwest::Error` URLs or the configured `--aqicn-token`.
#[derive(Debug, Error)]
pub enum AqiFetchError {
    /// Failed to build the HTTP client.
    #[error("failed to initialize HTTP client: {0}")]
    ClientBuild(String),
    /// Configured AQICN base URL cannot accept path segments.
    #[error("invalid AQICN base URL: {0}")]
    InvalidBaseUrl(String),
    /// Network or timeout error (URL stripped and token redacted).
    #[error("AQICN request failed: {0}")]
    RequestFailed(String),
    /// Upstream returned a non-200 HTTP status code (including refused 3xx redirects).
    #[error("AQICN returned HTTP status {0}")]
    HttpStatus(u16),
    /// Upstream response exceeded [`MAX_RESPONSE_BYTES`].
    #[error("AQICN response exceeded maximum size of {max_bytes} bytes")]
    ResponseTooLarge {
        /// Hard byte limit enforced by the client.
        max_bytes: usize,
    },
    /// Upstream JSON reported `status: "error"`.
    #[error("AQICN upstream error: {0}")]
    UpstreamError(String),
    /// Upstream JSON could not be parsed or failed strict domain validation.
    #[error("invalid AQICN payload: {0}")]
    InvalidPayload(String),
}

/// Individual pollutant sub-indices from AQICN `iaqi`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Pollutants {
    /// Fine particulate matter (`PM2.5`).
    pub pm25: Option<f64>,
    /// Coarse particulate matter (`PM10`).
    pub pm10: Option<f64>,
    /// Ozone (`O₃`).
    pub o3: Option<f64>,
    /// Nitrogen dioxide (`NO₂`).
    pub no2: Option<f64>,
    /// Sulfur dioxide (`SO₂`).
    pub so2: Option<f64>,
    /// Carbon monoxide (`CO`).
    pub co: Option<f64>,
}

/// Validated air quality reading returned by an [`AqiProvider`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AqiReading {
    /// Overall US EPA AQI reading.
    pub aqi: AqiValue,
    /// Optional dominant pollutant (weather/empty keys mapped to `None`).
    pub dominant_pollutant: Option<Pollutant>,
    /// Optional individual pollutant sub-indices.
    pub pollutants: Pollutants,
    /// Optional upstream station display name.
    pub station_name: Option<String>,
    /// Optional validated `http`/`https` station URL.
    pub station_url: Option<Url>,
    /// Optional station measurement timestamp (`time.iso` with `time.v` fallback).
    pub measured_at: Option<DateTime<Utc>>,
    /// Timestamp when this reading was fetched.
    pub fetched_at: DateTime<Utc>,
}

/// Narrow async provider seam for fetching the latest air quality reading.
#[async_trait]
pub trait AqiProvider: Send + Sync {
    /// Fetch and validate the latest air quality reading.
    async fn fetch(&self) -> Result<AqiReading, AqiFetchError>;
}

/// AQICN HTTP client backed by `reqwest` (`rustls-tls`, no redirects, 256 KiB cap).
pub struct AqicnClient {
    client: reqwest::Client,
    base_url: Url,
    token: AqicnToken,
    location: AqicnLocation,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for AqicnClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AqicnClient")
            .field("base_url", &self.base_url.as_str())
            .field("location", &self.location)
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}

impl AqicnClient {
    /// Construct a production [`AqicnClient`] targeting `https://api.waqi.info`.
    pub fn new(
        token: AqicnToken,
        location: AqicnLocation,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AqiFetchError> {
        let base_url = Url::parse(DEFAULT_BASE_URL)
            .map_err(|_| AqiFetchError::InvalidBaseUrl(DEFAULT_BASE_URL.to_owned()))?;
        Self::with_base_url(base_url, token, location, DEFAULT_TIMEOUT, clock)
    }

    /// Construct an [`AqicnClient`] with an explicit base URL and request timeout.
    pub fn with_base_url(
        base_url: Url,
        token: AqicnToken,
        location: AqicnLocation,
        timeout: Duration,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, AqiFetchError> {
        if base_url.cannot_be_a_base()
            || !matches!(base_url.scheme(), "http" | "https")
            || base_url.host().is_none()
        {
            return Err(AqiFetchError::InvalidBaseUrl(base_url.to_string()));
        }

        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(Policy::none())
            .build()
            .map_err(|err| AqiFetchError::ClientBuild(err.without_url().to_string()))?;

        Ok(Self {
            client,
            base_url,
            token,
            location,
            clock,
        })
    }

    fn build_feed_url(&self) -> Result<Url, AqiFetchError> {
        let mut url = self.base_url.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|()| AqiFetchError::InvalidBaseUrl(self.base_url.to_string()))?;
            segments.pop_if_empty();
            segments.push("feed");
            for segment in self.location.feed_path_segment().split('/') {
                segments.push(segment);
            }
            segments.push("");
        }
        url.set_query(None);
        url.query_pairs_mut()
            .append_pair("token", self.token.as_str());
        Ok(url)
    }
}

#[async_trait]
impl AqiProvider for AqicnClient {
    async fn fetch(&self) -> Result<AqiReading, AqiFetchError> {
        let url = self.build_feed_url()?;
        let mut response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|err| sanitize_reqwest_error(err, self.token.as_str()))?;

        let status = response.status();
        if status != reqwest::StatusCode::OK {
            return Err(AqiFetchError::HttpStatus(status.as_u16()));
        }

        if let Some(content_len) = response.content_length()
            && content_len > MAX_RESPONSE_BYTES as u64
        {
            return Err(AqiFetchError::ResponseTooLarge {
                max_bytes: MAX_RESPONSE_BYTES,
            });
        }

        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| sanitize_reqwest_error(err, self.token.as_str()))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(AqiFetchError::ResponseTooLarge {
                    max_bytes: MAX_RESPONSE_BYTES,
                });
            }
            body.extend_from_slice(&chunk);
        }

        let fetched_at = self.clock.now_utc();
        parse_aqicn_payload(&body, fetched_at)
            .map_err(|err| sanitize_fetch_error(err, self.token.as_str()))
    }
}

fn sanitize_fetch_error(err: AqiFetchError, token: &str) -> AqiFetchError {
    match err {
        AqiFetchError::ClientBuild(msg) => AqiFetchError::ClientBuild(redact_token(&msg, token)),
        AqiFetchError::InvalidBaseUrl(msg) => {
            AqiFetchError::InvalidBaseUrl(redact_token(&msg, token))
        }
        AqiFetchError::RequestFailed(msg) => {
            AqiFetchError::RequestFailed(redact_token(&msg, token))
        }
        AqiFetchError::UpstreamError(msg) => {
            AqiFetchError::UpstreamError(redact_token(&msg, token))
        }
        AqiFetchError::InvalidPayload(msg) => {
            AqiFetchError::InvalidPayload(redact_token(&msg, token))
        }
        AqiFetchError::HttpStatus(code) => AqiFetchError::HttpStatus(code),
        AqiFetchError::ResponseTooLarge { max_bytes } => {
            AqiFetchError::ResponseTooLarge { max_bytes }
        }
    }
}

fn sanitize_reqwest_error(err: reqwest::Error, token: &str) -> AqiFetchError {
    let message = err.without_url().to_string();
    AqiFetchError::RequestFailed(redact_token(&message, token))
}

fn redact_token(text: &str, token: &str) -> String {
    if token.is_empty() {
        return text.to_owned();
    }
    text.replace(token, "[REDACTED]")
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in text.chars().take(max_chars) {
        out.push(ch);
    }
    out
}

#[derive(Deserialize)]
struct RawEnvelope {
    status: String,
    #[serde(default)]
    data: Value,
}

#[derive(Deserialize)]
struct RawData {
    #[serde(default)]
    aqi: Option<Value>,
    #[serde(default)]
    dominentpol: Option<String>,
    #[serde(default)]
    iaqi: Option<RawIaqi>,
    #[serde(default)]
    city: Option<RawCity>,
    #[serde(default)]
    time: Option<RawTime>,
}

#[derive(Deserialize, Default)]
struct RawIaqi {
    #[serde(default)]
    pm25: Option<RawIaqiEntry>,
    #[serde(default)]
    pm10: Option<RawIaqiEntry>,
    #[serde(default)]
    o3: Option<RawIaqiEntry>,
    #[serde(default)]
    no2: Option<RawIaqiEntry>,
    #[serde(default)]
    so2: Option<RawIaqiEntry>,
    #[serde(default)]
    co: Option<RawIaqiEntry>,
}

#[derive(Deserialize)]
struct RawIaqiEntry {
    #[serde(default)]
    v: Option<Value>,
}

#[derive(Deserialize)]
struct RawCity {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

#[derive(Deserialize)]
struct RawTime {
    #[serde(default)]
    iso: Option<String>,
    #[serde(default)]
    v: Option<Value>,
}

/// Pure strict parser for an AQICN `/feed/` JSON response body.
pub fn parse_aqicn_payload(
    bytes: &[u8],
    fetched_at: DateTime<Utc>,
) -> Result<AqiReading, AqiFetchError> {
    let envelope: RawEnvelope = serde_json::from_slice(bytes)
        .map_err(|err| AqiFetchError::InvalidPayload(format!("malformed JSON: {err}")))?;

    match envelope.status.as_str() {
        "ok" => {}
        "error" => {
            let msg = envelope
                .data
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("upstream returned error");
            return Err(AqiFetchError::UpstreamError(truncate_chars(
                msg,
                MAX_UPSTREAM_ERROR_CHARS,
            )));
        }
        other => {
            let truncated = truncate_chars(other, MAX_UPSTREAM_ERROR_CHARS);
            return Err(AqiFetchError::InvalidPayload(format!(
                "unexpected status '{truncated}'"
            )));
        }
    }

    if !envelope.data.is_object() {
        return Err(AqiFetchError::InvalidPayload(
            "missing or non-object data field".to_owned(),
        ));
    }

    let data: RawData = serde_json::from_value(envelope.data)
        .map_err(|err| AqiFetchError::InvalidPayload(format!("invalid data object: {err}")))?;

    let aqi = parse_strict_aqi(data.aqi.as_ref())?;
    let dominant_pollutant = data
        .dominentpol
        .as_deref()
        .and_then(Pollutant::parse_aqicn_key);

    let pollutants = data.iaqi.map_or_else(Pollutants::default, |iaqi| Pollutants {
        pm25: extract_pollutant_value(iaqi.pm25),
        pm10: extract_pollutant_value(iaqi.pm10),
        o3: extract_pollutant_value(iaqi.o3),
        no2: extract_pollutant_value(iaqi.no2),
        so2: extract_pollutant_value(iaqi.so2),
        co: extract_pollutant_value(iaqi.co),
    });

    let (station_name, station_url) = match data.city {
        Some(city) => (
            city.name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            city.url.as_deref().and_then(parse_safe_http_url),
        ),
        None => (None, None),
    };

    let measured_at = data.time.as_ref().and_then(parse_measured_at);

    Ok(AqiReading {
        aqi,
        dominant_pollutant,
        pollutants,
        station_name,
        station_url,
        measured_at,
        fetched_at,
    })
}

fn parse_strict_aqi(value: Option<&Value>) -> Result<AqiValue, AqiFetchError> {
    let Some(Value::Number(num)) = value else {
        return Err(AqiFetchError::InvalidPayload(
            "data.aqi must be an integer".to_owned(),
        ));
    };
    let Some(raw_int) = num.as_i64() else {
        return Err(AqiFetchError::InvalidPayload(
            "data.aqi must be a whole integer without fractional part".to_owned(),
        ));
    };
    AqiValue::try_from_i64(raw_int).ok_or_else(|| {
        AqiFetchError::InvalidPayload(format!("data.aqi value {raw_int} out of valid range"))
    })
}

fn extract_pollutant_value(entry: Option<RawIaqiEntry>) -> Option<f64> {
    let val = entry?.v?.as_f64()?;
    if val.is_finite() && val >= 0.0 {
        Some(if val == 0.0 { 0.0 } else { val })
    } else {
        None
    }
}

fn parse_safe_http_url(raw: &str) -> Option<Url> {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    if matches!(url.scheme(), "http" | "https")
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
    {
        Some(url)
    } else {
        None
    }
}

fn parse_measured_at(time: &RawTime) -> Option<DateTime<Utc>> {
    if let Some(iso) = time.iso.as_deref()
        && let Ok(parsed) = DateTime::parse_from_rfc3339(iso.trim())
    {
        return Some(parsed.with_timezone(&Utc));
    }

    let unix_secs = time.v.as_ref()?.as_i64()?;
    DateTime::from_timestamp(unix_secs, 0)
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    struct FixedClock(DateTime<Utc>);

    impl Clock for FixedClock {
        fn now_utc(&self) -> DateTime<Utc> {
            self.0
        }
    }

    fn fixed_now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0)
            .single()
            .expect("valid datetime")
    }

    async fn spawn_one_shot_server(raw_response: Vec<u8>) -> (Url, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut req_buf = vec![0u8; 4096];
            let n = stream.read(&mut req_buf).await.expect("read request");
            let request_text = String::from_utf8_lossy(&req_buf[..n]).into_owned();
            let _ = stream.write_all(&raw_response).await;
            let _ = stream.shutdown().await;
            request_text
        });
        let url = Url::parse(&format!("http://{addr}")).expect("valid loopback url");
        (url, handle)
    }

    #[test]
    fn parses_full_valid_payload_with_extra_unknown_fields() {
        let json = br#"{
            "status": "ok",
            "extra_top_level": 123,
            "data": {
                "aqi": 128,
                "idx": 1451,
                "dominentpol": "pm25",
                "unknown_nested": {"a": [1, 2, 3]},
                "city": {
                    "name": "  Beijing US Embassy  ",
                    "url": "https://aqicn.org/city/beijing/us-embassy/",
                    "geo": [39.95, 116.46]
                },
                "iaqi": {
                    "pm25": {"v": 128},
                    "pm10": {"v": 85.5},
                    "o3": {"v": 42},
                    "no2": {"v": 18.2},
                    "so2": {"v": 4},
                    "co": {"v": 0.9},
                    "t": {"v": 23.1},
                    "h": {"v": 55}
                },
                "time": {
                    "s": "2026-06-01 19:00:00",
                    "tz": "+08:00",
                    "v": 1780311600,
                    "iso": "2026-06-01T19:00:00+08:00"
                }
            }
        }"#;

        let fetched = fixed_now();
        let reading = parse_aqicn_payload(json, fetched).expect("valid payload");
        assert_eq!(reading.aqi, AqiValue::new(128));
        assert_eq!(reading.dominant_pollutant, Some(Pollutant::Pm25));
        assert_eq!(reading.pollutants.pm25, Some(128.0));
        assert_eq!(reading.pollutants.pm10, Some(85.5));
        assert_eq!(reading.pollutants.o3, Some(42.0));
        assert_eq!(reading.pollutants.no2, Some(18.2));
        assert_eq!(reading.pollutants.so2, Some(4.0));
        assert_eq!(reading.pollutants.co, Some(0.9));
        assert_eq!(reading.station_name.as_deref(), Some("Beijing US Embassy"));
        assert_eq!(
            reading.station_url.as_ref().map(Url::as_str),
            Some("https://aqicn.org/city/beijing/us-embassy/")
        );
        assert_eq!(
            reading.measured_at,
            Some(
                Utc.with_ymd_and_hms(2026, 6, 1, 11, 0, 0)
                    .single()
                    .expect("utc")
            )
        );
        assert_eq!(reading.fetched_at, fetched);
    }

    #[test]
    fn handles_missing_iaqi_time_fallback_and_weather_dominentpol() {
        // Fallback to time.v when time.iso is missing, missing iaqi, weather dominentpol.
        let json = br#"{
            "status": "ok",
            "data": {
                "aqi": 45,
                "dominentpol": "t",
                "time": { "v": 1780311600 }
            }
        }"#;
        let reading = parse_aqicn_payload(json, fixed_now()).expect("valid");
        assert_eq!(reading.aqi, AqiValue::new(45));
        assert_eq!(reading.dominant_pollutant, None);
        assert_eq!(reading.pollutants, Pollutants::default());
        assert_eq!(
            reading.measured_at,
            DateTime::from_timestamp(1_780_311_600, 0)
        );

        // Empty and other weather dominentpol keys -> None; missing both timestamps -> None;
        // negative/non-numeric iaqi entries ignored cleanly.
        for dom in ["", "h", "w", "dew"] {
            let payload = format!(
                r#"{{"status":"ok","data":{{"aqi":0,"dominentpol":"{dom}","iaqi":{{"pm25":{{"v":-1}},"o3":{{"v":"-"}}}}}}}}"#
            );
            let r = parse_aqicn_payload(payload.as_bytes(), fixed_now()).expect("valid");
            assert_eq!(r.dominant_pollutant, None, "dom={dom}");
            assert_eq!(r.pollutants, Pollutants::default());
            assert_eq!(r.measured_at, None);
        }
    }

    #[test]
    fn filters_unsafe_station_urls_and_keeps_valid_http_https() {
        for unsafe_url in [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "https://user:pass@aqicn.org/",
            "https://aqicn.org/bad\nurl",
            "not a url",
        ] {
            let payload = serde_json::json!({
                "status": "ok",
                "data": {
                    "aqi": 55,
                    "city": { "name": "Station", "url": unsafe_url }
                }
            });
            let bytes = serde_json::to_vec(&payload).expect("serialize");
            let r = parse_aqicn_payload(&bytes, fixed_now()).expect("valid");
            assert_eq!(r.station_url, None, "should reject {unsafe_url:?}");
        }

        let valid_payload = serde_json::json!({
            "status": "ok",
            "data": {
                "aqi": 55,
                "city": { "name": "Station", "url": "https://aqicn.org/city/shanghai/" }
            }
        });
        let bytes = serde_json::to_vec(&valid_payload).expect("serialize");
        let r = parse_aqicn_payload(&bytes, fixed_now()).expect("valid");
        assert_eq!(
            r.station_url.as_ref().map(Url::as_str),
            Some("https://aqicn.org/city/shanghai/")
        );
    }

    #[test]
    fn rejects_invalid_aqi_values_and_upstream_errors() {
        for bad in [
            r#"{"status":"ok","data":{"aqi":"-"}}"#,
            r#"{"status":"ok","data":{"aqi":-5}}"#,
            r#"{"status":"ok","data":{"aqi":123.5}}"#,
            r#"{"status":"ok","data":{"aqi":70000}}"#,
            r#"{"status":"ok","data":{"aqi":null}}"#,
            r#"{"status":"ok","data":{}}"#,
            r#"{"status":"unknown","data":{"aqi":50}}"#,
            r#"{"status":"ok","data":"not-an-object"}"#,
            "not-json",
        ] {
            let err = parse_aqicn_payload(bad.as_bytes(), fixed_now())
                .expect_err("should reject invalid payload");
            assert!(
                matches!(err, AqiFetchError::InvalidPayload(_)),
                "expected InvalidPayload for {bad}, got {err:?}"
            );
        }

        let long_status = "x".repeat(MAX_UPSTREAM_ERROR_CHARS + 100);
        let long_status_payload = format!(r#"{{"status":"{long_status}","data":{{}}}}"#);
        let long_err = parse_aqicn_payload(long_status_payload.as_bytes(), fixed_now())
            .expect_err("oversized unknown status must fail");
        assert!(matches!(long_err, AqiFetchError::InvalidPayload(_)));
        assert!(long_err.to_string().len() < MAX_UPSTREAM_ERROR_CHARS + 64);

        let err = parse_aqicn_payload(
            br#"{"status":"error","data":"Invalid key"}"#,
            fixed_now(),
        )
        .expect_err("upstream error");
        assert!(matches!(err, AqiFetchError::UpstreamError(ref m) if m == "Invalid key"));
    }

    #[tokio::test]
    async fn wire_client_builds_expected_paths_and_parses_response() {
        let body = r#"{"status":"ok","data":{"aqi":112,"dominentpol":"pm25"}}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );

        for (loc, expected_path) in [
            (AqicnLocation::StationId(1451), "/feed/@1451/?token=tok_wire"),
            (
                AqicnLocation::Geo {
                    lat: 39.9,
                    lon: 116.4,
                },
                "/feed/geo:39.9;116.4/?token=tok_wire",
            ),
            (
                AqicnLocation::Slug("china/beijing".to_owned()),
                "/feed/china/beijing/?token=tok_wire",
            ),
        ] {
            let (base_url, handle) = spawn_one_shot_server(response.as_bytes().to_vec()).await;
            let client = AqicnClient::with_base_url(
                base_url,
                AqicnToken::parse("tok_wire").expect("token"),
                loc,
                Duration::from_secs(5),
                Arc::new(FixedClock(fixed_now())),
            )
            .expect("client");

            let reading = client.fetch().await.expect("fetch ok");
            assert_eq!(reading.aqi, AqiValue::new(112));
            let req = handle.await.expect("server join");
            let first_line = req.lines().next().unwrap_or("");
            assert!(
                first_line.starts_with(&format!("GET {expected_path} HTTP/")),
                "unexpected request line: {first_line:?}"
            );
        }
    }

    #[tokio::test]
    async fn wire_client_enforces_256kib_cap_for_content_length_and_chunked() {
        // Exact 256 KiB valid JSON (padded with trailing spaces) succeeds.
        let prefix = br#"{"status":"ok","data":{"aqi":77}}"#;
        let mut exact_body = Vec::with_capacity(MAX_RESPONSE_BYTES);
        exact_body.extend_from_slice(prefix);
        exact_body.resize(MAX_RESPONSE_BYTES, b' ');
        let mut exact_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            exact_body.len()
        )
        .into_bytes();
        exact_resp.extend_from_slice(&exact_body);

        let (base_url, _) = spawn_one_shot_server(exact_resp).await;
        let client = AqicnClient::with_base_url(
            base_url,
            AqicnToken::parse("tok_cap").expect("token"),
            AqicnLocation::StationId(1),
            Duration::from_secs(5),
            Arc::new(FixedClock(fixed_now())),
        )
        .expect("client");
        let reading = client.fetch().await.expect("exact 256 KiB should succeed");
        assert_eq!(reading.aqi, AqiValue::new(77));

        // 256 KiB + 1 via Content-Length is rejected immediately.
        let cl_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_RESPONSE_BYTES + 1
        );
        let (base_url, _) = spawn_one_shot_server(cl_resp.into_bytes()).await;
        let client = AqicnClient::with_base_url(
            base_url,
            AqicnToken::parse("tok_cap").expect("token"),
            AqicnLocation::StationId(1),
            Duration::from_secs(5),
            Arc::new(FixedClock(fixed_now())),
        )
        .expect("client");
        assert!(matches!(
            client.fetch().await,
            Err(AqiFetchError::ResponseTooLarge {
                max_bytes: MAX_RESPONSE_BYTES
            })
        ));

        // 256 KiB + 1 via chunked transfer encoding (no Content-Length) is rejected while streaming.
        let chunk_size = 64 * 1024;
        let mut chunked_resp =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for _ in 0..4 {
            chunked_resp.extend_from_slice(format!("{chunk_size:x}\r\n").as_bytes());
            chunked_resp.extend(std::iter::repeat_n(b' ', chunk_size));
            chunked_resp.extend_from_slice(b"\r\n");
        }
        chunked_resp.extend_from_slice(b"1\r\n \r\n0\r\n\r\n");

        let (base_url, _) = spawn_one_shot_server(chunked_resp).await;
        let client = AqicnClient::with_base_url(
            base_url,
            AqicnToken::parse("tok_cap").expect("token"),
            AqicnLocation::StationId(1),
            Duration::from_secs(5),
            Arc::new(FixedClock(fixed_now())),
        )
        .expect("client");
        assert!(matches!(
            client.fetch().await,
            Err(AqiFetchError::ResponseTooLarge {
                max_bytes: MAX_RESPONSE_BYTES
            })
        ));
    }

    #[tokio::test]
    async fn wire_client_refuses_redirects_and_never_leaks_token_in_errors() {
        let secret_token = "SUPER_SECRET_AQICN_TOKEN_987654321";

        // 1. HTTP 302 redirect is refused (not followed).
        let redirect_resp =
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec();
        let (base_url, _) = spawn_one_shot_server(redirect_resp).await;
        let client = AqicnClient::with_base_url(
            base_url,
            AqicnToken::parse(secret_token).expect("token"),
            AqicnLocation::StationId(1),
            Duration::from_secs(5),
            Arc::new(FixedClock(fixed_now())),
        )
        .expect("client");
        let err = client.fetch().await.expect_err("302 must fail");
        assert!(matches!(err, AqiFetchError::HttpStatus(302)));
        assert!(!format!("{err}").contains(secret_token));
        assert!(!format!("{err:?}").contains(secret_token));
        assert!(!format!("{client:?}").contains(secret_token));

        // 2. Timeout error never leaks token.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let stall_addr = listener.local_addr().expect("addr");
        let _stall_handle = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept");
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let stall_url = Url::parse(&format!("http://{stall_addr}")).expect("url");
        let timeout_client = AqicnClient::with_base_url(
            stall_url,
            AqicnToken::parse(secret_token).expect("token"),
            AqicnLocation::StationId(1),
            Duration::from_millis(100),
            Arc::new(FixedClock(fixed_now())),
        )
        .expect("client");
        let err = timeout_client.fetch().await.expect_err("timeout must fail");
        assert!(matches!(err, AqiFetchError::RequestFailed(_)));
        assert!(!format!("{err}").contains(secret_token));
        assert!(!format!("{err:?}").contains(secret_token));

        // 3. Connection refused error never leaks token.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let closed_addr = closed_listener.local_addr().expect("addr");
        drop(closed_listener);
        let closed_url = Url::parse(&format!("http://{closed_addr}")).expect("url");
        let refused_client = AqicnClient::with_base_url(
            closed_url,
            AqicnToken::parse(secret_token).expect("token"),
            AqicnLocation::StationId(1),
            Duration::from_secs(5),
            Arc::new(FixedClock(fixed_now())),
        )
        .expect("client");
        let err = refused_client
            .fetch()
            .await
            .expect_err("connection refused must fail");
        assert!(matches!(err, AqiFetchError::RequestFailed(_)));
        assert!(!format!("{err}").contains(secret_token));
        assert!(!format!("{err:?}").contains(secret_token));

        // 4. Upstream error echoing token is redacted.
        let echo_body = format!(r#"{{"status":"error","data":"Invalid key: {secret_token}"}}"#);
        let echo_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{echo_body}",
            echo_body.len()
        );
        let (echo_url, _) = spawn_one_shot_server(echo_resp.into_bytes()).await;
        let echo_client = AqicnClient::with_base_url(
            echo_url,
            AqicnToken::parse(secret_token).expect("token"),
            AqicnLocation::StationId(1),
            Duration::from_secs(5),
            Arc::new(FixedClock(fixed_now())),
        )
        .expect("client");
        let err = echo_client
            .fetch()
            .await
            .expect_err("upstream error must fail");
        assert!(matches!(err, AqiFetchError::UpstreamError(_)));
        assert!(!format!("{err}").contains(secret_token));
        assert!(!format!("{err:?}").contains(secret_token));
    }
}
