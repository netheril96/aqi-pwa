//! VAPID key management, subscription validation, SSRF protection, and iOS Declarative Web Push sender.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::rand_core::OsRng;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use url::{Host, Url};
use web_push::{
    ContentEncoding, SubscriptionInfo, Urgency, VapidSignatureBuilder, WebPushMessageBuilder,
    request_builder,
};

use crate::config::{PollInterval, PublicUrl, VapidSubject};
use crate::domain::NotificationCopy;

/// W3C Declarative Web Push protocol marker (`"web_push": 8030`).
pub const DECLARATIVE_WEB_PUSH_MARKER: u16 = 8030;
/// Declarative Web Push `Content-Type` header value.
pub const DECLARATIVE_CONTENT_TYPE: &str = "application/notification+json";
/// Default notification tag used for AQI updates.
pub const DEFAULT_NOTIFICATION_TAG: &str = "home-aqi";
/// Notification language code.
pub const NOTIFICATION_LANG_ZH_CN: &str = "zh-CN";
/// Per-request outbound push HTTP timeout.
pub const PUSH_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Minimum Web Push TTL in seconds (30 minutes).
pub const MIN_PUSH_TTL_SECS: u32 = 1_800;
/// Maximum Web Push TTL in seconds (2 hours).
pub const MAX_PUSH_TTL_SECS: u32 = 7_200;

/// Errors raised during VAPID key handling, client initialization, or DNS filtering.
#[derive(Debug, Error)]
pub enum PushError {
    /// Failed to generate or serialize a P-256 VAPID key pair.
    #[error("failed to generate VAPID key pair: {0}")]
    KeyGeneration(String),
    /// Stored or supplied VAPID key pair failed cryptographic validation.
    #[error("invalid VAPID key pair: {0}")]
    InvalidVapidKey(String),
    /// Failed to construct the outbound HTTP push client.
    #[error("failed to initialize push HTTP client: {0}")]
    ClientBuild(String),
    /// DNS resolution returned no addresses or included a non-globally-routable IP.
    #[error("push endpoint resolved to disallowed IP address")]
    DisallowedResolvedIp,
}

/// Validation errors for untrusted client push subscription payloads.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PushValidationError {
    /// Push endpoint URL failed scheme, hostname, or SSRF IP checks.
    #[error("invalid push endpoint: {0}")]
    InvalidEndpoint(String),
    /// `p256dh` public key was not valid base64url or not a 65-byte on-curve P-256 point.
    #[error("invalid p256dh public key: {0}")]
    InvalidP256dh(String),
    /// `auth` secret was not valid base64url or not exactly 16 bytes.
    #[error("invalid auth secret: {0}")]
    InvalidAuth(String),
}

/// ECDSA P-256 VAPID key pair with redacted `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct VapidKeyPair {
    private_key_pem: String,
    public_key_b64: String,
}

impl fmt::Debug for VapidKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VapidKeyPair")
            .field("private_key_pem", &"[REDACTED]")
            .field("public_key_b64", &self.public_key_b64)
            .finish()
    }
}

impl VapidKeyPair {
    /// Generate a fresh ECDSA P-256 VAPID key pair using OS CSPRNG.
    pub fn generate() -> Result<Self, PushError> {
        let signing_key = SigningKey::random(&mut OsRng);
        let pem = signing_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|err| PushError::KeyGeneration(err.to_string()))?;
        let public_key_b64 = encode_uncompressed_public_key(&signing_key);
        Self::from_parts(pem.to_string(), public_key_b64)
    }

    /// Validate a PEM private key and its matching base64url uncompressed public key.
    pub fn from_parts(private_key_pem: String, public_key_b64: String) -> Result<Self, PushError> {
        let signing_key = SigningKey::from_pkcs8_pem(&private_key_pem)
            .map_err(|err| PushError::InvalidVapidKey(format!("invalid PKCS#8 PEM: {err}")))?;
        let expected_public_b64 = encode_uncompressed_public_key(&signing_key);
        if public_key_b64 != expected_public_b64 {
            return Err(PushError::InvalidVapidKey(
                "stored public key does not match private key".to_owned(),
            ));
        }

        // Verify `web-push` can also parse the PEM for signing.
        VapidSignatureBuilder::from_pem_no_sub(private_key_pem.as_bytes()).map_err(|err| {
            PushError::InvalidVapidKey(format!("web-push rejected private key PEM: {err}"))
        })?;

        Ok(Self {
            private_key_pem,
            public_key_b64,
        })
    }

    /// Borrow the PKCS#8 PEM private key (for signing and `0600` persistence only).
    #[must_use]
    pub fn private_key_pem(&self) -> &str {
        &self.private_key_pem
    }

    /// Borrow the URL-safe base64 (no-pad) 65-byte uncompressed P-256 public key.
    #[must_use]
    pub fn public_key_b64(&self) -> &str {
        &self.public_key_b64
    }
}

fn encode_uncompressed_public_key(signing_key: &SigningKey) -> String {
    let encoded = signing_key.verifying_key().to_encoded_point(false);
    URL_SAFE_NO_PAD.encode(encoded.as_bytes())
}

/// Return `true` only if `ip` is globally routable on the public internet.
#[must_use]
pub const fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_globally_routable_ipv4(v4),
        IpAddr::V6(v6) => is_globally_routable_ipv6(v6),
    }
}

const fn is_globally_routable_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    if a == 0 // 0.0.0.0/8 ("this network", includes unspecified 0.0.0.0)
        || ip.is_loopback() // 127.0.0.0/8
        || ip.is_private() // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local() // 169.254.0.0/16
        || ip.is_broadcast() // 255.255.255.255
        || ip.is_multicast() // 224.0.0.0/4
        || ip.is_documentation() // 192.0.2/24, 198.51.100/24, 203.0.113/24
        || (a == 100 && b >= 64 && b <= 127) // CGNAT 100.64.0.0/10
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments 192.0.0.0/24
        || (a == 198 && (b == 18 || b == 19)) // Benchmarking 198.18.0.0/15
        || a >= 240 // Reserved / future use 240.0.0.0/4
    {
        return false;
    }
    true
}

const fn is_globally_routable_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_globally_routable_ipv4(v4);
    }
    let s = ip.segments();
    // Only Global Unicast space (2000::/3) is globally routable.
    // This excludes ::, ::1, fc00::/7 (ULA), fe80::/10 (link-local), fec0::/10,
    // ff00::/8 (multicast), 100::/64 (discard), 64:ff9b::/96 (NAT64), and ::a.b.c.d.
    if (s[0] & 0xe000) != 0x2000 {
        return false;
    }
    // Exclude IPv6 documentation prefix 2001:db8::/32.
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return false;
    }
    // Exclude benchmarking 2001:2::/48.
    if s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000 {
        return false;
    }
    true
}

/// Validated HTTPS push service endpoint URL (SSRF-hardened).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PushEndpoint(String);

impl PushEndpoint {
    /// Parse and validate a push service endpoint URL.
    pub fn parse(raw: &str) -> Result<Self, PushValidationError> {
        if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(PushValidationError::InvalidEndpoint(
                "endpoint must not be empty or contain whitespace/control characters".to_owned(),
            ));
        }

        let url = Url::parse(raw)
            .map_err(|_| PushValidationError::InvalidEndpoint("malformed URL".to_owned()))?;

        if url.scheme() != "https" {
            return Err(PushValidationError::InvalidEndpoint(
                "endpoint must use https://".to_owned(),
            ));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(PushValidationError::InvalidEndpoint(
                "endpoint must not contain embedded credentials".to_owned(),
            ));
        }

        match url.host() {
            None => {
                return Err(PushValidationError::InvalidEndpoint(
                    "endpoint missing host".to_owned(),
                ));
            }
            Some(Host::Ipv4(ip)) => {
                if !is_globally_routable_ip(IpAddr::V4(ip)) {
                    return Err(PushValidationError::InvalidEndpoint(
                        "IPv4 endpoint must be globally routable".to_owned(),
                    ));
                }
            }
            Some(Host::Ipv6(ip)) => {
                if !is_globally_routable_ip(IpAddr::V6(ip)) {
                    return Err(PushValidationError::InvalidEndpoint(
                        "IPv6 endpoint must be globally routable".to_owned(),
                    ));
                }
            }
            Some(Host::Domain(domain)) => {
                let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
                let tld = normalized.rsplit('.').next();
                if normalized.is_empty()
                    || !normalized.contains('.')
                    || normalized.starts_with('.')
                    || normalized.contains("..")
                    || normalized == "localhost"
                    || matches!(tld, Some("localhost" | "local" | "internal"))
                {
                    return Err(PushValidationError::InvalidEndpoint(
                        "endpoint host must be a public multi-label domain".to_owned(),
                    ));
                }
            }
        }

        Ok(Self(url.to_string()))
    }

    /// Borrow the validated endpoint URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Construct a loopback test endpoint bypassing SSRF checks (unit tests only).
    #[cfg(test)]
    #[must_use]
    pub fn new_unchecked_for_test(url: &Url) -> Self {
        Self(url.as_str().to_owned())
    }
}

impl Serialize for PushEndpoint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PushEndpoint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Validated URL-safe base64 (canonical unpadded) 65-byte on-curve P-256 public key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct P256PublicKeyB64(String);

impl P256PublicKeyB64 {
    /// Parse, decode, and cryptographically verify a `p256dh` subscriber public key.
    pub fn parse(raw: &str) -> Result<Self, PushValidationError> {
        let decoded = decode_b64url_optional_pad(raw).map_err(PushValidationError::InvalidP256dh)?;
        if decoded.len() != 65 || decoded[0] != 0x04 {
            return Err(PushValidationError::InvalidP256dh(
                "must be a 65-byte uncompressed SEC1 P-256 public key".to_owned(),
            ));
        }
        p256::PublicKey::from_sec1_bytes(&decoded).map_err(|_| {
            PushValidationError::InvalidP256dh("point is not on the P-256 curve".to_owned())
        })?;
        Ok(Self(URL_SAFE_NO_PAD.encode(&decoded)))
    }

    /// Borrow the canonical unpadded base64url representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for P256PublicKeyB64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for P256PublicKeyB64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Validated URL-safe base64 (canonical unpadded) 16-byte Web Push authentication secret.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthSecretB64(String);

impl AuthSecretB64 {
    /// Parse and validate a 16-byte `auth` secret.
    pub fn parse(raw: &str) -> Result<Self, PushValidationError> {
        let decoded = decode_b64url_optional_pad(raw).map_err(PushValidationError::InvalidAuth)?;
        if decoded.len() != 16 {
            return Err(PushValidationError::InvalidAuth(
                "must decode to exactly 16 bytes".to_owned(),
            ));
        }
        Ok(Self(URL_SAFE_NO_PAD.encode(&decoded)))
    }

    /// Borrow the canonical unpadded base64url representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for AuthSecretB64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for AuthSecretB64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

fn decode_b64url_optional_pad(raw: &str) -> Result<Vec<u8>, String> {
    if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("must not be empty or contain whitespace/control characters".to_owned());
    }
    let unpadded = raw.trim_end_matches('=');
    let pad_count = raw.len().saturating_sub(unpadded.len());
    if pad_count > 2 || unpadded.is_empty() {
        return Err("invalid base64url padding".to_owned());
    }
    URL_SAFE_NO_PAD
        .decode(unpadded)
        .map_err(|err| format!("invalid base64url encoding: {err}"))
}

/// Validated browser push subscription tuple (`endpoint`, `p256dh`, `auth`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PushSubscription {
    /// Validated HTTPS push service endpoint.
    pub endpoint: PushEndpoint,
    /// Validated 65-byte on-curve P-256 public key.
    pub p256dh: P256PublicKeyB64,
    /// Validated 16-byte authentication secret.
    pub auth: AuthSecretB64,
}

/// Custom `reqwest` DNS resolver rejecting any resolution containing a non-globally-routable IP.
#[derive(Debug, Default, Clone, Copy)]
pub struct PublicIpOnlyResolver;

impl Resolve for PublicIpOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .collect();
            let valid = filter_globally_routable_addrs(resolved)
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?;
            let addrs: Addrs = Box::new(valid.into_iter());
            Ok(addrs)
        })
    }
}

fn filter_globally_routable_addrs(addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, PushError> {
    if addrs.is_empty() || addrs.iter().any(|addr| !is_globally_routable_ip(addr.ip())) {
        return Err(PushError::DisallowedResolvedIp);
    }
    Ok(addrs)
}

/// Declarative Web Push notification body fields (W3C Push API PR #402 / Safari 18.5+).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclarativeNotification {
    /// Notification title.
    pub title: String,
    /// Notification body text.
    pub body: String,
    /// Destination HTTPS URL opened when tapping the notification.
    pub navigate: String,
    /// Replacement tag so updates coalesce cleanly.
    pub tag: String,
    /// BCP 47 language tag (`"zh-CN"`).
    pub lang: String,
}

/// Top-level iOS Declarative Web Push JSON payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclarativePushPayload {
    /// Mandatory Declarative Web Push marker (`8030`).
    pub web_push: u16,
    /// Notification display payload.
    pub notification: DeclarativeNotification,
    /// Optional Home Screen app badge count (omitted when `None`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_badge: Option<u16>,
}

impl DeclarativePushPayload {
    /// Construct a [`DeclarativePushPayload`] from rendered [`NotificationCopy`].
    #[must_use]
    pub fn from_copy(copy: NotificationCopy, navigate: &PublicUrl, tag: &str) -> Self {
        Self {
            web_push: DECLARATIVE_WEB_PUSH_MARKER,
            notification: DeclarativeNotification {
                title: copy.title,
                body: copy.body,
                navigate: navigate.as_str().to_owned(),
                tag: tag.to_owned(),
                lang: NOTIFICATION_LANG_ZH_CN.to_owned(),
            },
            app_badge: copy.app_badge,
        }
    }
}

/// RFC 8030 Web Push urgency level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushUrgency {
    /// Normal urgency (e.g. improvement/recovery or test notifications).
    Normal,
    /// High urgency (e.g. worsening air quality alert).
    High,
}

/// Result of attempting to deliver a push notification to one subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushOutcome {
    /// Push service accepted the encrypted notification (`2xx`).
    Delivered,
    /// Push service reported the subscription is expired or invalid (`404` / `410`).
    SubscriptionGone,
    /// Transient HTTP, DNS, encryption, or network error.
    TransientError(String),
}

/// Narrow async seam for delivering Declarative Web Push notifications.
#[async_trait]
pub trait PushSender: Send + Sync {
    /// Encrypt, sign, and send `payload` to `sub`.
    async fn send(
        &self,
        sub: &PushSubscription,
        payload: &DeclarativePushPayload,
        urgency: PushUrgency,
    ) -> PushOutcome;
}

/// Production iOS Declarative Web Push sender backed by `web-push` + `reqwest`/`rustls`.
pub struct WebPushSender {
    client: reqwest::Client,
    vapid_key: VapidKeyPair,
    vapid_subject: VapidSubject,
    ttl_secs: u32,
}

impl fmt::Debug for WebPushSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebPushSender")
            .field("vapid_key", &self.vapid_key)
            .field("vapid_subject", &self.vapid_subject)
            .field("ttl_secs", &self.ttl_secs)
            .finish_non_exhaustive()
    }
}

impl WebPushSender {
    /// Construct a production [`WebPushSender`] with DNS SSRF protection and no redirects.
    pub fn new(
        vapid_key: VapidKeyPair,
        vapid_subject: VapidSubject,
        poll_interval: PollInterval,
    ) -> Result<Self, PushError> {
        let client = reqwest::Client::builder()
            .timeout(PUSH_REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .dns_resolver(Arc::new(PublicIpOnlyResolver))
            .build()
            .map_err(|err| PushError::ClientBuild(err.without_url().to_string()))?;

        Ok(Self {
            client,
            vapid_key,
            vapid_subject,
            ttl_secs: compute_bounded_ttl(poll_interval),
        })
    }

    /// Return the bounded RFC 8030 `TTL` in seconds used for outgoing notifications.
    #[must_use]
    pub const fn ttl_secs(&self) -> u32 {
        self.ttl_secs
    }

    /// Construct a loopback wire-test sender bypassing the public-IP DNS resolver (unit tests only).
    #[cfg(test)]
    fn new_for_loopback_test(
        vapid_key: VapidKeyPair,
        vapid_subject: VapidSubject,
        poll_interval: PollInterval,
    ) -> Result<Self, PushError> {
        let client = reqwest::Client::builder()
            .timeout(PUSH_REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .build()
            .map_err(|err| PushError::ClientBuild(err.without_url().to_string()))?;

        Ok(Self {
            client,
            vapid_key,
            vapid_subject,
            ttl_secs: compute_bounded_ttl(poll_interval),
        })
    }

    fn build_reqwest_request(
        &self,
        sub: &PushSubscription,
        payload: &DeclarativePushPayload,
        urgency: PushUrgency,
    ) -> Result<reqwest::Request, String> {
        let subscription_info = SubscriptionInfo::new(
            sub.endpoint.as_str(),
            sub.p256dh.as_str(),
            sub.auth.as_str(),
        );
        let payload_json =
            serde_json::to_vec(payload).map_err(|err| format!("payload serialization failed: {err}"))?;

        let mut msg_builder = WebPushMessageBuilder::new(&subscription_info);
        msg_builder.set_payload(ContentEncoding::Aes128Gcm, &payload_json);
        msg_builder.set_ttl(self.ttl_secs);
        msg_builder.set_urgency(match urgency {
            PushUrgency::Normal => Urgency::Normal,
            PushUrgency::High => Urgency::High,
        });

        let mut sig_builder = VapidSignatureBuilder::from_pem(
            self.vapid_key.private_key_pem().as_bytes(),
            &subscription_info,
        )
        .map_err(|err| format!("VAPID signer init failed: {err}"))?;
        sig_builder.add_claim("sub", self.vapid_subject.as_str());
        let signature = sig_builder
            .build()
            .map_err(|err| format!("VAPID signing failed: {err}"))?;
        msg_builder.set_vapid_signature(signature);

        let message = msg_builder
            .build()
            .map_err(|err| format!("Web Push encryption failed: {err}"))?;
        let raw_req = request_builder::build_request::<Vec<u8>>(message);

        let uri = raw_req.uri().to_string();
        let mut req_builder = self.client.post(uri);

        for (name, value) in raw_req.headers() {
            let name_lower = name.as_str();
            if name_lower.eq_ignore_ascii_case("content-type")
                || name_lower.eq_ignore_ascii_case("content-length")
            {
                continue;
            }
            let reqwest_name = HeaderName::from_bytes(name.as_str().as_bytes())
                .map_err(|err| format!("invalid header name '{name_lower}': {err}"))?;
            let reqwest_value = HeaderValue::from_bytes(value.as_bytes())
                .map_err(|err| format!("invalid header value for '{name_lower}': {err}"))?;
            req_builder = req_builder.header(reqwest_name, reqwest_value);
        }

        req_builder = req_builder
            .header(CONTENT_TYPE, HeaderValue::from_static(DECLARATIVE_CONTENT_TYPE))
            .body(raw_req.into_body());

        req_builder
            .build()
            .map_err(|err| format!("failed to build HTTP push request: {}", err.without_url()))
    }
}

#[async_trait]
impl PushSender for WebPushSender {
    async fn send(
        &self,
        sub: &PushSubscription,
        payload: &DeclarativePushPayload,
        urgency: PushUrgency,
    ) -> PushOutcome {
        let req = match self.build_reqwest_request(sub, payload, urgency) {
            Ok(req) => req,
            Err(msg) => return PushOutcome::TransientError(msg),
        };

        let response = match self.client.execute(req).await {
            Ok(resp) => resp,
            Err(err) => return PushOutcome::TransientError(err.without_url().to_string()),
        };

        let status = response.status();
        if status.is_success() {
            PushOutcome::Delivered
        } else if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::GONE {
            PushOutcome::SubscriptionGone
        } else {
            PushOutcome::TransientError(format!("push service returned HTTP {}", status.as_u16()))
        }
    }
}

/// Compute bounded Web Push TTL from poll interval (`(2 * poll_interval).clamp(1800, 7200)`).
#[must_use]
pub fn compute_bounded_ttl(poll_interval: PollInterval) -> u32 {
    let doubled = poll_interval.as_secs().saturating_mul(2);
    let clamped = doubled.clamp(u64::from(MIN_PUSH_TTL_SECS), u64::from(MAX_PUSH_TTL_SECS));
    u32::try_from(clamped).unwrap_or(MAX_PUSH_TTL_SECS)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::domain::{AlertDirection, AqiTier, AqiValue, NotifiedLevel, Pollutant, build_alert_copy, build_test_copy};
    use crate::config::MinAlertTier;

    use super::*;

    fn generate_valid_p256dh_b64() -> String {
        let sk = SigningKey::random(&mut OsRng);
        URL_SAFE_NO_PAD.encode(sk.verifying_key().to_encoded_point(false).as_bytes())
    }

    fn generate_valid_auth_b64() -> String {
        URL_SAFE_NO_PAD.encode([0x42u8; 16])
    }

    #[test]
    fn vapid_keypair_generates_roundtrips_validates_and_redacts_debug() {
        let key = VapidKeyPair::generate().expect("generate vapid");
        assert!(key.private_key_pem().contains("BEGIN PRIVATE KEY"));
        let decoded_pub = URL_SAFE_NO_PAD
            .decode(key.public_key_b64())
            .expect("valid b64url");
        assert_eq!(decoded_pub.len(), 65);
        assert_eq!(decoded_pub[0], 0x04);

        let reloaded = VapidKeyPair::from_parts(
            key.private_key_pem().to_owned(),
            key.public_key_b64().to_owned(),
        )
        .expect("round-trip valid");
        assert_eq!(reloaded, key);

        let dbg = format!("{key:?}");
        assert!(!dbg.contains("BEGIN PRIVATE KEY"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains(key.public_key_b64()));

        // Mismatched public key is rejected.
        let other = VapidKeyPair::generate().expect("other vapid");
        assert!(matches!(
            VapidKeyPair::from_parts(
                key.private_key_pem().to_owned(),
                other.public_key_b64().to_owned()
            ),
            Err(PushError::InvalidVapidKey(_))
        ));

        // Corrupt PEM is rejected.
        assert!(matches!(
            VapidKeyPair::from_parts("not a pem".to_owned(), key.public_key_b64().to_owned()),
            Err(PushError::InvalidVapidKey(_))
        ));
    }

    #[test]
    fn globally_routable_ip_filter_blocks_all_private_and_special_ranges() {
        let public_ips = [
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V4(Ipv4Addr::new(17, 253, 144, 10)),
            IpAddr::V6("2606:4700:4700::1111".parse::<Ipv6Addr>().expect("v6")),
            IpAddr::V6("2001:4860:4860::8888".parse::<Ipv6Addr>().expect("v6")),
            IpAddr::V6("::ffff:1.1.1.1".parse::<Ipv6Addr>().expect("v6")),
        ];
        for ip in public_ips {
            assert!(is_globally_routable_ip(ip), "expected public IP: {ip}");
        }

        let blocked_ips = [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(0, 1, 2, 3)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6("fc00::1".parse::<Ipv6Addr>().expect("v6")),
            IpAddr::V6("fd12:3456::1".parse::<Ipv6Addr>().expect("v6")),
            IpAddr::V6("fe80::1".parse::<Ipv6Addr>().expect("v6")),
            IpAddr::V6("ff02::1".parse::<Ipv6Addr>().expect("v6")),
            IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().expect("v6")),
            IpAddr::V6("2001:2::1".parse::<Ipv6Addr>().expect("v6")),
            IpAddr::V6("64:ff9b::127.0.0.1".parse::<Ipv6Addr>().expect("v6")),
            IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>().expect("v6")),
            IpAddr::V6("::ffff:10.0.0.1".parse::<Ipv6Addr>().expect("v6")),
            IpAddr::V6("::ffff:169.254.169.254".parse::<Ipv6Addr>().expect("v6")),
        ];
        for ip in blocked_ips {
            assert!(!is_globally_routable_ip(ip), "expected blocked IP: {ip}");
        }

        // Mixed DNS resolution containing even one private IP must be rejected entirely.
        let mixed = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
        ];
        assert!(matches!(
            filter_globally_routable_addrs(mixed),
            Err(PushError::DisallowedResolvedIp)
        ));
        assert!(matches!(
            filter_globally_routable_addrs(vec![]),
            Err(PushError::DisallowedResolvedIp)
        ));
        let all_public = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443)];
        assert_eq!(
            filter_globally_routable_addrs(all_public.clone()).expect("all public"),
            all_public
        );
    }

    #[test]
    fn push_endpoint_enforces_https_and_ssrf_rules() {
        let valid = PushEndpoint::parse("https://web.push.apple.com/QAbc123").expect("valid apns");
        assert_eq!(valid.as_str(), "https://web.push.apple.com/QAbc123");

        for bad in [
            "",
            "http://web.push.apple.com/abc",
            "https://portainer:9443/push",
            "https://localhost/push",
            "https://localhost./push",
            "https://sub.localhost/push",
            "https://printer.local/push",
            "https://service.internal/push",
            "https://127.0.0.1/push",
            "https://10.0.0.1/push",
            "https://100.64.0.1/push",
            "https://169.254.169.254/latest/meta-data/",
            "https://192.0.2.1/push",
            "https://[::1]/push",
            "https://[::ffff:127.0.0.1]/push",
            "https://[fc00::1]/push",
            "https://user:pass@web.push.apple.com/abc",
            "https://web.push.apple.com/\nabc",
            "not-a-url",
        ] {
            assert!(
                matches!(
                    PushEndpoint::parse(bad),
                    Err(PushValidationError::InvalidEndpoint(_))
                ),
                "expected InvalidEndpoint for {bad:?}"
            );
        }
    }

    #[test]
    fn validates_p256dh_on_curve_and_auth_secret_with_optional_padding() {
        let valid_pub = generate_valid_p256dh_b64();
        let parsed = P256PublicKeyB64::parse(&valid_pub).expect("valid p256dh");
        assert_eq!(parsed.as_str(), valid_pub);

        // Optional trailing '=' padding is accepted and canonicalized to unpadded.
        let padded_pub = format!("{valid_pub}=");
        let parsed_padded = P256PublicKeyB64::parse(&padded_pub).expect("padded p256dh");
        assert_eq!(parsed_padded.as_str(), valid_pub);

        // Off-curve 65-byte point (0x04 || 64 zero bytes) must be rejected.
        let mut off_curve = [0u8; 65];
        off_curve[0] = 0x04;
        let off_curve_b64 = URL_SAFE_NO_PAD.encode(off_curve);
        assert!(matches!(
            P256PublicKeyB64::parse(&off_curve_b64),
            Err(PushValidationError::InvalidP256dh(_))
        ));

        // Wrong lengths and bad encodings rejected.
        for bad in [
            "",
            "not-valid-base64!!!",
            &URL_SAFE_NO_PAD.encode([0x04u8; 64]),
            &URL_SAFE_NO_PAD.encode([0x04u8; 66]),
            &format!("{valid_pub}==="),
        ] {
            assert!(
                matches!(
                    P256PublicKeyB64::parse(bad),
                    Err(PushValidationError::InvalidP256dh(_))
                ),
                "expected InvalidP256dh for {bad:?}"
            );
        }

        // Auth secret: exact 16 bytes, optional padding.
        let valid_auth = generate_valid_auth_b64();
        assert_eq!(
            AuthSecretB64::parse(&valid_auth).expect("valid auth").as_str(),
            valid_auth
        );
        let padded_auth = format!("{valid_auth}==");
        assert_eq!(
            AuthSecretB64::parse(&padded_auth)
                .expect("padded auth")
                .as_str(),
            valid_auth
        );

        for bad in [
            "",
            &URL_SAFE_NO_PAD.encode([1u8; 15]),
            &URL_SAFE_NO_PAD.encode([1u8; 17]),
            &format!("{valid_auth}==="),
        ] {
            assert!(
                matches!(
                    AuthSecretB64::parse(bad),
                    Err(PushValidationError::InvalidAuth(_))
                ),
                "expected InvalidAuth for {bad:?}"
            );
        }
    }

    #[test]
    fn declarative_payload_json_schema_and_ttl_clamping() {
        let public_url = PublicUrl::parse("https://aqi.example.com/").expect("url");

        let alert_copy = build_alert_copy(
            "家",
            AqiValue::new(128),
            Some(Pollutant::Pm25),
            AlertDirection::Worsened,
            NotifiedLevel::Alerted(MinAlertTier::Usg),
            AqiTier::Usg,
        );
        let alert_payload =
            DeclarativePushPayload::from_copy(alert_copy, &public_url, DEFAULT_NOTIFICATION_TAG);
        let val = serde_json::to_value(&alert_payload).expect("serialize");
        assert_eq!(val["web_push"], 8030);
        assert_eq!(val["app_badge"], 128);
        assert_eq!(val["notification"]["navigate"], "https://aqi.example.com/");
        assert_eq!(val["notification"]["tag"], "home-aqi");
        assert_eq!(val["notification"]["lang"], "zh-CN");
        assert_eq!(
            val["notification"]["title"],
            "🟠 家 空气质量：轻度污染 (AQI 128)"
        );

        let recovery_copy = build_alert_copy(
            "家",
            AqiValue::new(45),
            None,
            AlertDirection::Improved,
            NotifiedLevel::BelowThreshold,
            AqiTier::Good,
        );
        let recovery_payload =
            DeclarativePushPayload::from_copy(recovery_copy, &public_url, DEFAULT_NOTIFICATION_TAG);
        let rec_val = serde_json::to_value(&recovery_payload).expect("serialize");
        assert_eq!(rec_val["web_push"], 8030);
        assert_eq!(rec_val["app_badge"], 0);

        let test_copy = build_test_copy("家", None);
        let test_payload =
            DeclarativePushPayload::from_copy(test_copy, &public_url, DEFAULT_NOTIFICATION_TAG);
        let test_val = serde_json::to_value(&test_payload).expect("serialize");
        assert_eq!(test_val["web_push"], 8030);
        assert!(test_val.get("app_badge").is_none());

        assert_eq!(
            compute_bounded_ttl(PollInterval::parse("1m").expect("1m")),
            1_800
        );
        assert_eq!(
            compute_bounded_ttl(PollInterval::parse("15m").expect("15m")),
            1_800
        );
        assert_eq!(
            compute_bounded_ttl(PollInterval::parse("30m").expect("30m")),
            3_600
        );
        assert_eq!(
            compute_bounded_ttl(PollInterval::parse("6h").expect("6h")),
            7_200
        );
    }

    struct CapturedRequest {
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    async fn spawn_mock_push_server(
        status_line: &'static str,
        extra_headers: &'static str,
    ) -> (Url, tokio::task::JoinHandle<CapturedRequest>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut buf).await.expect("read");
                assert!(n > 0, "unexpected EOF before headers");
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };

            let header_text = String::from_utf8_lossy(&raw[..header_end]).into_owned();
            let mut headers = Vec::new();
            let mut content_len: usize = 0;
            for line in header_text.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim().to_owned();
                    if key == "content-length" {
                        content_len = val.parse().expect("valid content-length");
                    }
                    headers.push((key, val));
                }
            }

            while raw.len() < header_end + content_len {
                let n = stream.read(&mut buf).await.expect("read body");
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let body = raw[header_end..header_end + content_len].to_vec();

            let resp = format!(
                "{status_line}\r\n{extra_headers}Content-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;

            CapturedRequest { headers, body }
        });

        let url = Url::parse(&format!("http://{addr}/push/device-1")).expect("url");
        (url, handle)
    }

    #[tokio::test]
    async fn wire_sender_emits_declarative_headers_and_valid_vapid_jwt() {
        let vapid_key = VapidKeyPair::generate().expect("vapid");
        let expected_pub_key = vapid_key.public_key_b64().to_owned();
        let vapid_subject = VapidSubject::parse("https://aqi.example.com").expect("subject");
        let poll_interval = PollInterval::parse("30m").expect("30m");
        let sender = WebPushSender::new_for_loopback_test(vapid_key, vapid_subject, poll_interval)
            .expect("sender");

        let public_url = PublicUrl::parse("https://aqi.example.com/").expect("url");
        let payload = DeclarativePushPayload::from_copy(
            build_test_copy("家", None),
            &public_url,
            DEFAULT_NOTIFICATION_TAG,
        );

        let p256dh = P256PublicKeyB64::parse(&generate_valid_p256dh_b64()).expect("p256dh");
        let auth = AuthSecretB64::parse(&generate_valid_auth_b64()).expect("auth");

        let (endpoint_url, handle) = spawn_mock_push_server("HTTP/1.1 201 Created", "").await;
        let expected_aud = format!(
            "{}://{}",
            endpoint_url.scheme(),
            endpoint_url.host_str().expect("host")
        );
        let sub = PushSubscription {
            endpoint: PushEndpoint::new_unchecked_for_test(&endpoint_url),
            p256dh,
            auth,
        };
        let outcome = sender.send(&sub, &payload, PushUrgency::High).await;
        assert_eq!(outcome, PushOutcome::Delivered);

        let captured = handle.await.expect("join");
        assert!(!captured.body.is_empty(), "encrypted body must not be empty");

        let content_types: Vec<&str> = captured
            .headers
            .iter()
            .filter(|(k, _)| k == "content-type")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(
            content_types,
            vec![DECLARATIVE_CONTENT_TYPE],
            "Content-Type must appear exactly once as application/notification+json"
        );

        let get_header = |name: &str| {
            captured
                .headers
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get_header("content-encoding"), Some("aes128gcm"));
        assert_eq!(get_header("ttl"), Some("3600"));
        assert_eq!(get_header("urgency"), Some("high"));

        let auth_hdr = get_header("authorization").expect("authorization header");
        assert!(auth_hdr.starts_with("vapid t="), "auth_hdr={auth_hdr}");
        let (jwt_part, key_part) = auth_hdr
            .strip_prefix("vapid t=")
            .and_then(|rest| rest.split_once(", k="))
            .expect("vapid t=<jwt>, k=<pubkey>");
        assert_eq!(key_part.trim(), expected_pub_key);
        let claims_b64 = jwt_part.split('.').nth(1).expect("jwt claims part");
        let claims_bytes = URL_SAFE_NO_PAD.decode(claims_b64).expect("decode claims");
        let claims: serde_json::Value =
            serde_json::from_slice(&claims_bytes).expect("parse jwt claims");
        assert_eq!(claims["aud"], expected_aud);
        assert_eq!(claims["sub"], "https://aqi.example.com/");
        assert!(claims["exp"].as_u64().is_some());
    }

    #[tokio::test]
    async fn wire_sender_maps_http_statuses_and_refuses_redirects() {
        let vapid_key = VapidKeyPair::generate().expect("vapid");
        let vapid_subject = VapidSubject::parse("https://aqi.example.com").expect("subject");
        let poll_interval = PollInterval::parse("15m").expect("15m");
        let sender = WebPushSender::new_for_loopback_test(vapid_key, vapid_subject, poll_interval)
            .expect("sender");

        let public_url = PublicUrl::parse("https://aqi.example.com/").expect("url");
        let payload = DeclarativePushPayload::from_copy(
            build_test_copy("家", None),
            &public_url,
            DEFAULT_NOTIFICATION_TAG,
        );
        let p256dh = P256PublicKeyB64::parse(&generate_valid_p256dh_b64()).expect("p256dh");
        let auth = AuthSecretB64::parse(&generate_valid_auth_b64()).expect("auth");

        let (url_404, _h) = spawn_mock_push_server("HTTP/1.1 404 Not Found", "").await;
        let sub_404 = PushSubscription {
            endpoint: PushEndpoint::new_unchecked_for_test(&url_404),
            p256dh: p256dh.clone(),
            auth: auth.clone(),
        };
        assert_eq!(
            sender.send(&sub_404, &payload, PushUrgency::Normal).await,
            PushOutcome::SubscriptionGone
        );

        let (url_410, _h) = spawn_mock_push_server("HTTP/1.1 410 Gone", "").await;
        let sub_410 = PushSubscription {
            endpoint: PushEndpoint::new_unchecked_for_test(&url_410),
            p256dh: p256dh.clone(),
            auth: auth.clone(),
        };
        assert_eq!(
            sender.send(&sub_410, &payload, PushUrgency::Normal).await,
            PushOutcome::SubscriptionGone
        );

        let (url_500, _h) =
            spawn_mock_push_server("HTTP/1.1 500 Internal Server Error", "").await;
        let sub_500 = PushSubscription {
            endpoint: PushEndpoint::new_unchecked_for_test(&url_500),
            p256dh: p256dh.clone(),
            auth: auth.clone(),
        };
        assert!(matches!(
            sender.send(&sub_500, &payload, PushUrgency::Normal).await,
            PushOutcome::TransientError(_)
        ));

        let (url_302, _h) = spawn_mock_push_server(
            "HTTP/1.1 302 Found",
            "Location: http://127.0.0.1:9/internal\r\n",
        )
        .await;
        let sub_302 = PushSubscription {
            endpoint: PushEndpoint::new_unchecked_for_test(&url_302),
            p256dh,
            auth,
        };
        assert!(matches!(
            sender.send(&sub_302, &payload, PushUrgency::Normal).await,
            PushOutcome::TransientError(ref m) if m.contains("302")
        ));
    }
}
