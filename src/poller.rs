//! Single-flight AQI polling coordinator, alert fan-out, and staleness tracking.

use std::fmt;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use futures_util::stream::{self, StreamExt};
use tokio::sync::{RwLock, watch};

use crate::aqicn::{AqiProvider, AqiReading};
use crate::config::{LocationName, PollInterval, PublicUrl};
use crate::domain::{
    AlertDirection, AlertPolicy, AqiTier, Clock, NotifiedLevel, TransitionDecision,
    build_alert_copy, evaluate_transition,
};
use crate::push::{
    DEFAULT_NOTIFICATION_TAG, DeclarativePushPayload, PushOutcome, PushSender, PushSubscription,
    PushUrgency,
};
use crate::store::StateManager;

/// Fallback Simplified Chinese display name when neither `--location-name` nor station name is set.
pub const DEFAULT_DISPLAY_LOCATION_NAME: &str = "家";
/// Maximum concurrent outbound Web Push HTTP requests during fan-out.
pub const MAX_CONCURRENT_PUSHES: usize = 8;
/// Maximum additive random jitter applied between periodic polls (5 minutes).
pub const MAX_POLL_JITTER: Duration = Duration::from_secs(5 * 60);

/// Random jitter source seam for periodic polling delays.
pub trait JitterSource: Send + Sync {
    /// Sample a jitter duration in `0..=max_jitter`.
    fn next_jitter(&self, max_jitter: Duration) -> Duration;
}

/// Production [`JitterSource`] backed by OS CSPRNG with unbiased rejection sampling.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsJitterSource;

impl JitterSource for OsJitterSource {
    fn next_jitter(&self, max_jitter: Duration) -> Duration {
        let max_millis = u64::try_from(max_jitter.as_millis()).unwrap_or(u64::MAX);
        if max_millis == 0 {
            return Duration::ZERO;
        }
        Duration::from_millis(sample_uniform_inclusive(max_millis))
    }
}

fn sample_uniform_inclusive(max_inclusive: u64) -> u64 {
    use p256::elliptic_curve::rand_core::{OsRng, RngCore};

    let Some(range) = max_inclusive.checked_add(1) else {
        return OsRng.next_u64();
    };
    let zone = u64::MAX - (u64::MAX % range);
    loop {
        let candidate = OsRng.next_u64();
        if candidate < zone {
            return candidate % range;
        }
    }
}

/// Immutable snapshot of the poller's latest reading, poll status, and notified level.
#[derive(Debug, Clone, PartialEq)]
pub struct PollSnapshot {
    /// Last successfully fetched AQICN reading, preserved across transient outages.
    pub last_reading: Option<AqiReading>,
    /// Timestamp of the most recent poll attempt (succeeded or failed).
    pub last_poll_attempt_at: Option<DateTime<Utc>>,
    /// Sanitized error message from the most recent failed poll attempt (`None` when healthy).
    pub last_error: Option<String>,
    /// Current persisted [`NotifiedLevel`].
    pub last_notified_level: NotifiedLevel,
}

impl PollSnapshot {
    /// Return `true` when the latest poll failed or the last reading is older than
    /// `2 * poll_interval + MAX_POLL_JITTER`.
    ///
    /// Backward wall-clock jumps (`now_utc <= reading.fetched_at`) are treated as `0` elapsed.
    #[must_use]
    pub fn is_stale(&self, now_utc: DateTime<Utc>, poll_interval: PollInterval) -> bool {
        if self.last_error.is_some() {
            return true;
        }
        let Some(reading) = self.last_reading.as_ref() else {
            return false;
        };
        let elapsed = now_utc.signed_duration_since(reading.fetched_at);
        if elapsed <= TimeDelta::zero() {
            return false;
        }
        let threshold_secs = i64::try_from(
            poll_interval
                .as_secs()
                .saturating_mul(2)
                .saturating_add(MAX_POLL_JITTER.as_secs()),
        )
        .unwrap_or(i64::MAX);
        elapsed > TimeDelta::seconds(threshold_secs)
    }
}

/// Static configuration parameters for [`Poller`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PollerConfig {
    /// Alert evaluation policy (`min_alert_tier`, `hysteresis`, `quiet_hours`, `tz`).
    pub policy: AlertPolicy,
    /// Polling cadence.
    pub poll_interval: PollInterval,
    /// Public HTTPS URL used for Declarative Web Push `navigate`.
    pub public_url: PublicUrl,
    /// Optional explicit Simplified Chinese display name.
    pub configured_location_name: Option<LocationName>,
}

struct PollerInner {
    provider: Arc<dyn AqiProvider>,
    push_sender: Arc<dyn PushSender>,
    clock: Arc<dyn Clock>,
    jitter_source: Arc<dyn JitterSource>,
    state: Arc<StateManager>,
    config: PollerConfig,
    latest: RwLock<PollSnapshot>,
    in_flight: StdMutex<Option<watch::Receiver<Option<PollSnapshot>>>>,
}

impl fmt::Debug for PollerInner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PollerInner")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

struct InFlightGuard {
    inner: Option<Arc<PollerInner>>,
}

impl InFlightGuard {
    fn clear_now(&mut self) {
        if let Some(inner) = self.inner.take() {
            let mut guard = inner
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = None;
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.clear_now();
    }
}

/// Single-flight AQI polling coordinator shared between the background ticker and HTTP handlers.
#[derive(Debug, Clone)]
pub struct Poller {
    inner: Arc<PollerInner>,
}

impl Poller {
    /// Construct a [`Poller`] using [`OsJitterSource`], initializing its snapshot from persisted state.
    pub async fn new(
        provider: Arc<dyn AqiProvider>,
        push_sender: Arc<dyn PushSender>,
        clock: Arc<dyn Clock>,
        state: Arc<StateManager>,
        config: PollerConfig,
    ) -> Self {
        Self::with_jitter_source(
            provider,
            push_sender,
            clock,
            state,
            config,
            Arc::new(OsJitterSource),
        )
        .await
    }

    /// Construct a [`Poller`] with an explicit [`JitterSource`] (e.g. deterministic fake for tests).
    pub async fn with_jitter_source(
        provider: Arc<dyn AqiProvider>,
        push_sender: Arc<dyn PushSender>,
        clock: Arc<dyn Clock>,
        state: Arc<StateManager>,
        config: PollerConfig,
        jitter_source: Arc<dyn JitterSource>,
    ) -> Self {
        let initial_level = state.last_notified_level().await;
        let initial_snapshot = PollSnapshot {
            last_reading: None,
            last_poll_attempt_at: None,
            last_error: None,
            last_notified_level: initial_level,
        };

        Self {
            inner: Arc::new(PollerInner {
                provider,
                push_sender,
                clock,
                jitter_source,
                state,
                config,
                latest: RwLock::new(initial_snapshot),
                in_flight: StdMutex::new(None),
            }),
        }
    }

    /// Read the most recent [`PollSnapshot`].
    pub async fn latest_snapshot(&self) -> PollSnapshot {
        self.inner.latest.read().await.clone()
    }

    /// Resolve the location display label (`--location-name` -> station name -> `"家"`).
    #[must_use]
    pub fn display_location_name(&self, reading: Option<&AqiReading>) -> String {
        self.inner.display_location_name(reading)
    }

    /// Borrow the active [`AlertPolicy`].
    #[must_use]
    pub fn policy(&self) -> &AlertPolicy {
        &self.inner.config.policy
    }

    /// Return the configured [`PollInterval`].
    #[must_use]
    pub fn poll_interval(&self) -> PollInterval {
        self.inner.config.poll_interval
    }

    /// Execute a single poll, coalescing concurrent callers onto one in-flight execution.
    pub async fn poll_coalesced(&self) -> PollSnapshot {
        let mut rx = {
            let mut guard = self
                .inner
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing_rx) = guard.as_ref() {
                existing_rx.clone()
            } else {
                let (tx, rx) = watch::channel(None);
                *guard = Some(rx.clone());
                let inner = Arc::clone(&self.inner);
                tokio::spawn(async move {
                    let mut clear_guard = InFlightGuard {
                        inner: Some(Arc::clone(&inner)),
                    };
                    let snapshot = inner.execute_single_poll().await;
                    clear_guard.clear_now();
                    let _ = tx.send(Some(snapshot));
                });
                rx
            }
        };

        if let Ok(guard) = rx.wait_for(Option::is_some).await
            && let Some(snapshot) = guard.as_ref()
        {
            return snapshot.clone();
        }
        self.latest_snapshot().await
    }

    /// Run the startup poll immediately, then sleep `poll_interval + random(0..=5m)` between polls
    /// until `shutdown` transitions to `true` or closes.
    pub async fn run_loop(&self, mut shutdown: watch::Receiver<bool>) {
        if *shutdown.borrow() {
            return;
        }

        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown) => return,
            _ = self.poll_coalesced() => {}
        }

        loop {
            let jitter = self
                .inner
                .jitter_source
                .next_jitter(MAX_POLL_JITTER)
                .min(MAX_POLL_JITTER);
            let wait_duration = self
                .inner
                .config
                .poll_interval
                .as_duration()
                .saturating_add(jitter);

            tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown) => break,
                () = tokio::time::sleep(wait_duration) => {
                    tokio::select! {
                        biased;
                        () = wait_for_shutdown(&mut shutdown) => break,
                        _ = self.poll_coalesced() => {}
                    }
                }
            }
        }
    }
}

impl PollerInner {
    fn display_location_name(&self, reading: Option<&AqiReading>) -> String {
        if let Some(configured) = self.config.configured_location_name.as_ref() {
            return configured.as_str().to_owned();
        }
        if let Some(station) = reading.and_then(|r| r.station_name.as_deref()) {
            return station.to_owned();
        }
        DEFAULT_DISPLAY_LOCATION_NAME.to_owned()
    }

    async fn execute_single_poll(&self) -> PollSnapshot {
        let attempt_at = self.clock.now_utc();

        let reading = match self.provider.fetch().await {
            Ok(reading) => reading,
            Err(err) => {
                let err_msg = err.to_string();
                tracing::warn!(error = %err_msg, "AQICN poll failed; preserving last known reading");
                let mut latest = self.latest.write().await;
                latest.last_poll_attempt_at = Some(attempt_at);
                latest.last_error = Some(err_msg);
                return latest.clone();
            }
        };

        {
            let mut latest = self.latest.write().await;
            latest.last_reading = Some(reading.clone());
            latest.last_poll_attempt_at = Some(attempt_at);
            latest.last_error = None;
        }

        let (prev_level, subscriptions) = self.state.snapshot_for_poll().await;
        let decision = evaluate_transition(prev_level, reading.aqi, &self.config.policy, attempt_at);
        let reading_tier = AqiTier::from_aqi(reading.aqi);

        match decision {
            TransitionDecision::SuppressQuietHours => {
                tracing::info!(
                    aqi = reading.aqi.value(),
                    tier = reading_tier.code(),
                    prev_level = ?prev_level,
                    decision = "suppress_quiet_hours",
                    subscribers = subscriptions.len(),
                    "AQICN poll completed"
                );
            }
            TransitionDecision::NoChange => {
                tracing::info!(
                    aqi = reading.aqi.value(),
                    tier = reading_tier.code(),
                    prev_level = ?prev_level,
                    decision = "no_change",
                    subscribers = subscriptions.len(),
                    "AQICN poll completed"
                );
            }
            TransitionDecision::Notify {
                next,
                direction,
                current_tier,
            } => {
                tracing::info!(
                    aqi = reading.aqi.value(),
                    tier = current_tier.code(),
                    prev_level = ?prev_level,
                    next_level = ?next,
                    direction = ?direction,
                    decision = "notify",
                    subscribers = subscriptions.len(),
                    "AQICN poll completed"
                );
                self.dispatch_and_persist(&reading, subscriptions, next, direction, current_tier)
                    .await;
            }
        }

        self.latest.read().await.clone()
    }

    async fn dispatch_and_persist(
        &self,
        reading: &AqiReading,
        subscriptions: Vec<PushSubscription>,
        next: NotifiedLevel,
        direction: AlertDirection,
        current_tier: AqiTier,
    ) {
        if subscriptions.is_empty() {
            tracing::info!(
                next_level = ?next,
                "no subscribers registered; updated notified level without sending push"
            );
            match self.state.apply_poll_outcome(Some(next), &[]).await {
                Ok(()) => {
                    self.latest.write().await.last_notified_level = next;
                }
                Err(err) => {
                    tracing::error!(error = %err, "failed to persist notified level");
                }
            }
            return;
        }

        let location_name = self.display_location_name(Some(reading));
        let copy = build_alert_copy(
            &location_name,
            reading.aqi,
            reading.dominant_pollutant,
            direction,
            next,
            current_tier,
        );
        let payload = DeclarativePushPayload::from_copy(
            copy,
            &self.config.public_url,
            DEFAULT_NOTIFICATION_TAG,
        );
        let urgency = if matches!(direction, AlertDirection::Worsened)
            && current_tier >= AqiTier::Unhealthy
        {
            PushUrgency::High
        } else {
            PushUrgency::Normal
        };

        let sender = Arc::clone(&self.push_sender);
        let payload_ref = &payload;
        let results: Vec<(PushSubscription, PushOutcome)> = stream::iter(subscriptions)
            .map(|sub| {
                let sender = Arc::clone(&sender);
                async move {
                    let outcome = sender.send(&sub, payload_ref, urgency).await;
                    (sub, outcome)
                }
            })
            .buffer_unordered(MAX_CONCURRENT_PUSHES)
            .collect()
            .await;

        let mut delivered = 0usize;
        let mut transient_errors = 0usize;
        let mut gone = Vec::new();

        for (sub, outcome) in results {
            match outcome {
                PushOutcome::Delivered => delivered += 1,
                PushOutcome::SubscriptionGone => gone.push(sub),
                PushOutcome::TransientError(err) => {
                    transient_errors += 1;
                    tracing::warn!(error = %err, "push notification delivery failed");
                }
            }
        }

        let all_transient_failed = delivered == 0 && gone.is_empty() && transient_errors > 0;
        let next_to_persist = if all_transient_failed {
            tracing::warn!(
                transient_errors,
                "all push deliveries failed transiently; keeping last_notified_level for retry"
            );
            None
        } else {
            Some(next)
        };

        tracing::info!(
            delivered,
            pruned_gone = gone.len(),
            transient_errors,
            next_level = ?next_to_persist,
            "push alert fan-out finished"
        );

        match self.state.apply_poll_outcome(next_to_persist, &gone).await {
            Ok(()) => {
                if let Some(persisted_next) = next_to_persist {
                    self.latest.write().await.last_notified_level = persisted_next;
                }
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to persist poll outcome");
            }
        }
    }
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, VecDeque};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use chrono::TimeZone;
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::rand_core::OsRng;
    use tempfile::TempDir;
    use tokio::sync::Notify;

    use crate::aqicn::{AqiFetchError, Pollutants};
    use crate::config::{Hysteresis, MinAlertTier, QuietSchedule};
    use crate::domain::{AlertTier, AqiValue, Pollutant};
    use crate::push::{AuthSecretB64, P256PublicKeyB64, PushEndpoint};

    use super::*;

    struct FakeClock(StdMutex<DateTime<Utc>>);

    impl FakeClock {
        fn new(initial: DateTime<Utc>) -> Self {
            Self(StdMutex::new(initial))
        }

        fn set(&self, dt: DateTime<Utc>) {
            *self.0.lock().expect("clock lock") = dt;
        }
    }

    impl Clock for FakeClock {
        fn now_utc(&self) -> DateTime<Utc> {
            *self.0.lock().expect("clock lock")
        }
    }

    struct ScriptedProvider {
        responses: StdMutex<VecDeque<Result<AqiReading, AqiFetchError>>>,
        fetch_count: AtomicUsize,
    }

    impl ScriptedProvider {
        fn new(responses: Vec<Result<AqiReading, AqiFetchError>>) -> Self {
            Self {
                responses: StdMutex::new(responses.into()),
                fetch_count: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl AqiProvider for ScriptedProvider {
        async fn fetch(&self) -> Result<AqiReading, AqiFetchError> {
            self.fetch_count.fetch_add(1, Ordering::SeqCst);
            self.responses
                .lock()
                .expect("provider lock")
                .pop_front()
                .expect("scripted provider ran out of responses")
        }
    }

    #[derive(Debug, Clone)]
    struct RecordedPush {
        sub: PushSubscription,
        payload: DeclarativePushPayload,
        urgency: PushUrgency,
    }

    struct FakePushSender {
        outcomes_by_endpoint: StdMutex<HashMap<String, VecDeque<PushOutcome>>>,
        sent: StdMutex<Vec<RecordedPush>>,
    }

    impl FakePushSender {
        fn new() -> Self {
            Self {
                outcomes_by_endpoint: StdMutex::new(HashMap::new()),
                sent: StdMutex::new(Vec::new()),
            }
        }

        fn queue_outcome(&self, endpoint: &str, outcome: PushOutcome) {
            self.outcomes_by_endpoint
                .lock()
                .expect("outcomes lock")
                .entry(endpoint.to_owned())
                .or_default()
                .push_back(outcome);
        }

        fn take_sent(&self) -> Vec<RecordedPush> {
            std::mem::take(&mut *self.sent.lock().expect("sent lock"))
        }
    }

    #[async_trait]
    impl PushSender for FakePushSender {
        async fn send(
            &self,
            sub: &PushSubscription,
            payload: &DeclarativePushPayload,
            urgency: PushUrgency,
        ) -> PushOutcome {
            self.sent.lock().expect("sent lock").push(RecordedPush {
                sub: sub.clone(),
                payload: payload.clone(),
                urgency,
            });
            self.outcomes_by_endpoint
                .lock()
                .expect("outcomes lock")
                .get_mut(sub.endpoint.as_str())
                .and_then(VecDeque::pop_front)
                .unwrap_or(PushOutcome::Delivered)
        }
    }

    fn utc(year: i32, month: u32, day: u32, hour: u32, min: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, hour, min, 0)
            .single()
            .expect("valid datetime")
    }

    fn reading(aqi: u16, dom: Option<Pollutant>, fetched_at: DateTime<Utc>) -> AqiReading {
        AqiReading {
            aqi: AqiValue::new(aqi),
            dominant_pollutant: dom,
            pollutants: Pollutants::default(),
            station_name: Some("北京朝阳".to_owned()),
            station_url: None,
            measured_at: Some(fetched_at),
            fetched_at,
        }
    }

    fn make_sub(endpoint: &str, auth_byte: u8) -> PushSubscription {
        let sk = SigningKey::random(&mut OsRng);
        let pub_b64 =
            URL_SAFE_NO_PAD.encode(sk.verifying_key().to_encoded_point(false).as_bytes());
        let auth_b64 = URL_SAFE_NO_PAD.encode([auth_byte; 16]);
        PushSubscription {
            endpoint: PushEndpoint::parse(endpoint).expect("ep"),
            p256dh: P256PublicKeyB64::parse(&pub_b64).expect("p256dh"),
            auth: AuthSecretB64::parse(&auth_b64).expect("auth"),
        }
    }

    fn base_config(quiet_hours: &[&str], tz: chrono_tz::Tz) -> PollerConfig {
        PollerConfig {
            policy: AlertPolicy {
                min_alert_tier: MinAlertTier::Usg,
                hysteresis: Hysteresis::default(),
                quiet_hours: QuietSchedule::parse_cli_values(quiet_hours).expect("qh"),
                tz,
            },
            poll_interval: PollInterval::parse("15m").expect("15m"),
            public_url: PublicUrl::parse("https://aqi.example.com/").expect("url"),
            configured_location_name: Some(LocationName::parse("家").expect("name")),
        }
    }

    #[tokio::test]
    async fn upward_and_downward_fanout_delivers_expected_payloads_and_urgencies() {
        let tmp = TempDir::new().expect("tempdir");
        let state = Arc::new(
            StateManager::load_or_init(tmp.path().to_path_buf(), AlertTier::Usg)
                .await
                .expect("state"),
        );
        let sub1 = make_sub("https://web.push.apple.com/dev-1", 1);
        let sub2 = make_sub("https://web.push.apple.com/dev-2", 2);
        state.upsert_subscription(sub1).await.expect("sub1");
        state.upsert_subscription(sub2).await.expect("sub2");

        let t1 = utc(2026, 6, 1, 10, 0);
        let t2 = utc(2026, 6, 1, 10, 15);
        let t3 = utc(2026, 6, 1, 10, 30);
        let provider = Arc::new(ScriptedProvider::new(vec![
            Ok(reading(125, Some(Pollutant::Pm25), t1)),
            Ok(reading(165, Some(Pollutant::Pm25), t2)),
            Ok(reading(85, Some(Pollutant::O3), t3)),
        ]));
        let sender = Arc::new(FakePushSender::new());
        let clock = Arc::new(FakeClock::new(t1));

        let poller = Poller::new(
            provider,
            Arc::clone(&sender) as Arc<dyn PushSender>,
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&state),
            base_config(&[], chrono_tz::UTC),
        )
        .await;

        // 1. Worsened to Usg (125): Normal urgency, app_badge = 125.
        let snap1 = poller.poll_coalesced().await;
        assert_eq!(snap1.last_notified_level, NotifiedLevel::Alerted(AlertTier::Usg));
        let sent1 = sender.take_sent();
        assert_eq!(sent1.len(), 2);
        let mut endpoints1: Vec<&str> = sent1.iter().map(|r| r.sub.endpoint.as_str()).collect();
        endpoints1.sort_unstable();
        assert_eq!(
            endpoints1,
            vec![
                "https://web.push.apple.com/dev-1",
                "https://web.push.apple.com/dev-2",
            ]
        );
        for rec in &sent1 {
            assert_eq!(rec.urgency, PushUrgency::Normal);
            assert_eq!(rec.payload.app_badge, Some(125));
            assert_eq!(rec.payload.notification.title, "🟠 家 空气质量：轻度污染 (AQI 125)");
            assert!(rec.payload.notification.body.contains("主要污染物 PM2.5。"));
        }

        // 2. Worsened to Unhealthy (165): High urgency, app_badge = 165.
        clock.set(t2);
        let snap2 = poller.poll_coalesced().await;
        assert_eq!(
            snap2.last_notified_level,
            NotifiedLevel::Alerted(AlertTier::Unhealthy)
        );
        let sent2 = sender.take_sent();
        assert_eq!(sent2.len(), 2);
        for rec in &sent2 {
            assert_eq!(rec.urgency, PushUrgency::High);
            assert_eq!(rec.payload.app_badge, Some(165));
            assert_eq!(rec.payload.notification.title, "🔴 家 空气质量：中度污染 (AQI 165)");
        }

        // 3. Multi-tier recovery to Moderate (85 <= 140): Normal urgency, app_badge = 0.
        clock.set(t3);
        let snap3 = poller.poll_coalesced().await;
        assert_eq!(snap3.last_notified_level, NotifiedLevel::BelowThreshold);
        let sent3 = sender.take_sent();
        assert_eq!(sent3.len(), 2);
        for rec in &sent3 {
            assert_eq!(rec.urgency, PushUrgency::Normal);
            assert_eq!(rec.payload.app_badge, Some(0));
            assert_eq!(rec.payload.notification.title, "🟡 家 空气质量恢复：良 (AQI 85)");
            assert!(rec.payload.notification.body.contains("主要污染物 O₃。"));
        }
    }

    #[tokio::test]
    async fn transient_retry_partial_success_zero_subs_and_exact_tuple_pruning() {
        let tmp = TempDir::new().expect("tempdir");
        let state = Arc::new(
            StateManager::load_or_init(tmp.path().to_path_buf(), AlertTier::Usg)
                .await
                .expect("state"),
        );

        let t0 = utc(2026, 6, 1, 10, 0);
        let provider = Arc::new(ScriptedProvider::new(vec![
            Ok(reading(120, None, t0)), // 0 subscribers -> advances to Usg
            Ok(reading(170, None, t0)), // all TransientError -> stays Usg
            Ok(reading(172, None, t0)), // partial success + Gone + rotated-key Gone
        ]));
        let sender = Arc::new(FakePushSender::new());
        let clock = Arc::new(FakeClock::new(t0));

        let poller = Poller::new(
            provider,
            Arc::clone(&sender) as Arc<dyn PushSender>,
            clock,
            Arc::clone(&state),
            base_config(&[], chrono_tz::UTC),
        )
        .await;

        // 1. 0 subscribers still advances persisted last_notified_level.
        let s1 = poller.poll_coalesced().await;
        assert_eq!(s1.last_notified_level, NotifiedLevel::Alerted(AlertTier::Usg));
        assert_eq!(state.last_notified_level().await, NotifiedLevel::Alerted(AlertTier::Usg));

        // Register 3 subscribers for next polls.
        let sub_ok = make_sub("https://web.push.apple.com/ok", 1);
        let sub_gone = make_sub("https://web.push.apple.com/gone", 2);
        let sub_rotate_old = make_sub("https://web.push.apple.com/rotate", 3);
        let sub_rotate_new = make_sub("https://web.push.apple.com/rotate", 4);
        state.upsert_subscription(sub_ok.clone()).await.expect("ok");
        state.upsert_subscription(sub_gone.clone()).await.expect("gone");
        state
            .upsert_subscription(sub_rotate_old.clone())
            .await
            .expect("rotate_old");

        // 2. All subscribers return TransientError -> last_notified_level stays Usg for retry!
        sender.queue_outcome(sub_ok.endpoint.as_str(), PushOutcome::TransientError("500".into()));
        sender.queue_outcome(sub_gone.endpoint.as_str(), PushOutcome::TransientError("503".into()));
        sender.queue_outcome(
            sub_rotate_old.endpoint.as_str(),
            PushOutcome::TransientError("timeout".into()),
        );
        let s2 = poller.poll_coalesced().await;
        assert_eq!(s2.last_notified_level, NotifiedLevel::Alerted(AlertTier::Usg));
        assert_eq!(state.last_notified_level().await, NotifiedLevel::Alerted(AlertTier::Usg));
        assert_eq!(sender.take_sent().len(), 3);

        // 3. Next poll retries Unhealthy alert:
        //    - sub_ok -> Delivered
        //    - sub_gone -> SubscriptionGone (pruned)
        //    - sub_rotate_old -> SubscriptionGone, while during send sub_rotate_new replaces it!
        sender.queue_outcome(sub_ok.endpoint.as_str(), PushOutcome::Delivered);
        sender.queue_outcome(sub_gone.endpoint.as_str(), PushOutcome::SubscriptionGone);
        sender.queue_outcome(sub_rotate_old.endpoint.as_str(), PushOutcome::SubscriptionGone);

        let rotated_sender = Arc::new(RotatingPushSender {
            inner: Arc::clone(&sender),
            state: Arc::clone(&state),
            trigger_endpoint: sub_rotate_old.endpoint.as_str().to_owned(),
            replacement: sub_rotate_new.clone(),
        });

        let poller2 = Poller::new(
            Arc::new(ScriptedProvider::new(vec![Ok(reading(172, None, t0))])),
            rotated_sender,
            Arc::new(FakeClock::new(t0)),
            Arc::clone(&state),
            base_config(&[], chrono_tz::UTC),
        )
        .await;

        let s3 = poller2.poll_coalesced().await;
        assert_eq!(
            s3.last_notified_level,
            NotifiedLevel::Alerted(AlertTier::Unhealthy)
        );
        assert_eq!(
            state.last_notified_level().await,
            NotifiedLevel::Alerted(AlertTier::Unhealthy)
        );
        // sub_gone was pruned, sub_ok kept, and sub_rotate_new was PRESERVED despite old tuple returning Gone!
        assert_eq!(state.find_subscription(&sub_gone.endpoint).await, None);
        assert_eq!(state.find_subscription(&sub_ok.endpoint).await, Some(sub_ok));
        assert_eq!(
            state.find_subscription(&sub_rotate_new.endpoint).await,
            Some(sub_rotate_new)
        );
    }

    struct RotatingPushSender {
        inner: Arc<FakePushSender>,
        state: Arc<StateManager>,
        trigger_endpoint: String,
        replacement: PushSubscription,
    }

    #[async_trait]
    impl PushSender for RotatingPushSender {
        async fn send(
            &self,
            sub: &PushSubscription,
            payload: &DeclarativePushPayload,
            urgency: PushUrgency,
        ) -> PushOutcome {
            if sub.endpoint.as_str() == self.trigger_endpoint {
                self.state
                    .upsert_subscription(self.replacement.clone())
                    .await
                    .expect("concurrent key rotation");
            }
            self.inner.send(sub, payload, urgency).await
        }
    }

    #[tokio::test]
    async fn quiet_hours_morning_catch_up_and_silent_overnight_recovery() {
        let tmp = TempDir::new().expect("tempdir");
        let state = Arc::new(
            StateManager::load_or_init(tmp.path().to_path_buf(), AlertTier::Usg)
                .await
                .expect("state"),
        );
        state
            .upsert_subscription(make_sub("https://web.push.apple.com/qh", 9))
            .await
            .expect("sub");

        // Quiet hours 22:30-07:00 Asia/Shanghai (UTC+8 => 14:30-23:00 UTC).
        let t_night_spike = utc(2026, 6, 1, 16, 0); // 00:00 Shanghai (quiet)
        let t_morning_clear = utc(2026, 6, 1, 23, 5); // 07:05 Shanghai (awake)
        let t_next_night_spike = utc(2026, 6, 2, 16, 0); // 00:00 Shanghai (quiet)
        let t_next_morning_still_high = utc(2026, 6, 2, 23, 5); // 07:05 Shanghai (awake)

        let provider = Arc::new(ScriptedProvider::new(vec![
            Ok(reading(160, None, t_night_spike)),
            Ok(reading(60, None, t_morning_clear)),
            Ok(reading(160, None, t_next_night_spike)),
            Ok(reading(135, None, t_next_morning_still_high)),
        ]));
        let sender = Arc::new(FakePushSender::new());
        let clock = Arc::new(FakeClock::new(t_night_spike));

        let poller = Poller::new(
            provider,
            Arc::clone(&sender) as Arc<dyn PushSender>,
            Arc::clone(&clock) as Arc<dyn Clock>,
            Arc::clone(&state),
            base_config(&["22:30-07:00"], chrono_tz::Asia::Shanghai),
        )
        .await;

        // Night 1: spikes to 160 during quiet hours -> suppressed, state stays BelowThreshold.
        let s1 = poller.poll_coalesced().await;
        assert_eq!(s1.last_notified_level, NotifiedLevel::BelowThreshold);
        assert!(sender.take_sent().is_empty());

        // Morning 1: cleared to 60 before morning -> stays silent!
        clock.set(t_morning_clear);
        let s2 = poller.poll_coalesced().await;
        assert_eq!(s2.last_notified_level, NotifiedLevel::BelowThreshold);
        assert!(sender.take_sent().is_empty());

        // Night 2: spikes to 160 during quiet hours -> suppressed.
        clock.set(t_next_night_spike);
        let s3 = poller.poll_coalesced().await;
        assert_eq!(s3.last_notified_level, NotifiedLevel::BelowThreshold);
        assert!(sender.take_sent().is_empty());

        // Morning 2: still elevated at 135 -> ONE catch-up alert fires for Usg!
        clock.set(t_next_morning_still_high);
        let s4 = poller.poll_coalesced().await;
        assert_eq!(s4.last_notified_level, NotifiedLevel::Alerted(AlertTier::Usg));
        let sent = sender.take_sent();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].payload.notification.title.contains("轻度污染 (AQI 135)"));
    }

    #[tokio::test]
    async fn multiple_quiet_hours_suppress_midday_nap_catch_up_and_silent_recovery() {
        let tmp = TempDir::new().expect("tempdir");
        let state = Arc::new(
            StateManager::load_or_init(tmp.path().to_path_buf(), AlertTier::Usg)
                .await
                .expect("state"),
        );
        state
            .upsert_subscription(make_sub("https://web.push.apple.com/multi-qh", 10))
            .await
            .expect("sub");

        // Quiet windows in Asia/Shanghai (UTC+8):
        //   22:30-07:00 (14:30-23:00 UTC) and 12:30-14:00 (04:30-06:00 UTC).
        let t_nap_spike_day1 = utc(2026, 6, 1, 5, 0); // 13:00 Shanghai (quiet)
        let t_after_nap_high = utc(2026, 6, 1, 6, 0); // 14:00 Shanghai (awake -> catch-up)
        let t_afternoon_clear = utc(2026, 6, 1, 8, 0); // 16:00 Shanghai (awake -> recovery)
        let t_nap_spike_day2 = utc(2026, 6, 2, 5, 15); // 13:15 Shanghai (quiet)
        let t_after_nap_clear = utc(2026, 6, 2, 6, 0); // 14:00 Shanghai (awake -> silent!)

        let provider = Arc::new(ScriptedProvider::new(vec![
            Ok(reading(140, None, t_nap_spike_day1)),
            Ok(reading(138, None, t_after_nap_high)),
            Ok(reading(70, None, t_afternoon_clear)),
            Ok(reading(160, None, t_nap_spike_day2)),
            Ok(reading(75, None, t_after_nap_clear)),
        ]));
        let sender = Arc::new(FakePushSender::new());
        let clock = Arc::new(FakeClock::new(t_nap_spike_day1));

        let poller = Poller::new(
            provider,
            Arc::clone(&sender) as Arc<dyn PushSender>,
            Arc::clone(&clock) as Arc<dyn Clock>,
            state,
            base_config(&["22:30-07:00", "12:30-14:00"], chrono_tz::Asia::Shanghai),
        )
        .await;

        // 1. Midday nap spike at 13:00 -> suppressed.
        let s1 = poller.poll_coalesced().await;
        assert_eq!(s1.last_notified_level, NotifiedLevel::BelowThreshold);
        assert!(sender.take_sent().is_empty());

        // 2. 14:00 exact end of midday nap while still elevated -> catch-up alert fires!
        clock.set(t_after_nap_high);
        let s2 = poller.poll_coalesced().await;
        assert_eq!(s2.last_notified_level, NotifiedLevel::Alerted(AlertTier::Usg));
        let sent2 = sender.take_sent();
        assert_eq!(sent2.len(), 1);
        assert!(sent2[0].payload.notification.title.contains("轻度污染 (AQI 138)"));

        // 3. Recovers in afternoon -> recovery alert fires, resets to BelowThreshold.
        clock.set(t_afternoon_clear);
        let s3 = poller.poll_coalesced().await;
        assert_eq!(s3.last_notified_level, NotifiedLevel::BelowThreshold);
        assert_eq!(sender.take_sent().len(), 1);

        // 4. Day 2 midday nap spike at 13:15 -> suppressed.
        clock.set(t_nap_spike_day2);
        let s4 = poller.poll_coalesced().await;
        assert_eq!(s4.last_notified_level, NotifiedLevel::BelowThreshold);
        assert!(sender.take_sent().is_empty());

        // 5. Day 2 at 14:00 already cleared -> stays completely silent!
        clock.set(t_after_nap_clear);
        let s5 = poller.poll_coalesced().await;
        assert_eq!(s5.last_notified_level, NotifiedLevel::BelowThreshold);
        assert!(sender.take_sent().is_empty());
    }

    #[tokio::test]
    async fn startup_normalization_outage_fail_open_and_stale_boundaries() {
        let tmp = TempDir::new().expect("tempdir");
        // First run persists Alerted(Usg).
        let state1 = StateManager::load_or_init(tmp.path().to_path_buf(), AlertTier::Usg)
            .await
            .expect("state1");
        state1
            .apply_poll_outcome(Some(NotifiedLevel::Alerted(AlertTier::Usg)), &[])
            .await
            .expect("persist usg");
        drop(state1);

        // Restart with raised min_alert_tier = Unhealthy -> normalizes to BelowThreshold.
        let state2 = Arc::new(
            StateManager::load_or_init(tmp.path().to_path_buf(), AlertTier::Unhealthy)
                .await
                .expect("state2"),
        );
        state2
            .upsert_subscription(make_sub("https://web.push.apple.com/outage", 5))
            .await
            .expect("sub");

        let t1 = utc(2026, 6, 1, 10, 0);
        let t2 = utc(2026, 6, 1, 10, 15);
        let provider = Arc::new(ScriptedProvider::new(vec![
            Ok(reading(175, Some(Pollutant::Pm25), t1)),
            Err(AqiFetchError::RequestFailed("connection reset".to_owned())),
        ]));
        let sender = Arc::new(FakePushSender::new());
        let clock = Arc::new(FakeClock::new(t1));

        let mut cfg = base_config(&[], chrono_tz::UTC);
        cfg.policy.min_alert_tier = MinAlertTier::Unhealthy;
        let poller = Poller::new(
            provider,
            Arc::clone(&sender) as Arc<dyn PushSender>,
            Arc::clone(&clock) as Arc<dyn Clock>,
            state2,
            cfg,
        )
        .await;

        // Initial snapshot reflects normalized BelowThreshold.
        assert_eq!(
            poller.latest_snapshot().await.last_notified_level,
            NotifiedLevel::BelowThreshold
        );

        // First poll succeeds at 175 -> alerts Unhealthy, not stale.
        let s1 = poller.poll_coalesced().await;
        assert_eq!(
            s1.last_notified_level,
            NotifiedLevel::Alerted(AlertTier::Unhealthy)
        );
        assert_eq!(s1.last_error, None);
        assert_eq!(sender.take_sent().len(), 1);

        // Exact stale boundaries (poll_interval = 15m, MAX_POLL_JITTER = 5m => 2*900 + 300 = 2100s):
        let interval = PollInterval::parse("15m").expect("15m");
        // Backward wall-clock jump (now < fetched_at) -> not stale.
        assert!(!s1.is_stale(t1 - TimeDelta::seconds(60), interval));
        // Exact 2 * interval + MAX_POLL_JITTER -> not stale.
        assert!(!s1.is_stale(t1 + TimeDelta::seconds(2_100), interval));
        // 2 * interval + MAX_POLL_JITTER + 1s -> stale.
        assert!(s1.is_stale(t1 + TimeDelta::seconds(2_101), interval));

        // 1m poll_interval + max 5m jitter = 6m (360s) must NOT be flagged stale (threshold = 420s).
        let one_min = PollInterval::parse("1m").expect("1m");
        assert!(!s1.is_stale(t1 + TimeDelta::seconds(360), one_min));
        assert!(!s1.is_stale(t1 + TimeDelta::seconds(420), one_min));
        assert!(s1.is_stale(t1 + TimeDelta::seconds(421), one_min));

        // Second poll fails -> preserves last reading, sets last_error, stale=true,
        // does NOT alter last_notified_level or send false drop alert.
        clock.set(t2);
        let s2 = poller.poll_coalesced().await;
        assert_eq!(s2.last_reading.as_ref().map(|r| r.aqi), Some(AqiValue::new(175)));
        assert!(s2.last_error.as_deref().is_some_and(|e| e.contains("connection reset")));
        assert!(s2.is_stale(t2, interval));
        assert_eq!(
            s2.last_notified_level,
            NotifiedLevel::Alerted(AlertTier::Unhealthy)
        );
        assert!(sender.take_sent().is_empty());
    }

    struct GatedProvider {
        entered: Arc<Notify>,
        release: Arc<Notify>,
        fetch_count: AtomicUsize,
        fetched_at: DateTime<Utc>,
    }

    #[async_trait]
    impl AqiProvider for GatedProvider {
        async fn fetch(&self) -> Result<AqiReading, AqiFetchError> {
            self.fetch_count.fetch_add(1, Ordering::SeqCst);
            self.entered.notify_one();
            self.release.notified().await;
            Ok(reading(130, Some(Pollutant::Pm25), self.fetched_at))
        }
    }

    #[tokio::test]
    async fn concurrent_poll_coalesced_executes_single_fetch_and_single_fanout() {
        let tmp = TempDir::new().expect("tempdir");
        let state = Arc::new(
            StateManager::load_or_init(tmp.path().to_path_buf(), AlertTier::Usg)
                .await
                .expect("state"),
        );
        state
            .upsert_subscription(make_sub("https://web.push.apple.com/coalesce", 8))
            .await
            .expect("sub");

        let now = utc(2026, 6, 1, 12, 0);
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let provider = Arc::new(GatedProvider {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            fetch_count: AtomicUsize::new(0),
            fetched_at: now,
        });
        let sender = Arc::new(FakePushSender::new());

        let poller = Poller::new(
            Arc::clone(&provider) as Arc<dyn AqiProvider>,
            Arc::clone(&sender) as Arc<dyn PushSender>,
            Arc::new(FakeClock::new(now)),
            state,
            base_config(&[], chrono_tz::UTC),
        )
        .await;

        let p1 = poller.clone();
        let h1 = tokio::spawn(async move { p1.poll_coalesced().await });
        // Wait deterministically until leader is actively inside provider.fetch().
        entered.notified().await;

        let p2 = poller.clone();
        let p3 = poller.clone();
        let h2 = tokio::spawn(async move { p2.poll_coalesced().await });
        let h3 = tokio::spawn(async move { p3.poll_coalesced().await });
        tokio::task::yield_now().await;

        // Release the gated fetch.
        release.notify_one();

        let (s1, s2, s3) = tokio::join!(h1, h2, h3);
        let (s1, s2, s3) = (s1.expect("h1"), s2.expect("h2"), s3.expect("h3"));
        assert_eq!(s1, s2);
        assert_eq!(s2, s3);
        assert_eq!(s1.last_reading.as_ref().map(|r| r.aqi), Some(AqiValue::new(130)));
        assert_eq!(s1.last_notified_level, NotifiedLevel::Alerted(AlertTier::Usg));
        assert_eq!(
            provider.fetch_count.load(Ordering::SeqCst),
            1,
            "must execute exactly one upstream AQICN fetch"
        );
        assert_eq!(
            sender.take_sent().len(),
            1,
            "must execute exactly one push fan-out"
        );
    }

    struct NotifyingProvider {
        polled: Arc<Notify>,
        fetch_count: AtomicUsize,
        fetched_at: DateTime<Utc>,
    }

    #[async_trait]
    impl AqiProvider for NotifyingProvider {
        async fn fetch(&self) -> Result<AqiReading, AqiFetchError> {
            self.fetch_count.fetch_add(1, Ordering::SeqCst);
            self.polled.notify_one();
            Ok(reading(42, Some(Pollutant::Pm25), self.fetched_at))
        }
    }

    #[tokio::test]
    async fn run_loop_respects_pre_triggered_and_live_shutdown() {
        let tmp = TempDir::new().expect("tempdir");
        let state = Arc::new(
            StateManager::load_or_init(tmp.path().to_path_buf(), AlertTier::Usg)
                .await
                .expect("state"),
        );
        let now = utc(2026, 6, 1, 12, 0);

        // (a) Pre-triggered shutdown skips startup poll and exits immediately.
        let done_a = Arc::new(Notify::new());
        let provider_a = Arc::new(NotifyingProvider {
            polled: done_a,
            fetch_count: AtomicUsize::new(0),
            fetched_at: now,
        });
        let poller_a = Poller::new(
            Arc::clone(&provider_a) as Arc<dyn AqiProvider>,
            Arc::new(FakePushSender::new()),
            Arc::new(FakeClock::new(now)),
            Arc::clone(&state),
            base_config(&[], chrono_tz::UTC),
        )
        .await;
        let (_tx_a, rx_a) = watch::channel(true);
        poller_a.run_loop(rx_a).await;
        assert_eq!(provider_a.fetch_count.load(Ordering::SeqCst), 0);

        // (b) Live shutdown triggered after startup poll exits cleanly.
        let done_b = Arc::new(Notify::new());
        let provider_b = Arc::new(NotifyingProvider {
            polled: Arc::clone(&done_b),
            fetch_count: AtomicUsize::new(0),
            fetched_at: now,
        });
        let poller_b = Poller::new(
            Arc::clone(&provider_b) as Arc<dyn AqiProvider>,
            Arc::new(FakePushSender::new()),
            Arc::new(FakeClock::new(now)),
            state,
            base_config(&[], chrono_tz::UTC),
        )
        .await;
        let (tx_b, rx_b) = watch::channel(false);
        let loop_handle = tokio::spawn(async move { poller_b.run_loop(rx_b).await });

        done_b.notified().await;
        tx_b.send(true).expect("send shutdown");
        loop_handle.await.expect("run_loop exited cleanly");
        assert_eq!(provider_b.fetch_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn os_jitter_source_bounds_zero_and_spread() {
        use std::collections::HashSet;

        let source = OsJitterSource;
        assert_eq!(source.next_jitter(Duration::ZERO), Duration::ZERO);

        let mut distinct = HashSet::new();
        for _ in 0..64 {
            let sample = source.next_jitter(MAX_POLL_JITTER);
            assert!(
                sample <= MAX_POLL_JITTER,
                "sampled jitter {sample:?} exceeded MAX_POLL_JITTER"
            );
            distinct.insert(sample);
        }
        assert!(
            distinct.len() > 1,
            "expected non-constant jitter spread across 64 samples"
        );
    }

    struct FakeJitterSource(StdMutex<VecDeque<Duration>>);

    impl FakeJitterSource {
        fn new(values: Vec<Duration>) -> Self {
            Self(StdMutex::new(values.into()))
        }
    }

    impl JitterSource for FakeJitterSource {
        fn next_jitter(&self, _max_jitter: Duration) -> Duration {
            self.0
                .lock()
                .expect("jitter lock")
                .pop_front()
                .unwrap_or(Duration::ZERO)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn run_loop_applies_additive_clamped_jitter_and_exits_mid_sleep() {
        let tmp = TempDir::new().expect("tempdir");
        let state = Arc::new(
            StateManager::load_or_init(tmp.path().to_path_buf(), AlertTier::Usg)
                .await
                .expect("state"),
        );
        let now = utc(2026, 6, 1, 12, 0);
        let fetched = Arc::new(Notify::new());
        let provider = Arc::new(NotifyingProvider {
            polled: Arc::clone(&fetched),
            fetch_count: AtomicUsize::new(0),
            fetched_at: now,
        });

        let mut cfg = base_config(&[], chrono_tz::UTC);
        cfg.poll_interval = PollInterval::parse("60s").expect("60s");

        // Sequence: 120s, 300s (max), 999s (must clamp to 300s), 60s (interrupted mid-sleep).
        let jitter = Arc::new(FakeJitterSource::new(vec![
            Duration::from_secs(120),
            Duration::from_secs(300),
            Duration::from_secs(999),
            Duration::from_secs(60),
        ]));

        let poller = Poller::with_jitter_source(
            Arc::clone(&provider) as Arc<dyn AqiProvider>,
            Arc::new(FakePushSender::new()),
            Arc::new(FakeClock::new(now)),
            state,
            cfg,
            jitter,
        )
        .await;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let loop_handle = tokio::spawn(async move { poller.run_loop(shutdown_rx).await });

        // Poll 1 runs immediately at t = 0.
        fetched.notified().await;
        assert_eq!(provider.fetch_count.load(Ordering::SeqCst), 1);

        // Must NOT fire at t = 60s (poll_interval) or t = 179s (60s + 120s - 1s).
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(provider.fetch_count.load(Ordering::SeqCst), 1);

        tokio::time::advance(Duration::from_secs(119)).await;
        tokio::task::yield_now().await;
        assert_eq!(provider.fetch_count.load(Ordering::SeqCst), 1);

        // Poll 2 fires at exact t = 180s (60s + 120s).
        tokio::time::advance(Duration::from_secs(1)).await;
        fetched.notified().await;
        assert_eq!(provider.fetch_count.load(Ordering::SeqCst), 2);

        // Next jitter = 300s => wait = 360s. Must NOT fire after 359s.
        tokio::time::advance(Duration::from_secs(359)).await;
        tokio::task::yield_now().await;
        assert_eq!(provider.fetch_count.load(Ordering::SeqCst), 2);

        // Poll 3 fires at +360s.
        tokio::time::advance(Duration::from_secs(1)).await;
        fetched.notified().await;
        assert_eq!(provider.fetch_count.load(Ordering::SeqCst), 3);

        // Next fake jitter = 999s => clamped to MAX_POLL_JITTER (300s) => wait = 360s.
        tokio::time::advance(Duration::from_secs(359)).await;
        tokio::task::yield_now().await;
        assert_eq!(provider.fetch_count.load(Ordering::SeqCst), 3);

        // Poll 4 fires at +360s (proving clamping to MAX_POLL_JITTER).
        tokio::time::advance(Duration::from_secs(1)).await;
        fetched.notified().await;
        assert_eq!(provider.fetch_count.load(Ordering::SeqCst), 4);

        // Advance partially into next sleep (30s of 120s), then trigger shutdown mid-sleep.
        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::task::yield_now().await;
        shutdown_tx.send(true).expect("shutdown");
        loop_handle.await.expect("run_loop exits cleanly mid-sleep");
        assert_eq!(provider.fetch_count.load(Ordering::SeqCst), 4);
    }
}
