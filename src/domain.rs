//! US EPA 6-tier AQI model, Simplified Chinese copy, and pure alert state machine.

use std::cmp::Ordering;
use std::fmt;

use chrono::{DateTime, Timelike, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};

use crate::config::{Hysteresis, MinAlertTier, QuietSchedule};

/// Wall-clock seam for deterministic testing of timestamps and quiet hours.
pub trait Clock: Send + Sync {
    /// Return the current UTC timestamp.
    fn now_utc(&self) -> DateTime<Utc>;
}

/// Production [`Clock`] backed by [`Utc::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Alert-eligible US EPA AQI tier (reusing [`MinAlertTier`] as the single source of truth).
pub type AlertTier = MinAlertTier;

/// Validated non-negative US EPA AQI reading (`0..=u16::MAX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AqiValue(u16);

impl AqiValue {
    /// Construct an [`AqiValue`] from a `u16`.
    #[must_use]
    pub const fn new(value: u16) -> Self {
        Self(value)
    }

    /// Checked conversion from `i64` (rejects negative values and values `> u16::MAX`).
    #[must_use]
    pub fn try_from_i64(value: i64) -> Option<Self> {
        u16::try_from(value).ok().map(Self)
    }

    /// Return the raw numeric AQI value.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }
}

impl fmt::Display for AqiValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Criteria air pollutants tracked from AQICN readings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Pollutant {
    /// Fine particulate matter (`PM2.5`).
    Pm25,
    /// Coarse particulate matter (`PM10`).
    Pm10,
    /// Ground-level ozone (`O₃`).
    O3,
    /// Nitrogen dioxide (`NO₂`).
    No2,
    /// Sulfur dioxide (`SO₂`).
    So2,
    /// Carbon monoxide (`CO`).
    Co,
}

impl Pollutant {
    /// Parse an AQICN `dominentpol` or `iaqi` pollutant key, ignoring weather/unknown keys.
    #[must_use]
    pub fn parse_aqicn_key(key: &str) -> Option<Self> {
        if key.eq_ignore_ascii_case("pm25") {
            Some(Self::Pm25)
        } else if key.eq_ignore_ascii_case("pm10") {
            Some(Self::Pm10)
        } else if key.eq_ignore_ascii_case("o3") {
            Some(Self::O3)
        } else if key.eq_ignore_ascii_case("no2") {
            Some(Self::No2)
        } else if key.eq_ignore_ascii_case("so2") {
            Some(Self::So2)
        } else if key.eq_ignore_ascii_case("co") {
            Some(Self::Co)
        } else {
            None
        }
    }

    /// Canonical lowercase API code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Pm25 => "pm25",
            Self::Pm10 => "pm10",
            Self::O3 => "o3",
            Self::No2 => "no2",
            Self::So2 => "so2",
            Self::Co => "co",
        }
    }

    /// Human-readable pollutant label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pm25 => "PM2.5",
            Self::Pm10 => "PM10",
            Self::O3 => "O₃",
            Self::No2 => "NO₂",
            Self::So2 => "SO₂",
            Self::Co => "CO",
        }
    }
}

/// US EPA 6-tier air quality classification in ascending severity order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AqiTier {
    /// `0–50`: 优 (Good).
    Good,
    /// `51–100`: 良 (Moderate).
    Moderate,
    /// `101–150`: 轻度污染 (Unhealthy for Sensitive Groups).
    Usg,
    /// `151–200`: 中度污染 (Unhealthy).
    Unhealthy,
    /// `201–300`: 重度污染 (Very Unhealthy).
    VeryUnhealthy,
    /// `301+`: 严重污染 (Hazardous).
    Hazardous,
}

impl AqiTier {
    /// Classify an [`AqiValue`] into the fixed US EPA 6-tier scale.
    #[must_use]
    pub const fn from_aqi(aqi: AqiValue) -> Self {
        match aqi.value() {
            0..=50 => Self::Good,
            51..=100 => Self::Moderate,
            101..=150 => Self::Usg,
            151..=200 => Self::Unhealthy,
            201..=300 => Self::VeryUnhealthy,
            301..=u16::MAX => Self::Hazardous,
        }
    }

    /// Canonical snake-case tier identifier.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Moderate => "moderate",
            Self::Usg => "usg",
            Self::Unhealthy => "unhealthy",
            Self::VeryUnhealthy => "very_unhealthy",
            Self::Hazardous => "hazardous",
        }
    }

    /// Simplified Chinese tier label.
    #[must_use]
    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Good => "优",
            Self::Moderate => "良",
            Self::Usg => "轻度污染",
            Self::Unhealthy => "中度污染",
            Self::VeryUnhealthy => "重度污染",
            Self::Hazardous => "严重污染",
        }
    }

    /// Leading color-dot emoji for UI badges and push notification titles.
    #[must_use]
    pub const fn emoji(self) -> &'static str {
        match self {
            Self::Good => "🟢",
            Self::Moderate => "🟡",
            Self::Usg => "🟠",
            Self::Unhealthy => "🔴",
            Self::VeryUnhealthy => "🟣",
            Self::Hazardous => "🟤",
        }
    }

    /// Theme accent color hex code for the tier.
    #[must_use]
    pub const fn color_hex(self) -> &'static str {
        match self {
            Self::Good => "#009966",
            Self::Moderate => "#d4a017",
            Self::Usg => "#ff9933",
            Self::Unhealthy => "#cc0033",
            Self::VeryUnhealthy => "#660099",
            Self::Hazardous => "#7e0023",
        }
    }

    /// Simplified Chinese health guidance for the tier.
    #[must_use]
    pub const fn advice_zh(self) -> &'static str {
        match self {
            Self::Good => "空气质量令人满意，基本无空气污染，适合各类户外活动。",
            Self::Moderate => "空气质量可接受，极少数异常敏感人群应减少户外活动。",
            Self::Usg => "儿童、老年人及心脏病、呼吸系统疾病患者应减少长时间、高强度的户外锻炼。",
            Self::Unhealthy => "敏感人群避免户外运动，一般人群适量减少户外活动，建议关闭门窗。",
            Self::VeryUnhealthy => "儿童、老年人和病人应停留在室内，一般人群避免户外活动，建议开启空气净化器。",
            Self::Hazardous => "所有人群应尽量停留在室内，紧闭门窗并持续开启空气净化器。",
        }
    }

    /// Minimum inclusive AQI value for this tier.
    #[must_use]
    pub const fn min_aqi(self) -> u16 {
        match self {
            Self::Good => 0,
            Self::Moderate => 51,
            Self::Usg => 101,
            Self::Unhealthy => 151,
            Self::VeryUnhealthy => 201,
            Self::Hazardous => 301,
        }
    }

    /// Convert into an [`AlertTier`] if this tier is alert-eligible (`>= 101`).
    #[must_use]
    pub const fn into_alert_tier(self) -> Option<AlertTier> {
        match self {
            Self::Good | Self::Moderate => None,
            Self::Usg => Some(AlertTier::Usg),
            Self::Unhealthy => Some(AlertTier::Unhealthy),
            Self::VeryUnhealthy => Some(AlertTier::VeryUnhealthy),
            Self::Hazardous => Some(AlertTier::Hazardous),
        }
    }
}

impl From<AlertTier> for AqiTier {
    fn from(tier: AlertTier) -> Self {
        match tier {
            AlertTier::Usg => Self::Usg,
            AlertTier::Unhealthy => Self::Unhealthy,
            AlertTier::VeryUnhealthy => Self::VeryUnhealthy,
            AlertTier::Hazardous => Self::Hazardous,
        }
    }
}

/// Last alerted air quality level persisted across polls and restarts.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(tag = "kind", content = "tier", rename_all = "snake_case")]
pub enum NotifiedLevel {
    /// Current AQI has not crossed `--min-alert-tier` (or has recovered below it).
    #[default]
    BelowThreshold,
    /// Last notification was for an alert-eligible US EPA tier (`>= 101`).
    Alerted(AlertTier),
}

impl NotifiedLevel {
    /// Normalize a persisted level against the active `--min-alert-tier`.
    ///
    /// If `--min-alert-tier` was raised above a previously persisted alert tier,
    /// resets the level to [`NotifiedLevel::BelowThreshold`].
    #[must_use]
    pub const fn normalize(self, min_alert_tier: MinAlertTier) -> Self {
        match self {
            Self::BelowThreshold => Self::BelowThreshold,
            Self::Alerted(tier) => {
                if tier.min_aqi() < min_alert_tier.min_aqi() {
                    Self::BelowThreshold
                } else {
                    Self::Alerted(tier)
                }
            }
        }
    }

    /// Map an [`AqiTier`] to its corresponding [`NotifiedLevel`] under `min_alert_tier`.
    #[must_use]
    pub const fn from_tier(tier: AqiTier, min_alert_tier: MinAlertTier) -> Self {
        match tier.into_alert_tier() {
            Some(alert_tier) if alert_tier.min_aqi() >= min_alert_tier.min_aqi() => {
                Self::Alerted(alert_tier)
            }
            Some(_) | None => Self::BelowThreshold,
        }
    }
}

/// Alert evaluation policy derived from validated CLI configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertPolicy {
    /// Minimum alert-eligible tier threshold.
    pub min_alert_tier: MinAlertTier,
    /// Downward AQI hysteresis margin (`0..50`).
    pub hysteresis: Hysteresis,
    /// Quiet hours schedule evaluated in `tz`.
    pub quiet_hours: QuietSchedule,
    /// Embedded IANA timezone for quiet hours evaluation.
    pub tz: Tz,
}

impl AlertPolicy {
    /// Return `true` if `now_utc` falls inside any configured quiet window in [`Self::tz`].
    #[must_use]
    pub fn is_quiet(&self, now_utc: DateTime<Utc>) -> bool {
        if self.quiet_hours.is_empty() {
            return false;
        }
        let local = now_utc.with_timezone(&self.tz);
        let minute_of_day = u16::try_from(local.hour() * 60 + local.minute()).unwrap_or(0);
        self.quiet_hours.contains_minute(minute_of_day)
    }
}

/// Direction of an alertable AQI tier transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertDirection {
    /// AQI moved into a strictly higher alert tier.
    Worsened,
    /// AQI improved past the downward hysteresis ceiling into a lower level.
    Improved,
}

/// Pure result of evaluating a new AQI reading against the previous notified level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionDecision {
    /// Reading arrived during quiet hours; keep `prev` unchanged and send nothing.
    SuppressQuietHours,
    /// No notification required (same tier, both below threshold, or absorbed by hysteresis).
    NoChange,
    /// Emit a notification and advance state to `next` (upon delivery policy completion).
    Notify {
        /// New [`NotifiedLevel`] corresponding to `reading_aqi`.
        next: NotifiedLevel,
        /// Whether air quality worsened or improved.
        direction: AlertDirection,
        /// Exact [`AqiTier`] of the current reading.
        current_tier: AqiTier,
    },
}

/// Evaluate whether `reading_aqi` triggers a notification given `prev`, `policy`, and `now_utc`.
#[must_use]
pub fn evaluate_transition(
    prev: NotifiedLevel,
    reading_aqi: AqiValue,
    policy: &AlertPolicy,
    now_utc: DateTime<Utc>,
) -> TransitionDecision {
    let prev = prev.normalize(policy.min_alert_tier);

    if policy.is_quiet(now_utc) {
        return TransitionDecision::SuppressQuietHours;
    }

    let current_tier = AqiTier::from_aqi(reading_aqi);
    let raw_level = NotifiedLevel::from_tier(current_tier, policy.min_alert_tier);

    match raw_level.cmp(&prev) {
        Ordering::Greater => TransitionDecision::Notify {
            next: raw_level,
            direction: AlertDirection::Worsened,
            current_tier,
        },
        Ordering::Equal => TransitionDecision::NoChange,
        Ordering::Less => match prev {
            NotifiedLevel::Alerted(prev_tier) => {
                let drop_ceiling = prev_tier
                    .min_aqi()
                    .saturating_sub(1)
                    .saturating_sub(policy.hysteresis.value());
                if reading_aqi.value() <= drop_ceiling {
                    TransitionDecision::Notify {
                        next: raw_level,
                        direction: AlertDirection::Improved,
                        current_tier,
                    }
                } else {
                    TransitionDecision::NoChange
                }
            }
            NotifiedLevel::BelowThreshold => TransitionDecision::NoChange,
        },
    }
}

/// Rendered Simplified Chinese push notification content and optional badge count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationCopy {
    /// Notification title (prefixed with tier or bell emoji).
    pub title: String,
    /// Notification body in Simplified Chinese.
    pub body: String,
    /// Top-level Declarative Web Push `app_badge` integer (`None` omits the field).
    pub app_badge: Option<u16>,
}

/// Build Simplified Chinese alert notification copy for a tier transition.
#[must_use]
pub fn build_alert_copy(
    location_name: &str,
    aqi: AqiValue,
    dominant: Option<Pollutant>,
    direction: AlertDirection,
    next: NotifiedLevel,
    current_tier: AqiTier,
) -> NotificationCopy {
    let emoji = current_tier.emoji();
    let label = current_tier.label_zh();
    let aqi_num = aqi.value();

    let (title, app_badge) = match (direction, next) {
        (AlertDirection::Worsened, _) => (
            format!("{emoji} {location_name} 空气质量：{label} (AQI {aqi_num})"),
            Some(aqi_num),
        ),
        (AlertDirection::Improved, NotifiedLevel::BelowThreshold) => (
            format!("{emoji} {location_name} 空气质量恢复：{label} (AQI {aqi_num})"),
            Some(0),
        ),
        (AlertDirection::Improved, NotifiedLevel::Alerted(_)) => (
            format!("{emoji} {location_name} 空气质量改善：{label} (AQI {aqi_num})"),
            Some(aqi_num),
        ),
    };

    let body = match dominant {
        Some(pol) => format!("主要污染物 {}。{}", pol.label(), current_tier.advice_zh()),
        None => current_tier.advice_zh().to_owned(),
    };

    NotificationCopy {
        title,
        body,
        app_badge,
    }
}

/// Build Simplified Chinese test notification copy (always omits `app_badge`).
#[must_use]
pub fn build_test_copy(
    location_name: &str,
    current: Option<(AqiValue, AqiTier, Option<Pollutant>)>,
) -> NotificationCopy {
    let title = format!("🔔 {location_name} 空气质量测试通知");
    let body = match current {
        Some((aqi, tier, Some(pol))) => format!(
            "当前空气质量：{} {} (AQI {})，主要污染物 {}。推送配置正常。",
            tier.emoji(),
            tier.label_zh(),
            aqi.value(),
            pol.label(),
        ),
        Some((aqi, tier, None)) => format!(
            "当前空气质量：{} {} (AQI {})。推送配置正常。",
            tier.emoji(),
            tier.label_zh(),
            aqi.value(),
        ),
        None => "推送配置正常，暂无最新空气质量读数。".to_owned(),
    };

    NotificationCopy {
        title,
        body,
        app_badge: None,
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn utc(year: i32, month: u32, day: u32, hour: u32, min: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, hour, min, 0)
            .single()
            .expect("valid utc datetime")
    }

    fn policy(min_alert_tier: MinAlertTier, hysteresis: u16) -> AlertPolicy {
        AlertPolicy {
            min_alert_tier,
            hysteresis: Hysteresis::new(hysteresis).expect("valid hysteresis"),
            quiet_hours: QuietSchedule::empty(),
            tz: chrono_tz::UTC,
        }
    }

    #[test]
    fn aqi_value_checked_conversions() {
        assert_eq!(AqiValue::try_from_i64(-1), None);
        assert_eq!(AqiValue::try_from_i64(0), Some(AqiValue::new(0)));
        assert_eq!(
            AqiValue::try_from_i64(i64::from(u16::MAX)),
            Some(AqiValue::new(u16::MAX))
        );
        assert_eq!(AqiValue::try_from_i64(i64::from(u16::MAX) + 1), None);
        assert_eq!(AqiValue::new(128).to_string(), "128");
    }

    #[test]
    fn pollutant_parsing_and_labels() {
        let cases = [
            ("pm25", Pollutant::Pm25, "pm25", "PM2.5"),
            ("PM25", Pollutant::Pm25, "pm25", "PM2.5"),
            ("pm10", Pollutant::Pm10, "pm10", "PM10"),
            ("o3", Pollutant::O3, "o3", "O₃"),
            ("no2", Pollutant::No2, "no2", "NO₂"),
            ("so2", Pollutant::So2, "so2", "SO₂"),
            ("co", Pollutant::Co, "co", "CO"),
        ];
        for (raw, expected, code, label) in cases {
            let parsed = Pollutant::parse_aqicn_key(raw).expect("valid pollutant");
            assert_eq!(parsed, expected);
            assert_eq!(parsed.code(), code);
            assert_eq!(parsed.label(), label);
        }

        for ignored in ["", "t", "h", "dew", "w", "p", "pm2.5", "unknown"] {
            assert_eq!(Pollutant::parse_aqicn_key(ignored), None);
        }
    }

    #[test]
    fn exact_us_epa_tier_boundaries_and_metadata() {
        let cases = [
            (0, AqiTier::Good, "good", "优", "🟢", 0, None),
            (50, AqiTier::Good, "good", "优", "🟢", 0, None),
            (51, AqiTier::Moderate, "moderate", "良", "🟡", 51, None),
            (100, AqiTier::Moderate, "moderate", "良", "🟡", 51, None),
            (
                101,
                AqiTier::Usg,
                "usg",
                "轻度污染",
                "🟠",
                101,
                Some(AlertTier::Usg),
            ),
            (
                150,
                AqiTier::Usg,
                "usg",
                "轻度污染",
                "🟠",
                101,
                Some(AlertTier::Usg),
            ),
            (
                151,
                AqiTier::Unhealthy,
                "unhealthy",
                "中度污染",
                "🔴",
                151,
                Some(AlertTier::Unhealthy),
            ),
            (
                200,
                AqiTier::Unhealthy,
                "unhealthy",
                "中度污染",
                "🔴",
                151,
                Some(AlertTier::Unhealthy),
            ),
            (
                201,
                AqiTier::VeryUnhealthy,
                "very_unhealthy",
                "重度污染",
                "🟣",
                201,
                Some(AlertTier::VeryUnhealthy),
            ),
            (
                300,
                AqiTier::VeryUnhealthy,
                "very_unhealthy",
                "重度污染",
                "🟣",
                201,
                Some(AlertTier::VeryUnhealthy),
            ),
            (
                301,
                AqiTier::Hazardous,
                "hazardous",
                "严重污染",
                "🟤",
                301,
                Some(AlertTier::Hazardous),
            ),
            (
                u16::MAX,
                AqiTier::Hazardous,
                "hazardous",
                "严重污染",
                "🟤",
                301,
                Some(AlertTier::Hazardous),
            ),
        ];

        for (aqi, expected_tier, code, label, emoji, min_aqi, alert_tier) in cases {
            let tier = AqiTier::from_aqi(AqiValue::new(aqi));
            assert_eq!(tier, expected_tier, "aqi {aqi}");
            assert_eq!(tier.code(), code);
            assert_eq!(tier.label_zh(), label);
            assert_eq!(tier.emoji(), emoji);
            assert_eq!(tier.min_aqi(), min_aqi);
            assert!(tier.color_hex().starts_with('#') && tier.color_hex().len() == 7);
            assert_ne!(tier.advice_zh(), "");
            assert_eq!(tier.into_alert_tier(), alert_tier);
            if let Some(at) = alert_tier {
                assert_eq!(AqiTier::from(at), tier);
            }
        }
    }

    #[test]
    fn upward_transitions_and_below_threshold_silence() {
        let p = policy(MinAlertTier::Usg, 10);
        let now = utc(2026, 6, 1, 12, 0);

        // Good <-> Moderate below threshold never alerts.
        assert_eq!(
            evaluate_transition(NotifiedLevel::BelowThreshold, AqiValue::new(25), &p, now),
            TransitionDecision::NoChange
        );
        assert_eq!(
            evaluate_transition(NotifiedLevel::BelowThreshold, AqiValue::new(100), &p, now),
            TransitionDecision::NoChange
        );

        // Crossing into Usg triggers immediately.
        assert_eq!(
            evaluate_transition(NotifiedLevel::BelowThreshold, AqiValue::new(101), &p, now),
            TransitionDecision::Notify {
                next: NotifiedLevel::Alerted(AlertTier::Usg),
                direction: AlertDirection::Worsened,
                current_tier: AqiTier::Usg,
            }
        );

        // Same tier stays silent.
        assert_eq!(
            evaluate_transition(
                NotifiedLevel::Alerted(AlertTier::Usg),
                AqiValue::new(150),
                &p,
                now
            ),
            TransitionDecision::NoChange
        );

        // Multi-tier upward jump triggers immediately to true tier.
        assert_eq!(
            evaluate_transition(
                NotifiedLevel::Alerted(AlertTier::Usg),
                AqiValue::new(250),
                &p,
                now
            ),
            TransitionDecision::Notify {
                next: NotifiedLevel::Alerted(AlertTier::VeryUnhealthy),
                direction: AlertDirection::Worsened,
                current_tier: AqiTier::VeryUnhealthy,
            }
        );
    }

    #[test]
    fn downward_hysteresis_exact_boundaries_and_multi_tier_drops() {
        let p = policy(MinAlertTier::Usg, 10);
        let now = utc(2026, 6, 1, 12, 0);

        // From Usg (min 101), drop_ceiling = (101 - 1) - 10 = 90.
        assert_eq!(
            evaluate_transition(
                NotifiedLevel::Alerted(AlertTier::Usg),
                AqiValue::new(91),
                &p,
                now
            ),
            TransitionDecision::NoChange
        );
        assert_eq!(
            evaluate_transition(
                NotifiedLevel::Alerted(AlertTier::Usg),
                AqiValue::new(90),
                &p,
                now
            ),
            TransitionDecision::Notify {
                next: NotifiedLevel::BelowThreshold,
                direction: AlertDirection::Improved,
                current_tier: AqiTier::Moderate,
            }
        );
        assert_eq!(
            evaluate_transition(
                NotifiedLevel::Alerted(AlertTier::Usg),
                AqiValue::new(89),
                &p,
                now
            ),
            TransitionDecision::Notify {
                next: NotifiedLevel::BelowThreshold,
                direction: AlertDirection::Improved,
                current_tier: AqiTier::Moderate,
            }
        );

        // From Unhealthy (min 151), drop_ceiling = (151 - 1) - 10 = 140.
        assert_eq!(
            evaluate_transition(
                NotifiedLevel::Alerted(AlertTier::Unhealthy),
                AqiValue::new(141),
                &p,
                now
            ),
            TransitionDecision::NoChange
        );
        assert_eq!(
            evaluate_transition(
                NotifiedLevel::Alerted(AlertTier::Unhealthy),
                AqiValue::new(140),
                &p,
                now
            ),
            TransitionDecision::Notify {
                next: NotifiedLevel::Alerted(AlertTier::Usg),
                direction: AlertDirection::Improved,
                current_tier: AqiTier::Usg,
            }
        );

        // Multi-tier drop: Unhealthy (160) -> Moderate (95).
        // 95 <= 140 meets Unhealthy's drop_ceiling and transitions directly to BelowThreshold / Moderate!
        assert_eq!(
            evaluate_transition(
                NotifiedLevel::Alerted(AlertTier::Unhealthy),
                AqiValue::new(95),
                &p,
                now
            ),
            TransitionDecision::Notify {
                next: NotifiedLevel::BelowThreshold,
                direction: AlertDirection::Improved,
                current_tier: AqiTier::Moderate,
            }
        );

        // Hysteresis = 0 drops immediately at tier boundary - 1.
        let p_zero = policy(MinAlertTier::Usg, 0);
        assert_eq!(
            evaluate_transition(
                NotifiedLevel::Alerted(AlertTier::Usg),
                AqiValue::new(100),
                &p_zero,
                now
            ),
            TransitionDecision::Notify {
                next: NotifiedLevel::BelowThreshold,
                direction: AlertDirection::Improved,
                current_tier: AqiTier::Moderate,
            }
        );
    }

    #[test]
    fn normalizes_persisted_level_when_min_alert_tier_increases() {
        assert_eq!(
            NotifiedLevel::Alerted(AlertTier::Usg).normalize(MinAlertTier::Unhealthy),
            NotifiedLevel::BelowThreshold
        );
        assert_eq!(
            NotifiedLevel::Alerted(AlertTier::Unhealthy).normalize(MinAlertTier::Unhealthy),
            NotifiedLevel::Alerted(AlertTier::Unhealthy)
        );
        assert_eq!(
            NotifiedLevel::Alerted(AlertTier::Hazardous).normalize(MinAlertTier::VeryUnhealthy),
            NotifiedLevel::Alerted(AlertTier::Hazardous)
        );

        // Raising --min-alert-tier from 101 to 151 while persisted state was Usg:
        // reading AQI 120 should NOT emit a false recovery notification.
        let p = policy(MinAlertTier::Unhealthy, 10);
        let now = utc(2026, 6, 1, 12, 0);
        assert_eq!(
            evaluate_transition(
                NotifiedLevel::Alerted(AlertTier::Usg),
                AqiValue::new(120),
                &p,
                now
            ),
            TransitionDecision::NoChange
        );
        // Reading AQI 155 fires Worsened into Unhealthy.
        assert_eq!(
            evaluate_transition(
                NotifiedLevel::Alerted(AlertTier::Usg),
                AqiValue::new(155),
                &p,
                now
            ),
            TransitionDecision::Notify {
                next: NotifiedLevel::Alerted(AlertTier::Unhealthy),
                direction: AlertDirection::Worsened,
                current_tier: AqiTier::Unhealthy,
            }
        );
    }

    #[test]
    fn quiet_hours_same_day_overnight_multi_window_and_dst_transitions() {
        // Same-day window in Asia/Shanghai (UTC+8): 13:00-15:00 local = 05:00-07:00 UTC.
        let same_day = AlertPolicy {
            min_alert_tier: MinAlertTier::Usg,
            hysteresis: Hysteresis::default(),
            quiet_hours: QuietSchedule::parse_cli_values(["13:00-15:00"]).expect("valid"),
            tz: chrono_tz::Asia::Shanghai,
        };
        assert!(!same_day.is_quiet(utc(2026, 6, 1, 4, 59)));
        assert!(same_day.is_quiet(utc(2026, 6, 1, 5, 0)));
        assert!(same_day.is_quiet(utc(2026, 6, 1, 6, 59)));
        assert!(!same_day.is_quiet(utc(2026, 6, 1, 7, 0)));

        // Multiple windows in Asia/Shanghai (UTC+8):
        // Overnight 22:30-07:00 (14:30-23:00 UTC) + Midday nap 12:30-14:00 (04:30-06:00 UTC).
        let multi = AlertPolicy {
            min_alert_tier: MinAlertTier::Usg,
            hysteresis: Hysteresis::default(),
            quiet_hours: QuietSchedule::parse_cli_values(["22:30-07:00", "12:30-14:00"])
                .expect("valid multi"),
            tz: chrono_tz::Asia::Shanghai,
        };
        // Midday nap boundaries
        assert!(!multi.is_quiet(utc(2026, 6, 1, 4, 29)));
        assert!(multi.is_quiet(utc(2026, 6, 1, 4, 30)));
        assert!(multi.is_quiet(utc(2026, 6, 1, 5, 59)));
        assert!(!multi.is_quiet(utc(2026, 6, 1, 6, 0)));
        // Overnight boundaries
        assert!(!multi.is_quiet(utc(2026, 6, 1, 14, 29)));
        assert!(multi.is_quiet(utc(2026, 6, 1, 14, 30)));
        assert!(multi.is_quiet(utc(2026, 6, 1, 22, 59)));
        assert!(!multi.is_quiet(utc(2026, 6, 1, 23, 0)));

        // Suppresses transition inside both windows, notifies outside both.
        assert_eq!(
            evaluate_transition(
                NotifiedLevel::BelowThreshold,
                AqiValue::new(180),
                &multi,
                utc(2026, 6, 1, 5, 0)
            ),
            TransitionDecision::SuppressQuietHours
        );
        assert_eq!(
            evaluate_transition(
                NotifiedLevel::BelowThreshold,
                AqiValue::new(180),
                &multi,
                utc(2026, 6, 1, 15, 0)
            ),
            TransitionDecision::SuppressQuietHours
        );
        assert_eq!(
            evaluate_transition(
                NotifiedLevel::BelowThreshold,
                AqiValue::new(180),
                &multi,
                utc(2026, 6, 1, 6, 0)
            ),
            TransitionDecision::Notify {
                next: NotifiedLevel::Alerted(AlertTier::Unhealthy),
                direction: AlertDirection::Worsened,
                current_tier: AqiTier::Unhealthy,
            }
        );

        // DST in America/Los_Angeles:
        // 2026-03-08 spring forward at 02:00 PST (-08) -> 03:00 PDT (-07).
        // Quiet hours 22:00-07:00 local:
        // 2026-03-08 05:59 UTC = 2026-03-07 21:59 PST -> not quiet.
        // 2026-03-08 06:00 UTC = 2026-03-07 22:00 PST -> quiet.
        // 2026-03-08 13:59 UTC = 2026-03-08 06:59 PDT -> quiet.
        // 2026-03-08 14:00 UTC = 2026-03-08 07:00 PDT -> not quiet.
        let la_policy = AlertPolicy {
            min_alert_tier: MinAlertTier::Usg,
            hysteresis: Hysteresis::default(),
            quiet_hours: QuietSchedule::parse_cli_values(["22:00-07:00"]).expect("valid"),
            tz: chrono_tz::America::Los_Angeles,
        };
        assert!(!la_policy.is_quiet(utc(2026, 3, 8, 5, 59)));
        assert!(la_policy.is_quiet(utc(2026, 3, 8, 6, 0)));
        assert!(la_policy.is_quiet(utc(2026, 3, 8, 13, 59)));
        assert!(!la_policy.is_quiet(utc(2026, 3, 8, 14, 0)));

        // 2026-11-01 fall back at 02:00 PDT (-07) -> 01:00 PST (-08).
        // 2026-11-01 04:59 UTC = 2026-10-31 21:59 PDT -> not quiet.
        // 2026-11-01 05:00 UTC = 2026-10-31 22:00 PDT -> quiet.
        // 2026-11-01 14:59 UTC = 2026-11-01 06:59 PST -> quiet.
        // 2026-11-01 15:00 UTC = 2026-11-01 07:00 PST -> not quiet.
        assert!(!la_policy.is_quiet(utc(2026, 11, 1, 4, 59)));
        assert!(la_policy.is_quiet(utc(2026, 11, 1, 5, 0)));
        assert!(la_policy.is_quiet(utc(2026, 11, 1, 14, 59)));
        assert!(!la_policy.is_quiet(utc(2026, 11, 1, 15, 0)));
    }

    #[test]
    fn builds_simplified_chinese_alert_and_test_copy() {
        let worsened = build_alert_copy(
            "家",
            AqiValue::new(128),
            Some(Pollutant::Pm25),
            AlertDirection::Worsened,
            NotifiedLevel::Alerted(AlertTier::Usg),
            AqiTier::Usg,
        );
        assert_eq!(worsened.title, "🟠 家 空气质量：轻度污染 (AQI 128)");
        assert_eq!(
            worsened.body,
            format!("主要污染物 PM2.5。{}", AqiTier::Usg.advice_zh())
        );
        assert_eq!(worsened.app_badge, Some(128));

        let improved_lower = build_alert_copy(
            "家",
            AqiValue::new(135),
            None,
            AlertDirection::Improved,
            NotifiedLevel::Alerted(AlertTier::Usg),
            AqiTier::Usg,
        );
        assert_eq!(improved_lower.title, "🟠 家 空气质量改善：轻度污染 (AQI 135)");
        assert_eq!(improved_lower.body, AqiTier::Usg.advice_zh());
        assert_eq!(improved_lower.app_badge, Some(135));

        let recovered = build_alert_copy(
            "家",
            AqiValue::new(42),
            Some(Pollutant::O3),
            AlertDirection::Improved,
            NotifiedLevel::BelowThreshold,
            AqiTier::Good,
        );
        assert_eq!(recovered.title, "🟢 家 空气质量恢复：优 (AQI 42)");
        assert_eq!(
            recovered.body,
            format!("主要污染物 O₃。{}", AqiTier::Good.advice_zh())
        );
        assert_eq!(recovered.app_badge, Some(0));

        let test_with_reading = build_test_copy(
            "家",
            Some((AqiValue::new(165), AqiTier::Unhealthy, Some(Pollutant::Pm10))),
        );
        assert_eq!(test_with_reading.title, "🔔 家 空气质量测试通知");
        assert!(test_with_reading.body.contains("🔴 中度污染 (AQI 165)"));
        assert!(test_with_reading.body.contains("PM10"));
        assert_eq!(test_with_reading.app_badge, None);

        let test_without_dominant =
            build_test_copy("家", Some((AqiValue::new(40), AqiTier::Good, None)));
        assert!(test_without_dominant.body.contains("🟢 优 (AQI 40)"));
        assert!(!test_without_dominant.body.contains("主要污染物"));
        assert_eq!(test_without_dominant.app_badge, None);

        let test_no_reading = build_test_copy("家", None);
        assert_eq!(test_no_reading.title, "🔔 家 空气质量测试通知");
        assert!(test_no_reading.body.contains("暂无最新空气质量读数"));
        assert_eq!(test_no_reading.app_badge, None);
    }

    // Independent reference oracle written directly against raw numeric US EPA thresholds
    // and raw local clock math (does not delegate to AqiTier::from_aqi / NotifiedLevel::from_tier / QuietHours::contains_minute).
    fn reference_oracle(
        prev: NotifiedLevel,
        aqi: u16,
        min_alert_tier: MinAlertTier,
        hysteresis: u16,
        quiet_bounds: &[(u16, u16)],
        tz: Tz,
        now_utc: DateTime<Utc>,
    ) -> TransitionDecision {
        let min_threshold: u16 = match min_alert_tier {
            MinAlertTier::Usg => 101,
            MinAlertTier::Unhealthy => 151,
            MinAlertTier::VeryUnhealthy => 201,
            MinAlertTier::Hazardous => 301,
        };

        let prev_rank: u8 = match prev {
            NotifiedLevel::BelowThreshold => 0,
            NotifiedLevel::Alerted(AlertTier::Usg) => u8::from(101 >= min_threshold),
            NotifiedLevel::Alerted(AlertTier::Unhealthy) => {
                if 151 >= min_threshold { 2 } else { 0 }
            }
            NotifiedLevel::Alerted(AlertTier::VeryUnhealthy) => {
                if 201 >= min_threshold { 3 } else { 0 }
            }
            NotifiedLevel::Alerted(AlertTier::Hazardous) => {
                if 301 >= min_threshold { 4 } else { 0 }
            }
        };

        if !quiet_bounds.is_empty() {
            let local = now_utc.with_timezone(&tz);
            let m = u16::try_from(local.hour() * 60 + local.minute()).expect("minute fits u16");
            let is_quiet = quiet_bounds.iter().any(|&(start_m, end_m)| {
                if start_m < end_m {
                    m >= start_m && m < end_m
                } else {
                    m >= start_m || m < end_m
                }
            });
            if is_quiet {
                return TransitionDecision::SuppressQuietHours;
            }
        }

        let current_tier = if aqi <= 50 {
            AqiTier::Good
        } else if aqi <= 100 {
            AqiTier::Moderate
        } else if aqi <= 150 {
            AqiTier::Usg
        } else if aqi <= 200 {
            AqiTier::Unhealthy
        } else if aqi <= 300 {
            AqiTier::VeryUnhealthy
        } else {
            AqiTier::Hazardous
        };

        let (raw_rank, raw_level) = if aqi < min_threshold {
            (0u8, NotifiedLevel::BelowThreshold)
        } else if aqi <= 150 {
            (1u8, NotifiedLevel::Alerted(AlertTier::Usg))
        } else if aqi <= 200 {
            (2u8, NotifiedLevel::Alerted(AlertTier::Unhealthy))
        } else if aqi <= 300 {
            (3u8, NotifiedLevel::Alerted(AlertTier::VeryUnhealthy))
        } else {
            (4u8, NotifiedLevel::Alerted(AlertTier::Hazardous))
        };

        match raw_rank.cmp(&prev_rank) {
            Ordering::Greater => TransitionDecision::Notify {
                next: raw_level,
                direction: AlertDirection::Worsened,
                current_tier,
            },
            Ordering::Equal => TransitionDecision::NoChange,
            Ordering::Less => {
                let prev_floor: u16 = match prev_rank {
                    1 => 101,
                    2 => 151,
                    3 => 201,
                    4 => 301,
                    _ => unreachable!("prev_rank > raw_rank >= 0"),
                };
                let drop_ceiling = (prev_floor - 1).saturating_sub(hysteresis);
                if aqi <= drop_ceiling {
                    TransitionDecision::Notify {
                        next: raw_level,
                        direction: AlertDirection::Improved,
                        current_tier,
                    }
                } else {
                    TransitionDecision::NoChange
                }
            }
        }
    }

    struct XorShift64(u64);

    impl XorShift64 {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn next_range(&mut self, upper_exclusive: u64) -> u64 {
            self.next_u64() % upper_exclusive
        }
    }

    #[derive(Default)]
    struct EventCounters {
        worsened: usize,
        improved_to_lower_alert: usize,
        recovered_below_threshold: usize,
        hysteresis_absorbed: usize,
        suppress_quiet_hours: usize,
        quiet_catch_up: usize,
        quiet_recovered_silently: usize,
    }

    fn run_differential_scenario(
        rng: &mut XorShift64,
        counts: &mut EventCounters,
        min_tier: MinAlertTier,
        hyst: u16,
        quiet_spec: &[(&str, (u16, u16))],
        tz: Tz,
    ) {
        let quiet_hours = QuietSchedule::parse_cli_values(quiet_spec.iter().map(|(s, _)| *s))
            .expect("valid schedule");
        let quiet_bounds: Vec<(u16, u16)> = quiet_spec.iter().map(|(_, b)| *b).collect();
        let p = AlertPolicy {
            min_alert_tier: min_tier,
            hysteresis: Hysteresis::new(hyst).expect("valid"),
            quiet_hours,
            tz,
        };

        let mut state = NotifiedLevel::BelowThreshold;
        let mut now = utc(2026, 3, 7, 0, 0); // spans 2026-03-08 US DST spring-forward
        let mut saw_pending_change_in_quiet = false;
        let mut in_quiet_prev = false;

        for _ in 0..1_000 {
            let advance_mins = 15 + i64::try_from(rng.next_range(76)).expect("small");
            now += chrono::TimeDelta::minutes(advance_mins);

            let aqi: u16 = match rng.next_range(5) {
                0 => {
                    let anchors = [
                        45u16, 50, 51, 90, 95, 100, 101, 140, 145, 150, 151, 190, 200, 201, 280,
                        300, 301, 350,
                    ];
                    let idx = usize::try_from(rng.next_range(anchors.len() as u64)).expect("idx");
                    anchors[idx]
                }
                _ => u16::try_from(rng.next_range(401)).expect("aqi fits u16"),
            };
            let aqi_val = AqiValue::new(aqi);

            let actual = evaluate_transition(state, aqi_val, &p, now);
            let expected = reference_oracle(state, aqi, min_tier, hyst, &quiet_bounds, tz, now);
            assert_eq!(
                actual, expected,
                "mismatch at state={state:?}, aqi={aqi}, min_tier={min_tier:?}, hyst={hyst}, now={now}"
            );

            let current_tier = AqiTier::from_aqi(aqi_val);
            let raw_level = NotifiedLevel::from_tier(current_tier, min_tier);

            match actual {
                TransitionDecision::SuppressQuietHours => {
                    counts.suppress_quiet_hours += 1;
                    in_quiet_prev = true;
                    if raw_level != state {
                        saw_pending_change_in_quiet = true;
                    }
                }
                TransitionDecision::NoChange => {
                    if in_quiet_prev && saw_pending_change_in_quiet && raw_level == state {
                        counts.quiet_recovered_silently += 1;
                    }
                    if raw_level < state {
                        counts.hysteresis_absorbed += 1;
                    }
                    in_quiet_prev = false;
                    saw_pending_change_in_quiet = false;
                }
                TransitionDecision::Notify {
                    next,
                    direction,
                    current_tier: reported_tier,
                } => {
                    assert_eq!(reported_tier, current_tier);
                    assert_eq!(next, raw_level);

                    if in_quiet_prev && saw_pending_change_in_quiet {
                        counts.quiet_catch_up += 1;
                    }
                    in_quiet_prev = false;
                    saw_pending_change_in_quiet = false;

                    match (direction, next) {
                        (AlertDirection::Worsened, _) => counts.worsened += 1,
                        (AlertDirection::Improved, NotifiedLevel::Alerted(_)) => {
                            counts.improved_to_lower_alert += 1;
                        }
                        (AlertDirection::Improved, NotifiedLevel::BelowThreshold) => {
                            counts.recovered_below_threshold += 1;
                        }
                    }
                    state = next;
                }
            }
        }
    }

    type QuietSpec = (&'static str, (u16, u16));

    struct DifferentialScenario {
        min_tier: MinAlertTier,
        hyst: u16,
        quiet_spec: &'static [QuietSpec],
        tz: Tz,
    }

    #[test]
    fn differential_randomized_trace_matches_reference_oracle_and_hits_all_events() {
        let mut rng = XorShift64(0xA01C_CAFE_1234_5678);
        let mut counts = EventCounters::default();

        let configs = [
            DifferentialScenario {
                min_tier: MinAlertTier::Usg,
                hyst: 10,
                quiet_spec: &[
                    ("22:30-07:00", (22 * 60 + 30, 7 * 60)),
                    ("12:30-14:00", (12 * 60 + 30, 14 * 60)),
                ],
                tz: chrono_tz::Asia::Shanghai,
            },
            DifferentialScenario {
                min_tier: MinAlertTier::Unhealthy,
                hyst: 15,
                quiet_spec: &[("22:00-06:30", (22 * 60, 6 * 60 + 30))],
                tz: chrono_tz::America::Los_Angeles,
            },
            DifferentialScenario {
                min_tier: MinAlertTier::VeryUnhealthy,
                hyst: 25,
                quiet_spec: &[("13:00-15:00", (13 * 60, 15 * 60))],
                tz: chrono_tz::UTC,
            },
            DifferentialScenario {
                min_tier: MinAlertTier::Hazardous,
                hyst: 49,
                quiet_spec: &[],
                tz: chrono_tz::UTC,
            },
        ];

        for scenario in configs {
            run_differential_scenario(
                &mut rng,
                &mut counts,
                scenario.min_tier,
                scenario.hyst,
                scenario.quiet_spec,
                scenario.tz,
            );
        }

        assert!(counts.worsened > 0, "expected Worsened events");
        assert!(
            counts.improved_to_lower_alert > 0,
            "expected ImprovedToLowerAlert events"
        );
        assert!(
            counts.recovered_below_threshold > 0,
            "expected RecoveredBelowThreshold events"
        );
        assert!(
            counts.hysteresis_absorbed > 0,
            "expected HysteresisAbsorbed events"
        );
        assert!(
            counts.suppress_quiet_hours > 0,
            "expected SuppressQuietHours events"
        );
        assert!(counts.quiet_catch_up > 0, "expected QuietCatchUp events");
        assert!(
            counts.quiet_recovered_silently > 0,
            "expected QuietRecoveredSilently events"
        );
    }
}
