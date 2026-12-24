//! Strictly CLI-only configuration parser and validated domain types.

use std::ffi::OsString;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use chrono_tz::Tz;
use clap::Parser;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

/// Minimum allowed polling interval in seconds.
pub const MIN_POLL_INTERVAL_SECS: u64 = 60;
/// Maximum allowed polling interval in seconds (7 days).
pub const MAX_POLL_INTERVAL_SECS: u64 = 7 * 86_400;
/// Default polling interval string (`15m`).
pub const DEFAULT_POLL_INTERVAL: &str = "15m";
/// Default minimum alert tier (`101` = 轻度污染).
pub const DEFAULT_MIN_ALERT_TIER: &str = "101";
/// Default downward hysteresis margin CLI value (`10`).
pub const DEFAULT_HYSTERESIS_STR: &str = "10";
/// Default downward hysteresis margin derived from [`DEFAULT_HYSTERESIS_STR`].
pub const DEFAULT_HYSTERESIS: u16 = parse_const_u16(DEFAULT_HYSTERESIS_STR);
/// Exclusive upper bound for hysteresis margin (`0..50`).
pub const MAX_HYSTERESIS_EXCLUSIVE: u16 = 50;
/// Default data directory path.
pub const DEFAULT_DATA_DIR: &str = "/data";
/// Default listen address.
pub const DEFAULT_LISTEN: &str = "0.0.0.0:8080";
/// Default Unix socket file mode (`0666`).
pub const DEFAULT_UNIX_SOCKET_MODE: u32 = 0o666;
/// Maximum allowed length of a city slug location.
pub const MAX_SLUG_LEN: usize = 128;

/// Configuration parsing and validation errors.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to parse command-line arguments.
    #[error(transparent)]
    CliParse(#[from] clap::Error),
    /// `--aqicn-token` was empty, whitespace-only, or contained whitespace/control characters.
    #[error("invalid --aqicn-token: must be non-empty and contain no whitespace or control characters")]
    InvalidToken,
    /// `--location` failed validation.
    #[error("invalid --location '{0}': expected @<station-id>, geo:<lat>;<lon>, or validated city slug")]
    InvalidLocation(String),
    /// `--location-name` was explicitly provided as empty or whitespace-only.
    #[error("invalid --location-name: must not be empty or whitespace-only when provided")]
    EmptyLocationName,
    /// `--poll-interval` could not be parsed.
    #[error("invalid --poll-interval '{0}': expected positive duration like 60s, 15m, 1h, or 1h30m")]
    InvalidPollInterval(String),
    /// `--poll-interval` is shorter than the allowed minimum.
    #[error("invalid --poll-interval: {actual_secs}s is below the minimum of {min_secs}s")]
    PollIntervalTooShort {
        /// Parsed duration in seconds.
        actual_secs: u64,
        /// Minimum allowed duration in seconds.
        min_secs: u64,
    },
    /// `--poll-interval` exceeds the allowed maximum.
    #[error("invalid --poll-interval: {actual_secs}s exceeds the maximum of {max_secs}s")]
    PollIntervalTooLong {
        /// Parsed duration in seconds.
        actual_secs: u64,
        /// Maximum allowed duration in seconds.
        max_secs: u64,
    },
    /// `--min-alert-tier` was not one of `101`, `151`, `201`, `301`.
    #[error("invalid --min-alert-tier '{0}': expected one of 101, 151, 201, 301")]
    InvalidMinAlertTier(String),
    /// `--hysteresis` was negative, unparseable, or `>= 50`.
    #[error("invalid --hysteresis '{0}': expected integer in range 0..50")]
    InvalidHysteresis(String),
    /// `--quiet-hours` was malformed or had `start == end`.
    #[error("invalid --quiet-hours '{0}': expected HH:MM-HH:MM with valid 24-hour times and start != end")]
    InvalidQuietHours(String),
    /// Combined `--quiet-hours` windows cover all 24 hours of the day.
    #[error("invalid --quiet-hours: combined windows cover the entire 24-hour day, suppressing all alerts")]
    QuietHoursCoversFullDay,
    /// `--quiet-hours` was provided without an explicit `--tz`.
    #[error("--quiet-hours requires an explicit --tz <IANA_TZ> flag")]
    QuietHoursRequiresTz,
    /// `--tz` was not a valid IANA timezone name.
    #[error("invalid --tz '{0}': unrecognized IANA timezone")]
    InvalidTimezone(String),
    /// `--public-url` was not a valid `https://` URL without credentials.
    #[error("invalid --public-url '{0}': expected https:// URL with host and no embedded credentials")]
    InvalidPublicUrl(String),
    /// `--vapid-subject` was not a valid `mailto:` or `https://` URL.
    #[error("invalid --vapid-subject '{0}': expected valid mailto: address or https:// URL without credentials")]
    InvalidVapidSubject(String),
    /// `--data-dir` was empty or whitespace-only.
    #[error("invalid --data-dir: path must not be empty")]
    EmptyDataDir,
    /// `--listen` was neither a valid `HOST:PORT` socket address nor a valid `unix:<path>`.
    #[error("invalid --listen '{0}': expected HOST:PORT or unix:<non-empty-socket-path>")]
    InvalidListenAddr(String),
    /// `--unix-socket-mode` was provided while `--listen` is a TCP address.
    #[error("--unix-socket-mode is only valid when --listen uses unix:<path>")]
    UnixSocketModeWithTcp,
    /// `--unix-socket-mode` was not a valid octal mode in `0001..=0777`.
    #[error("invalid --unix-socket-mode '{0}': expected octal mode in range 0001..=0777")]
    InvalidUnixSocketMode(String),
}

/// Raw CLI arguments parsed strictly from command-line flags (no environment-variable fallbacks).
#[derive(Clone, Parser)]
#[command(
    name = "aqi-pwa",
    version,
    about = "Simplified Chinese AQI PWA and iOS Declarative Web Push backend"
)]
pub struct CliArgs {
    /// AQICN API token.
    #[arg(long = "aqicn-token", value_name = "TOKEN")]
    pub aqicn_token: String,

    /// AQICN target location (`@<station-id>`, `geo:<lat>;<lon>`, or city slug).
    #[arg(long = "location", value_name = "TARGET")]
    pub location: String,

    /// Optional display label for the location (defaults to AQICN station name).
    #[arg(long = "location-name", value_name = "NAME")]
    pub location_name: Option<String>,

    /// Polling interval (e.g. `5m`, `15m`, `1h`; must be `>= 60s`).
    #[arg(
        long = "poll-interval",
        value_name = "DURATION",
        default_value = DEFAULT_POLL_INTERVAL,
        allow_hyphen_values = true
    )]
    pub poll_interval: String,

    /// Minimum US EPA AQI threshold for alerting (`101`, `151`, `201`, or `301`).
    #[arg(
        long = "min-alert-tier",
        value_name = "101|151|201|301",
        default_value = DEFAULT_MIN_ALERT_TIER,
        allow_hyphen_values = true
    )]
    pub min_alert_tier: String,

    /// Downward AQI hysteresis margin in `0..50`.
    #[arg(
        long = "hysteresis",
        value_name = "N",
        default_value = DEFAULT_HYSTERESIS_STR,
        allow_hyphen_values = true
    )]
    pub hysteresis: String,

    /// Optional quiet hours window(s) in `HH:MM-HH:MM` format (repeatable or comma-separated; requires explicit `--tz`).
    #[arg(long = "quiet-hours", value_name = "HH:MM-HH:MM[,HH:MM-HH:MM...]")]
    pub quiet_hours: Vec<String>,

    /// IANA timezone (defaults to `UTC`; required when `--quiet-hours` is specified).
    #[arg(long = "tz", value_name = "IANA_TZ")]
    pub tz: Option<String>,

    /// Public HTTPS URL of the PWA used for Declarative Web Push `navigate`.
    #[arg(long = "public-url", value_name = "HTTPS_URL")]
    pub public_url: String,

    /// Optional VAPID subject (`mailto:` or `https://` URL; defaults to `--public-url` origin).
    #[arg(long = "vapid-subject", value_name = "MAILTO_OR_HTTPS_URL")]
    pub vapid_subject: Option<String>,

    /// Persistent data directory for `vapid.json` and `state.json`.
    #[arg(long = "data-dir", value_name = "PATH", default_value = DEFAULT_DATA_DIR)]
    pub data_dir: OsString,

    /// Bind address (`HOST:PORT` or `unix:<path>`).
    #[arg(long = "listen", value_name = "HOST:PORT|unix:PATH", default_value = DEFAULT_LISTEN)]
    pub listen: String,

    /// Optional octal permissions for Unix domain socket (`0001..=0777`, default `0666`).
    #[arg(long = "unix-socket-mode", value_name = "OCTAL", allow_hyphen_values = true)]
    pub unix_socket_mode: Option<String>,
}

impl fmt::Debug for CliArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliArgs")
            .field("aqicn_token", &"[REDACTED]")
            .field("location", &self.location)
            .field("location_name", &self.location_name)
            .field("poll_interval", &self.poll_interval)
            .field("min_alert_tier", &self.min_alert_tier)
            .field("hysteresis", &self.hysteresis)
            .field("quiet_hours", &self.quiet_hours)
            .field("tz", &self.tz)
            .field("public_url", &self.public_url)
            .field("vapid_subject", &self.vapid_subject)
            .field("data_dir", &self.data_dir)
            .field("listen", &self.listen)
            .field("unix_socket_mode", &self.unix_socket_mode)
            .finish()
    }
}

impl CliArgs {
    /// Convert raw CLI arguments into a strictly validated [`AppConfig`].
    pub fn into_config(self) -> Result<AppConfig, ConfigError> {
        let aqicn_token = AqicnToken::parse(self.aqicn_token)?;
        let location = AqicnLocation::parse(&self.location)?;
        let location_name = match self.location_name {
            Some(raw) => Some(LocationName::parse(raw)?),
            None => None,
        };
        let poll_interval = PollInterval::parse(&self.poll_interval)?;
        let min_alert_tier = MinAlertTier::parse(&self.min_alert_tier)?;
        let hysteresis = Hysteresis::parse(&self.hysteresis)?;
        let quiet_hours = QuietSchedule::parse_cli_values(&self.quiet_hours)?;
        let tz = match (!quiet_hours.is_empty(), self.tz) {
            (true, None) => return Err(ConfigError::QuietHoursRequiresTz),
            (false, None) => chrono_tz::UTC,
            (_, Some(raw_tz)) => raw_tz
                .parse::<Tz>()
                .map_err(|_| ConfigError::InvalidTimezone(raw_tz))?,
        };
        let public_url = PublicUrl::parse(&self.public_url)?;
        let vapid_subject = match self.vapid_subject {
            Some(raw) => VapidSubject::parse(&raw)?,
            None => VapidSubject::from_public_url(&public_url),
        };
        let data_dir = validate_data_dir(PathBuf::from(self.data_dir))?;
        let listen = ListenAddr::parse(&self.listen, self.unix_socket_mode.as_deref())?;

        Ok(AppConfig {
            aqicn_token,
            location,
            location_name,
            poll_interval,
            min_alert_tier,
            hysteresis,
            quiet_hours,
            tz,
            public_url,
            vapid_subject,
            data_dir,
            listen,
        })
    }
}

/// Strictly validated application configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct AppConfig {
    /// Validated AQICN API token (redacted in `Debug`).
    pub aqicn_token: AqicnToken,
    /// Validated AQICN location target.
    pub location: AqicnLocation,
    /// Optional explicit display name.
    pub location_name: Option<LocationName>,
    /// Validated polling interval (`>= 60s`).
    pub poll_interval: PollInterval,
    /// Minimum alert tier threshold.
    pub min_alert_tier: MinAlertTier,
    /// Downward AQI hysteresis margin (`0..50`).
    pub hysteresis: Hysteresis,
    /// Validated quiet hours schedule in local time (`--tz`).
    pub quiet_hours: QuietSchedule,
    /// IANA timezone used for quiet hours.
    pub tz: Tz,
    /// Public HTTPS URL for Declarative Web Push `navigate`.
    pub public_url: PublicUrl,
    /// VAPID subject (`mailto:` or `https://`).
    pub vapid_subject: VapidSubject,
    /// Directory for persisted `vapid.json` and `state.json`.
    pub data_dir: PathBuf,
    /// Server bind configuration (TCP or Unix socket).
    pub listen: ListenAddr,
}

impl AppConfig {
    /// Parse and validate configuration from an arbitrary argument iterator.
    pub fn parse_from_iter<I, T>(iter: I) -> Result<Self, ConfigError>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        CliArgs::try_parse_from(iter)?.into_config()
    }
}

/// Non-empty AQICN API token whose value is always redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct AqicnToken(String);

impl AqicnToken {
    /// Validate and construct an [`AqicnToken`].
    pub fn parse(raw: impl Into<String>) -> Result<Self, ConfigError> {
        let value = raw.into();
        if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ConfigError::InvalidToken);
        }
        Ok(Self(value))
    }

    /// Access the raw token string for outbound AQICN requests only.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AqicnToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AqicnToken(\"[REDACTED]\")")
    }
}

/// Validated AQICN target location.
#[derive(Debug, Clone, PartialEq)]
pub enum AqicnLocation {
    /// Numeric AQICN station identifier (`@<positive-u64>`).
    StationId(u64),
    /// Geographic coordinates (`geo:<lat>;<lon>`).
    Geo {
        /// Latitude in `[-90.0, 90.0]`.
        lat: f64,
        /// Longitude in `[-180.0, 180.0]`.
        lon: f64,
    },
    /// Validated slash-separated city slug.
    Slug(String),
}

impl AqicnLocation {
    /// Parse and validate an AQICN `--location` argument.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        if raw.is_empty() {
            return Err(ConfigError::InvalidLocation(raw.to_owned()));
        }

        if let Some(rest) = raw.strip_prefix('@') {
            return parse_station_id(raw, rest);
        }

        if let Some(rest) = raw.strip_prefix("geo:") {
            return parse_geo_location(raw, rest);
        }

        parse_city_slug(raw)
    }

    /// Return the canonical path segment for AQICN `/feed/<segment>/`.
    #[must_use]
    pub fn feed_path_segment(&self) -> String {
        match self {
            Self::StationId(id) => format!("@{id}"),
            Self::Geo { lat, lon } => format!("geo:{lat};{lon}"),
            Self::Slug(slug) => slug.clone(),
        }
    }
}

fn parse_station_id(raw: &str, rest: &str) -> Result<AqicnLocation, ConfigError> {
    if rest.is_empty()
        || rest.starts_with('0')
        || !rest.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ConfigError::InvalidLocation(raw.to_owned()));
    }
    let id = rest
        .parse::<u64>()
        .map_err(|_| ConfigError::InvalidLocation(raw.to_owned()))?;
    if id == 0 {
        return Err(ConfigError::InvalidLocation(raw.to_owned()));
    }
    Ok(AqicnLocation::StationId(id))
}

fn parse_geo_location(raw: &str, rest: &str) -> Result<AqicnLocation, ConfigError> {
    let Some((lat_str, lon_str)) = rest.split_once(';') else {
        return Err(ConfigError::InvalidLocation(raw.to_owned()));
    };
    if lat_str.is_empty()
        || lon_str.is_empty()
        || lon_str.contains(';')
        || lat_str != lat_str.trim()
        || lon_str != lon_str.trim()
    {
        return Err(ConfigError::InvalidLocation(raw.to_owned()));
    }

    let lat = lat_str
        .parse::<f64>()
        .map_err(|_| ConfigError::InvalidLocation(raw.to_owned()))?;
    let lon = lon_str
        .parse::<f64>()
        .map_err(|_| ConfigError::InvalidLocation(raw.to_owned()))?;

    if !lat.is_finite()
        || !lon.is_finite()
        || !(-90.0..=90.0).contains(&lat)
        || !(-180.0..=180.0).contains(&lon)
    {
        return Err(ConfigError::InvalidLocation(raw.to_owned()));
    }

    let lat = if lat == 0.0 { 0.0 } else { lat };
    let lon = if lon == 0.0 { 0.0 } else { lon };
    Ok(AqicnLocation::Geo { lat, lon })
}

fn parse_city_slug(raw: &str) -> Result<AqicnLocation, ConfigError> {
    if raw.len() > MAX_SLUG_LEN {
        return Err(ConfigError::InvalidLocation(raw.to_owned()));
    }

    for segment in raw.split('/') {
        let mut bytes = segment.bytes();
        let Some(first) = bytes.next() else {
            return Err(ConfigError::InvalidLocation(raw.to_owned()));
        };
        if !first.is_ascii_alphanumeric() {
            return Err(ConfigError::InvalidLocation(raw.to_owned()));
        }
        if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return Err(ConfigError::InvalidLocation(raw.to_owned()));
        }
    }

    Ok(AqicnLocation::Slug(raw.to_owned()))
}

/// Validated non-empty location display label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationName(String);

impl LocationName {
    /// Trim and validate an explicit location display name.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, ConfigError> {
        let trimmed = raw.as_ref().trim();
        if trimmed.is_empty() {
            return Err(ConfigError::EmptyLocationName);
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Borrow the display label.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated polling interval (`>= 60s`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PollInterval(Duration);

impl PollInterval {
    /// Parse a human-readable duration (`d`, `h`, `m`, `s` units, e.g. `60s`, `15m`, `1h30m`).
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        if raw.is_empty() || raw != raw.trim() {
            return Err(ConfigError::InvalidPollInterval(raw.to_owned()));
        }

        let bytes = raw.as_bytes();
        let mut idx = 0usize;
        let mut total_secs: u64 = 0;
        let mut seen_days = false;
        let mut seen_hours = false;
        let mut seen_minutes = false;
        let mut seen_seconds = false;

        while idx < bytes.len() {
            let num_start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                idx += 1;
            }
            if idx == num_start || idx >= bytes.len() {
                return Err(ConfigError::InvalidPollInterval(raw.to_owned()));
            }
            let amount = raw[num_start..idx]
                .parse::<u64>()
                .map_err(|_| ConfigError::InvalidPollInterval(raw.to_owned()))?;

            let unit = bytes[idx];
            idx += 1;

            let multiplier: u64 = match unit {
                b'd' if !seen_days => {
                    seen_days = true;
                    86_400
                }
                b'h' if !seen_hours => {
                    seen_hours = true;
                    3_600
                }
                b'm' if !seen_minutes => {
                    seen_minutes = true;
                    60
                }
                b's' if !seen_seconds => {
                    seen_seconds = true;
                    1
                }
                _ => return Err(ConfigError::InvalidPollInterval(raw.to_owned())),
            };

            let component_secs = amount
                .checked_mul(multiplier)
                .ok_or_else(|| ConfigError::InvalidPollInterval(raw.to_owned()))?;
            total_secs = total_secs
                .checked_add(component_secs)
                .ok_or_else(|| ConfigError::InvalidPollInterval(raw.to_owned()))?;
        }

        if total_secs < MIN_POLL_INTERVAL_SECS {
            return Err(ConfigError::PollIntervalTooShort {
                actual_secs: total_secs,
                min_secs: MIN_POLL_INTERVAL_SECS,
            });
        }
        if total_secs > MAX_POLL_INTERVAL_SECS {
            return Err(ConfigError::PollIntervalTooLong {
                actual_secs: total_secs,
                max_secs: MAX_POLL_INTERVAL_SECS,
            });
        }

        Ok(Self(Duration::from_secs(total_secs)))
    }

    /// Return the underlying [`Duration`].
    #[must_use]
    pub const fn as_duration(self) -> Duration {
        self.0
    }

    /// Return the interval length in whole seconds.
    #[must_use]
    pub const fn as_secs(self) -> u64 {
        self.0.as_secs()
    }
}

/// Minimum US EPA AQI alert tier threshold.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MinAlertTier {
    /// AQI `>= 101` (轻度污染 / Unhealthy for Sensitive Groups).
    #[default]
    Usg,
    /// AQI `>= 151` (中度污染 / Unhealthy).
    Unhealthy,
    /// AQI `>= 201` (重度污染 / Very Unhealthy).
    VeryUnhealthy,
    /// AQI `>= 301` (严重污染 / Hazardous).
    Hazardous,
}

impl MinAlertTier {
    /// Parse `--min-alert-tier` from `101`, `151`, `201`, or `301`.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw {
            "101" => Ok(Self::Usg),
            "151" => Ok(Self::Unhealthy),
            "201" => Ok(Self::VeryUnhealthy),
            "301" => Ok(Self::Hazardous),
            _ => Err(ConfigError::InvalidMinAlertTier(raw.to_owned())),
        }
    }

    /// Return the minimum inclusive US EPA AQI value for this alert tier.
    #[must_use]
    pub const fn min_aqi(self) -> u16 {
        match self {
            Self::Usg => 101,
            Self::Unhealthy => 151,
            Self::VeryUnhealthy => 201,
            Self::Hazardous => 301,
        }
    }
}

/// Downward AQI hysteresis margin (`0..50`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hysteresis(u16);

impl Hysteresis {
    /// Parse and validate a hysteresis margin in `0..50`.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ConfigError::InvalidHysteresis(raw.to_owned()));
        }
        let value = raw
            .parse::<u16>()
            .map_err(|_| ConfigError::InvalidHysteresis(raw.to_owned()))?;
        Self::new(value)
    }

    /// Construct a validated [`Hysteresis`] from a numeric value in `0..50`.
    pub fn new(value: u16) -> Result<Self, ConfigError> {
        if value >= MAX_HYSTERESIS_EXCLUSIVE {
            return Err(ConfigError::InvalidHysteresis(value.to_string()));
        }
        Ok(Self(value))
    }

    /// Return the raw hysteresis margin.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }
}

impl Default for Hysteresis {
    fn default() -> Self {
        Self(DEFAULT_HYSTERESIS)
    }
}

/// Local-time quiet hours window `[start_minute, end_minute)` with optional midnight wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuietHours {
    start_minute: u16,
    end_minute: u16,
}

impl QuietHours {
    /// Parse a strict `HH:MM-HH:MM` 24-hour quiet hours specification.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let bytes = raw.as_bytes();
        if bytes.len() != 11 || bytes[2] != b':' || bytes[5] != b'-' || bytes[8] != b':' {
            return Err(ConfigError::InvalidQuietHours(raw.to_owned()));
        }

        let start_minute = parse_hhmm(&raw[0..5])
            .ok_or_else(|| ConfigError::InvalidQuietHours(raw.to_owned()))?;
        let end_minute = parse_hhmm(&raw[6..11])
            .ok_or_else(|| ConfigError::InvalidQuietHours(raw.to_owned()))?;

        if start_minute == end_minute {
            return Err(ConfigError::InvalidQuietHours(raw.to_owned()));
        }

        Ok(Self {
            start_minute,
            end_minute,
        })
    }

    /// Start minute of day (`0..1440`).
    #[must_use]
    pub const fn start_minute(self) -> u16 {
        self.start_minute
    }

    /// End minute of day (`0..1440`).
    #[must_use]
    pub const fn end_minute(self) -> u16 {
        self.end_minute
    }

    /// Check whether `minute_of_day` (`0..1440`) falls inside `[start, end)`.
    #[must_use]
    pub const fn contains_minute(self, minute_of_day: u16) -> bool {
        if self.start_minute < self.end_minute {
            minute_of_day >= self.start_minute && minute_of_day < self.end_minute
        } else {
            minute_of_day >= self.start_minute || minute_of_day < self.end_minute
        }
    }
}

impl fmt::Display for QuietHours {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02}:{:02}-{:02}:{:02}",
            self.start_minute / 60,
            self.start_minute % 60,
            self.end_minute / 60,
            self.end_minute % 60,
        )
    }
}

/// Validated schedule of zero or more quiet hours windows covering less than 24 hours in total.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuietSchedule(Vec<QuietHours>);

impl QuietSchedule {
    /// Construct an empty quiet schedule (no quiet hours configured).
    #[must_use]
    pub const fn empty() -> Self {
        Self(Vec::new())
    }

    /// Construct a validated [`QuietSchedule`] from [`QuietHours`] windows.
    ///
    /// Deduplicates exact duplicate windows while preserving order and rejects schedules
    /// whose union covers all 1,440 minutes of the day.
    pub fn from_windows(windows: impl IntoIterator<Item = QuietHours>) -> Result<Self, ConfigError> {
        let mut deduped = Vec::new();
        for window in windows {
            if !deduped.contains(&window) {
                deduped.push(window);
            }
        }

        if covers_full_day(&deduped) {
            return Err(ConfigError::QuietHoursCoversFullDay);
        }

        Ok(Self(deduped))
    }

    /// Parse raw CLI `--quiet-hours` values (supporting repeated flags and comma-separated lists).
    pub fn parse_cli_values<I, S>(raw_values: I) -> Result<Self, ConfigError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut windows = Vec::new();
        for raw in raw_values {
            let s = raw.as_ref();
            for part in s.split(',') {
                if part.is_empty() {
                    return Err(ConfigError::InvalidQuietHours(s.to_owned()));
                }
                windows.push(QuietHours::parse(part)?);
            }
        }
        Self::from_windows(windows)
    }

    /// Return `true` if no quiet hours windows are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Borrow the ordered, deduplicated quiet hours windows.
    #[must_use]
    pub fn windows(&self) -> &[QuietHours] {
        &self.0
    }

    /// Return `true` if `minute_of_day` (`0..1440`) falls inside any configured window.
    #[must_use]
    pub fn contains_minute(&self, minute_of_day: u16) -> bool {
        self.0
            .iter()
            .any(|window| window.contains_minute(minute_of_day))
    }

    /// Render configured windows as canonical `HH:MM-HH:MM` strings.
    #[must_use]
    pub fn to_strings(&self) -> Vec<String> {
        self.0.iter().map(ToString::to_string).collect()
    }
}

fn covers_full_day(windows: &[QuietHours]) -> bool {
    if windows.is_empty() {
        return false;
    }
    (0u16..1_440).all(|minute| windows.iter().any(|w| w.contains_minute(minute)))
}

fn parse_hhmm(raw: &str) -> Option<u16> {
    let bytes = raw.as_bytes();
    if bytes.len() != 5
        || !bytes[0].is_ascii_digit()
        || !bytes[1].is_ascii_digit()
        || bytes[2] != b':'
        || !bytes[3].is_ascii_digit()
        || !bytes[4].is_ascii_digit()
    {
        return None;
    }
    let hour = u16::from(bytes[0] - b'0') * 10 + u16::from(bytes[1] - b'0');
    let minute = u16::from(bytes[3] - b'0') * 10 + u16::from(bytes[4] - b'0');
    if hour > 23 || minute > 59 {
        return None;
    }
    Some(hour * 60 + minute)
}

/// Validated HTTPS public URL without embedded credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicUrl(Url);

impl PublicUrl {
    /// Parse and validate an `https://` public URL.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ConfigError::InvalidPublicUrl(raw.to_owned()));
        }
        let url = Url::parse(raw).map_err(|_| ConfigError::InvalidPublicUrl(raw.to_owned()))?;
        if url.scheme() != "https"
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(ConfigError::InvalidPublicUrl(raw.to_owned()));
        }
        Ok(Self(url))
    }

    /// Borrow the parsed [`Url`].
    #[must_use]
    pub const fn as_url(&self) -> &Url {
        &self.0
    }

    /// Borrow the serialized URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Derive the deterministic ASCII origin string (e.g. `https://aqi.example.com`).
    #[must_use]
    pub fn origin_string(&self) -> String {
        self.0.origin().ascii_serialization()
    }
}

/// Validated VAPID subject (`mailto:` or `https://` URL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VapidSubject(String);

impl VapidSubject {
    /// Derive the default VAPID subject from [`PublicUrl`]'s origin.
    #[must_use]
    pub fn from_public_url(public_url: &PublicUrl) -> Self {
        Self(public_url.origin_string())
    }

    /// Parse and validate an explicit `--vapid-subject` value.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ConfigError::InvalidVapidSubject(raw.to_owned()));
        }
        let url =
            Url::parse(raw).map_err(|_| ConfigError::InvalidVapidSubject(raw.to_owned()))?;

        match url.scheme() {
            "mailto" => {
                let addr = url.path();
                let valid_addr = url.cannot_be_a_base()
                    && !addr.is_empty()
                    && !addr.contains('/')
                    && matches!(
                        addr.split_once('@'),
                        Some((local, domain))
                            if !local.is_empty() && !domain.is_empty() && !domain.contains('@')
                    );
                if !valid_addr || url.query().is_some() || url.fragment().is_some() {
                    return Err(ConfigError::InvalidVapidSubject(raw.to_owned()));
                }
                Ok(Self(url.to_string()))
            }
            "https" => {
                if url.host().is_none() || !url.username().is_empty() || url.password().is_some() {
                    return Err(ConfigError::InvalidVapidSubject(raw.to_owned()));
                }
                Ok(Self(url.to_string()))
            }
            _ => Err(ConfigError::InvalidVapidSubject(raw.to_owned())),
        }
    }

    /// Borrow the validated VAPID subject string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Server listening address configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenAddr {
    /// TCP socket address (`HOST:PORT`).
    Tcp(SocketAddr),
    /// Unix domain socket path with explicit permission mode (`0001..=0777`).
    Unix {
        /// Filesystem path of the Unix socket.
        path: PathBuf,
        /// Octal file mode applied after bind (defaults to `0o666`).
        mode: u32,
    },
}

impl ListenAddr {
    /// Parse `--listen` together with optional `--unix-socket-mode`.
    pub fn parse(raw_listen: &str, raw_unix_mode: Option<&str>) -> Result<Self, ConfigError> {
        if let Some(raw_path) = raw_listen.strip_prefix("unix:") {
            if raw_path.is_empty()
                || raw_path.trim().is_empty()
                || raw_path.ends_with('/')
                || raw_path == "."
                || raw_path == ".."
                || raw_path.ends_with("/.")
                || raw_path.ends_with("/..")
                || raw_path.contains('\0')
            {
                return Err(ConfigError::InvalidListenAddr(raw_listen.to_owned()));
            }

            let mode = match raw_unix_mode {
                Some(raw_mode) => parse_unix_socket_mode(raw_mode)?,
                None => DEFAULT_UNIX_SOCKET_MODE,
            };

            return Ok(Self::Unix {
                path: PathBuf::from(raw_path),
                mode,
            });
        }

        let addr = raw_listen
            .parse::<SocketAddr>()
            .map_err(|_| ConfigError::InvalidListenAddr(raw_listen.to_owned()))?;
        if raw_unix_mode.is_some() {
            return Err(ConfigError::UnixSocketModeWithTcp);
        }
        Ok(Self::Tcp(addr))
    }
}

fn parse_unix_socket_mode(raw: &str) -> Result<u32, ConfigError> {
    if raw.is_empty() || raw.len() > 4 || !raw.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return Err(ConfigError::InvalidUnixSocketMode(raw.to_owned()));
    }
    let mode = u32::from_str_radix(raw, 8)
        .map_err(|_| ConfigError::InvalidUnixSocketMode(raw.to_owned()))?;
    if !(0o001..=0o777).contains(&mode) {
        return Err(ConfigError::InvalidUnixSocketMode(raw.to_owned()));
    }
    Ok(mode)
}

fn validate_data_dir(path: PathBuf) -> Result<PathBuf, ConfigError> {
    if path.as_os_str().is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(ConfigError::EmptyDataDir);
    }
    Ok(path)
}

const fn parse_const_u16(s: &str) -> u16 {
    let bytes = s.as_bytes();
    assert!(!bytes.is_empty(), "constant u16 string must not be empty");
    let mut acc: u16 = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        assert!(b.is_ascii_digit(), "constant u16 string must be ASCII digits");
        let digit = (b - b'0') as u16;
        acc = match acc.checked_mul(10) {
            Some(v) => match v.checked_add(digit) {
                Some(sum) => sum,
                None => panic!("constant u16 overflow"),
            },
            None => panic!("constant u16 overflow"),
        };
        i += 1;
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> Vec<&'static str> {
        vec![
            "aqi-pwa",
            "--aqicn-token",
            "secret-token-12345",
            "--location",
            "@1451",
            "--public-url",
            "https://aqi.example.com/app/",
        ]
    }

    #[test]
    fn parses_minimal_required_flags_with_defaults() {
        let cfg = AppConfig::parse_from_iter(base_args()).expect("valid minimal args");
        assert_eq!(cfg.aqicn_token.as_str(), "secret-token-12345");
        assert_eq!(cfg.location, AqicnLocation::StationId(1451));
        assert_eq!(cfg.location.feed_path_segment(), "@1451");
        assert_eq!(cfg.location_name, None);
        assert_eq!(cfg.poll_interval.as_duration(), Duration::from_secs(900));
        assert_eq!(cfg.min_alert_tier, MinAlertTier::Usg);
        assert_eq!(cfg.min_alert_tier.min_aqi(), 101);
        assert_eq!(cfg.hysteresis.value(), 10);
        assert!(cfg.quiet_hours.is_empty());
        assert_eq!(cfg.tz, chrono_tz::UTC);
        assert_eq!(cfg.public_url.as_str(), "https://aqi.example.com/app/");
        assert_eq!(cfg.vapid_subject.as_str(), "https://aqi.example.com");
        assert_eq!(cfg.data_dir, PathBuf::from("/data"));
        assert_eq!(
            cfg.listen,
            ListenAddr::Tcp("0.0.0.0:8080".parse().expect("valid socket addr"))
        );
    }

    #[test]
    fn parses_all_optional_flags_for_unix_socket() {
        let cfg = AppConfig::parse_from_iter([
            "aqi-pwa",
            "--aqicn-token",
            "tok_abc",
            "--location",
            "geo:39.9042;116.4074",
            "--location-name",
            " 北京·家 ",
            "--poll-interval",
            "1h30m",
            "--min-alert-tier",
            "201",
            "--hysteresis",
            "15",
            "--quiet-hours",
            "22:30-07:00",
            "--tz",
            "Asia/Shanghai",
            "--public-url",
            "https://aqi.example.com:8443/",
            "--vapid-subject",
            "mailto:family@example.com",
            "--data-dir",
            "/var/lib/aqi-pwa",
            "--listen",
            "unix:/run/aqi/aqi.sock",
            "--unix-socket-mode",
            "0660",
        ])
        .expect("valid full args");

        assert_eq!(
            cfg.location,
            AqicnLocation::Geo {
                lat: 39.9042,
                lon: 116.4074
            }
        );
        assert_eq!(cfg.location.feed_path_segment(), "geo:39.9042;116.4074");
        assert_eq!(
            cfg.location_name.as_ref().map(LocationName::as_str),
            Some("北京·家")
        );
        assert_eq!(cfg.poll_interval.as_secs(), 5_400);
        assert_eq!(cfg.min_alert_tier, MinAlertTier::VeryUnhealthy);
        assert_eq!(cfg.hysteresis.value(), 15);
        assert_eq!(cfg.quiet_hours.to_strings(), vec!["22:30-07:00"]);
        assert_eq!(cfg.tz, chrono_tz::Asia::Shanghai);
        assert_eq!(cfg.vapid_subject.as_str(), "mailto:family@example.com");
        assert_eq!(cfg.data_dir, PathBuf::from("/var/lib/aqi-pwa"));
        assert_eq!(
            cfg.listen,
            ListenAddr::Unix {
                path: PathBuf::from("/run/aqi/aqi.sock"),
                mode: 0o660,
            }
        );
    }

    #[test]
    fn token_debug_is_redacted_in_token_cli_and_config() {
        let token = AqicnToken::parse("super-secret-aqicn-key").expect("valid token");
        let token_dbg = format!("{token:?}");
        assert!(!token_dbg.contains("super-secret-aqicn-key"));
        assert!(token_dbg.contains("[REDACTED]"));

        let cli = CliArgs::try_parse_from(base_args()).expect("cli parse");
        let cli_dbg = format!("{cli:?}");
        assert!(!cli_dbg.contains("secret-token-12345"));
        assert!(cli_dbg.contains("[REDACTED]"));

        let cfg = cli.into_config().expect("into_config");
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains("secret-token-12345"));
        assert!(cfg_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_empty_or_whitespace_token() {
        for bad in ["", " ", "\t\n", " leading", "trailing ", "mid dle", "tok\0en"] {
            let err = AqicnToken::parse(bad).expect_err("should reject bad token");
            assert!(matches!(err, ConfigError::InvalidToken), "for {bad:?}: {err}");
        }
    }

    #[test]
    fn rejects_missing_required_flags() {
        assert!(matches!(
            AppConfig::parse_from_iter(["aqi-pwa", "--location", "@1", "--public-url", "https://a.com"]),
            Err(ConfigError::CliParse(_))
        ));
        assert!(matches!(
            AppConfig::parse_from_iter(["aqi-pwa", "--aqicn-token", "t", "--public-url", "https://a.com"]),
            Err(ConfigError::CliParse(_))
        ));
        assert!(matches!(
            AppConfig::parse_from_iter(["aqi-pwa", "--aqicn-token", "t", "--location", "@1"]),
            Err(ConfigError::CliParse(_))
        ));
    }

    #[test]
    fn validates_station_id_locations() {
        assert_eq!(
            AqicnLocation::parse("@1").expect("valid"),
            AqicnLocation::StationId(1)
        );
        assert_eq!(
            AqicnLocation::parse("@18446744073709551615").expect("max u64"),
            AqicnLocation::StationId(u64::MAX)
        );

        for bad in [
            "@",
            "@0",
            "@00",
            "@0123",
            "@+123",
            "@-1",
            "@12a",
            "@ 123",
            "@18446744073709551616",
        ] {
            let err = AqicnLocation::parse(bad).expect_err("should reject station id");
            assert!(
                matches!(err, ConfigError::InvalidLocation(_)),
                "expected InvalidLocation for {bad:?}, got {err}"
            );
        }
    }

    #[test]
    fn validates_geo_locations_and_boundaries() {
        for (input, exp_lat, exp_lon) in [
            ("geo:0;0", 0.0, 0.0),
            ("geo:-0.0;-0.0", 0.0, 0.0),
            ("geo:90;180", 90.0, 180.0),
            ("geo:-90;-180", -90.0, -180.0),
            ("geo:31.2304;121.4737", 31.2304, 121.4737),
        ] {
            let loc = AqicnLocation::parse(input).expect("valid geo");
            match loc {
                AqicnLocation::Geo { lat, lon } => {
                    assert_eq!(lat.to_bits(), f64::to_bits(exp_lat));
                    assert_eq!(lon.to_bits(), f64::to_bits(exp_lon));
                }
                AqicnLocation::StationId(_) | AqicnLocation::Slug(_) => {
                    panic!("expected Geo for {input}")
                }
            }
        }

        for bad in [
            "geo:",
            "geo:10",
            "geo:10;",
            "geo:;10",
            "geo:10;20;30",
            "geo: 10;20",
            "geo:10; 20",
            "geo:90.0001;0",
            "geo:-90.0001;0",
            "geo:0;180.0001",
            "geo:0;-180.0001",
            "geo:NaN;0",
            "geo:0;NaN",
            "geo:inf;0",
            "geo:-inf;0",
            "geo:0;infinity",
            "GEO:10;20",
        ] {
            let err = AqicnLocation::parse(bad).expect_err("should reject bad geo");
            assert!(
                matches!(err, ConfigError::InvalidLocation(_)),
                "expected InvalidLocation for {bad:?}, got {err}"
            );
        }
    }

    #[test]
    fn validates_city_slugs() {
        for ok in [
            "beijing",
            "shanghai/xuhui",
            "china/beijing/chaoyang_park-1",
            "A0/b_1/c-2",
        ] {
            let loc = AqicnLocation::parse(ok).expect("valid slug");
            assert_eq!(loc, AqicnLocation::Slug(ok.to_owned()));
            assert_eq!(loc.feed_path_segment(), ok);
        }

        let max_len_slug = "a".repeat(MAX_SLUG_LEN);
        assert!(AqicnLocation::parse(&max_len_slug).is_ok());

        let too_long_slug = "a".repeat(MAX_SLUG_LEN + 1);
        assert!(matches!(
            AqicnLocation::parse(&too_long_slug),
            Err(ConfigError::InvalidLocation(_))
        ));

        for bad in [
            "",
            " ",
            "/beijing",
            "beijing/",
            "beijing//haidian",
            ".",
            "..",
            "beijing/.",
            "beijing/..",
            "../beijing",
            "-beijing",
            "_beijing",
            "beijing/-sub",
            "beijing/_sub",
            "beijing?token=x",
            "beijing#frag",
            "beijing%20city",
            "beijing city",
            "北京",
        ] {
            let err = AqicnLocation::parse(bad).expect_err("should reject bad slug");
            assert!(
                matches!(err, ConfigError::InvalidLocation(_)),
                "expected InvalidLocation for {bad:?}, got {err}"
            );
        }
    }

    #[test]
    fn validates_location_name() {
        assert_eq!(
            LocationName::parse("  上海浦东  ").expect("valid").as_str(),
            "上海浦东"
        );
        for bad in ["", " ", "\t\r\n"] {
            assert!(matches!(
                LocationName::parse(bad),
                Err(ConfigError::EmptyLocationName)
            ));
        }

        let mut args = base_args();
        args.extend(["--location-name", "   "]);
        assert!(matches!(
            AppConfig::parse_from_iter(args),
            Err(ConfigError::EmptyLocationName)
        ));
    }

    #[test]
    fn validates_poll_interval_and_boundaries() {
        assert_eq!(PollInterval::parse("60s").expect("60s").as_secs(), 60);
        assert_eq!(PollInterval::parse("1m").expect("1m").as_secs(), 60);
        assert_eq!(PollInterval::parse("5m").expect("5m").as_secs(), 300);
        assert_eq!(PollInterval::parse("15m").expect("15m").as_secs(), 900);
        assert_eq!(PollInterval::parse("1h").expect("1h").as_secs(), 3_600);
        assert_eq!(PollInterval::parse("1h30m").expect("1h30m").as_secs(), 5_400);
        assert_eq!(
            PollInterval::parse("1d2h3m4s").expect("1d2h3m4s").as_secs(),
            93_784
        );
        assert_eq!(
            PollInterval::parse("7d").expect("7d").as_secs(),
            MAX_POLL_INTERVAL_SECS
        );
        assert_eq!(
            PollInterval::parse("604800s").expect("604800s").as_secs(),
            MAX_POLL_INTERVAL_SECS
        );

        assert!(matches!(
            PollInterval::parse("0s"),
            Err(ConfigError::PollIntervalTooShort {
                actual_secs: 0,
                min_secs: 60
            })
        ));
        assert!(matches!(
            PollInterval::parse("59s"),
            Err(ConfigError::PollIntervalTooShort {
                actual_secs: 59,
                min_secs: 60
            })
        ));
        assert!(matches!(
            PollInterval::parse("7d1s"),
            Err(ConfigError::PollIntervalTooLong {
                actual_secs: 604_801,
                max_secs: MAX_POLL_INTERVAL_SECS
            })
        ));
        assert!(matches!(
            PollInterval::parse("604801s"),
            Err(ConfigError::PollIntervalTooLong {
                actual_secs: 604_801,
                max_secs: MAX_POLL_INTERVAL_SECS
            })
        ));

        for bad in [
            "",
            " ",
            " 60s",
            "60s ",
            "-60s",
            "+60s",
            "60",
            "15min",
            "60ms",
            "5m5m",
            "1.5m",
            "abc",
            "999999999999999999999s",
            "18446744073709551615d",
        ] {
            let err = PollInterval::parse(bad).expect_err("should reject bad poll interval");
            assert!(
                matches!(err, ConfigError::InvalidPollInterval(_)),
                "expected InvalidPollInterval for {bad:?}, got {err}"
            );
        }

        let mut args = base_args();
        args.extend(["--poll-interval", "-5m"]);
        assert!(matches!(
            AppConfig::parse_from_iter(args),
            Err(ConfigError::InvalidPollInterval(_))
        ));
    }

    #[test]
    fn validates_min_alert_tier_and_ordering() {
        let usg = MinAlertTier::parse("101").expect("101");
        let unhealthy = MinAlertTier::parse("151").expect("151");
        let very = MinAlertTier::parse("201").expect("201");
        let haz = MinAlertTier::parse("301").expect("301");

        assert!(usg < unhealthy && unhealthy < very && very < haz);
        assert_eq!(usg.min_aqi(), 101);
        assert_eq!(unhealthy.min_aqi(), 151);
        assert_eq!(very.min_aqi(), 201);
        assert_eq!(haz.min_aqi(), 301);

        for bad in ["", "0", "51", "100", "102", "150", "200", "300", "-101", "usg"] {
            assert!(matches!(
                MinAlertTier::parse(bad),
                Err(ConfigError::InvalidMinAlertTier(_))
            ));
        }
    }

    #[test]
    fn validates_hysteresis_boundaries() {
        assert_eq!(Hysteresis::parse("0").expect("0").value(), 0);
        assert_eq!(Hysteresis::parse("10").expect("10").value(), 10);
        assert_eq!(Hysteresis::parse("49").expect("49").value(), 49);

        for bad in ["", "-1", "+10", "50", "51", "99999", "abc", "10 "] {
            let err = Hysteresis::parse(bad).expect_err("should reject bad hysteresis");
            assert!(
                matches!(err, ConfigError::InvalidHysteresis(_)),
                "expected InvalidHysteresis for {bad:?}, got {err}"
            );
        }

        let mut args = base_args();
        args.extend(["--hysteresis", "-5"]);
        assert!(matches!(
            AppConfig::parse_from_iter(args),
            Err(ConfigError::InvalidHysteresis(_))
        ));
    }

    #[test]
    fn validates_quiet_hours_and_requires_explicit_tz() {
        let overnight = QuietHours::parse("22:30-07:00").expect("overnight");
        assert_eq!(overnight.start_minute(), 22 * 60 + 30);
        assert_eq!(overnight.end_minute(), 7 * 60);
        assert_eq!(overnight.to_string(), "22:30-07:00");
        assert!(!overnight.contains_minute(22 * 60 + 29));
        assert!(overnight.contains_minute(22 * 60 + 30));
        assert!(overnight.contains_minute(0));
        assert!(overnight.contains_minute(6 * 60 + 59));
        assert!(!overnight.contains_minute(7 * 60));

        let same_day = QuietHours::parse("13:00-15:00").expect("same day");
        assert!(!same_day.contains_minute(12 * 60 + 59));
        assert!(same_day.contains_minute(13 * 60));
        assert!(same_day.contains_minute(14 * 60 + 59));
        assert!(!same_day.contains_minute(15 * 60));

        for bad in [
            "",
            "22:00-22:00",
            "00:00-00:00",
            "9:00-10:00",
            "09:00-10:0",
            "24:00-07:00",
            "23:60-07:00",
            "22:00/07:00",
            "22:00-07:00 ",
            "ab:cd-ef:gh",
        ] {
            let err = QuietHours::parse(bad).expect_err("should reject bad quiet hours");
            assert!(
                matches!(err, ConfigError::InvalidQuietHours(_)),
                "expected InvalidQuietHours for {bad:?}, got {err}"
            );
        }

        let mut without_tz = base_args();
        without_tz.extend(["--quiet-hours", "22:30-07:00"]);
        assert!(matches!(
            AppConfig::parse_from_iter(without_tz),
            Err(ConfigError::QuietHoursRequiresTz)
        ));

        let mut with_explicit_utc = base_args();
        with_explicit_utc.extend(["--quiet-hours", "22:30-07:00", "--tz", "UTC"]);
        let utc_cfg = AppConfig::parse_from_iter(with_explicit_utc).expect("explicit UTC allowed");
        assert_eq!(utc_cfg.tz, chrono_tz::UTC);
        assert_eq!(utc_cfg.quiet_hours.windows(), &[overnight]);

        let mut bad_tz = base_args();
        bad_tz.extend(["--tz", "Mars/Olympus_Mons"]);
        assert!(matches!(
            AppConfig::parse_from_iter(bad_tz),
            Err(ConfigError::InvalidTimezone(_))
        ));
    }

    #[test]
    fn validates_multiple_quiet_hours_repeated_comma_dedup_and_full_day_rejection() {
        // Repeated flags + deduplication preserving order.
        let mut repeated = base_args();
        repeated.extend([
            "--quiet-hours",
            "22:30-07:00",
            "--quiet-hours",
            "12:30-14:00",
            "--quiet-hours",
            "22:30-07:00",
            "--tz",
            "Asia/Shanghai",
        ]);
        let cfg_rep = AppConfig::parse_from_iter(repeated).expect("repeated quiet hours");
        assert_eq!(
            cfg_rep.quiet_hours.to_strings(),
            vec!["22:30-07:00", "12:30-14:00"]
        );
        assert!(!cfg_rep.quiet_hours.is_empty());
        assert!(cfg_rep.quiet_hours.contains_minute(22 * 60 + 30));
        assert!(cfg_rep.quiet_hours.contains_minute(13 * 60));
        assert!(!cfg_rep.quiet_hours.contains_minute(14 * 60));

        // Comma-separated list + mixed repeated flag.
        let mut comma = base_args();
        comma.extend([
            "--quiet-hours=22:30-07:00,12:30-14:00",
            "--quiet-hours=12:30-14:00,18:00-18:30",
            "--tz",
            "Asia/Shanghai",
        ]);
        let cfg_comma = AppConfig::parse_from_iter(comma).expect("comma quiet hours");
        assert_eq!(
            cfg_comma.quiet_hours.to_strings(),
            vec!["22:30-07:00", "12:30-14:00", "18:00-18:30"]
        );

        // Multiple windows without --tz must fail fast.
        let mut multi_no_tz = base_args();
        multi_no_tz.extend(["--quiet-hours=22:30-07:00,12:30-14:00"]);
        assert!(matches!(
            AppConfig::parse_from_iter(multi_no_tz),
            Err(ConfigError::QuietHoursRequiresTz)
        ));

        // Empty / leading / trailing / double commas must fail fast.
        for bad in ["", "22:30-07:00,", ",12:30-14:00", "22:30-07:00,,12:30-14:00"] {
            let mut args = base_args();
            args.extend(["--quiet-hours", bad, "--tz", "UTC"]);
            assert!(
                matches!(
                    AppConfig::parse_from_iter(args),
                    Err(ConfigError::InvalidQuietHours(_))
                ),
                "expected InvalidQuietHours for {bad:?}"
            );
        }

        // 2-window exact full-day coverage (00:00-12:00 + 12:00-00:00) must fail fast.
        let mut full_two = base_args();
        full_two.extend([
            "--quiet-hours=00:00-12:00,12:00-00:00",
            "--tz",
            "UTC",
        ]);
        assert!(matches!(
            AppConfig::parse_from_iter(full_two),
            Err(ConfigError::QuietHoursCoversFullDay)
        ));

        // 3-window overlapping full-day coverage must fail fast.
        let mut full_three = base_args();
        full_three.extend([
            "--quiet-hours=00:00-09:00",
            "--quiet-hours=08:00-17:00",
            "--quiet-hours=16:00-01:00",
            "--tz",
            "UTC",
        ]);
        assert!(matches!(
            AppConfig::parse_from_iter(full_three),
            Err(ConfigError::QuietHoursCoversFullDay)
        ));

        // Almost full day (1,439 / 1,440 minutes covered) is allowed.
        let mut almost_full = base_args();
        almost_full.extend([
            "--quiet-hours=00:00-12:00,12:00-23:59",
            "--tz",
            "UTC",
        ]);
        let cfg_almost = AppConfig::parse_from_iter(almost_full).expect("1439 mins allowed");
        assert!(cfg_almost.quiet_hours.contains_minute(1_438));
        assert!(!cfg_almost.quiet_hours.contains_minute(1_439));
    }

    #[test]
    fn validates_public_url_and_vapid_subject() {
        let public = PublicUrl::parse("https://aqi.example.com:8443/home?x=1").expect("valid");
        assert_eq!(public.origin_string(), "https://aqi.example.com:8443");
        assert_eq!(
            VapidSubject::from_public_url(&public).as_str(),
            "https://aqi.example.com:8443"
        );

        for bad in [
            "",
            "http://aqi.example.com",
            "ftp://aqi.example.com",
            "https://user:pass@aqi.example.com",
            "https://user@aqi.example.com",
            "https://aqi.example.com ",
            "https://aqi.\nexample.com/",
            "https://aqi.\texample.com/",
            "https://aqi.\rexample.com/",
            "https://aqi.example.com/path\nwith\rcontrol",
            "not-a-url",
            "mailto:ops@example.com",
        ] {
            assert!(
                matches!(PublicUrl::parse(bad), Err(ConfigError::InvalidPublicUrl(_))),
                "expected InvalidPublicUrl for {bad:?}"
            );
        }

        assert_eq!(
            VapidSubject::parse("mailto:admin@example.com")
                .expect("mailto")
                .as_str(),
            "mailto:admin@example.com"
        );
        assert_eq!(
            VapidSubject::parse("MAILTO:admin@example.com")
                .expect("uppercase mailto normalizes scheme")
                .as_str(),
            "mailto:admin@example.com"
        );
        assert_eq!(
            VapidSubject::parse("https://contact.example.com")
                .expect("https")
                .as_str(),
            "https://contact.example.com/"
        );

        for bad in [
            "",
            "mailto:",
            "mailto:   ",
            "mailto:no-at-sign",
            "mailto:@example.com",
            "mailto:user@",
            "mailto:a@b@c.com",
            "mailto:user@example.com?subject=hi",
            "mailto://host/user@example.com",
            "mailto:/user@example.com",
            "mailto:user\n@example.com",
            "mailto:user\t@example.com",
            "mailto:user\r@example.com",
            "https://contact.\nexample.com/",
            "https://contact.\texample.com/",
            "https://contact.\rexample.com/",
            "http://contact.example.com",
            "https://user:pass@contact.example.com",
            "javascript:alert(1)",
        ] {
            assert!(
                matches!(
                    VapidSubject::parse(bad),
                    Err(ConfigError::InvalidVapidSubject(_))
                ),
                "expected InvalidVapidSubject for {bad:?}"
            );
        }
    }

    #[test]
    fn validates_listen_addr_and_unix_socket_mode() {
        assert_eq!(
            ListenAddr::parse("127.0.0.1:9000", None).expect("ipv4"),
            ListenAddr::Tcp("127.0.0.1:9000".parse().expect("addr"))
        );
        assert_eq!(
            ListenAddr::parse("[::1]:8080", None).expect("ipv6"),
            ListenAddr::Tcp("[::1]:8080".parse().expect("addr"))
        );
        assert_eq!(
            ListenAddr::parse("unix:/run/aqi.sock", None).expect("unix default"),
            ListenAddr::Unix {
                path: PathBuf::from("/run/aqi.sock"),
                mode: 0o666,
            }
        );

        for (raw_mode, expected) in [("0001", 0o001), ("600", 0o600), ("0666", 0o666), ("0777", 0o777)]
        {
            assert_eq!(
                ListenAddr::parse("unix:/tmp/aqi.sock", Some(raw_mode)).expect("valid unix mode"),
                ListenAddr::Unix {
                    path: PathBuf::from("/tmp/aqi.sock"),
                    mode: expected,
                }
            );
        }

        assert!(matches!(
            ListenAddr::parse("0.0.0.0:8080", Some("0660")),
            Err(ConfigError::UnixSocketModeWithTcp)
        ));

        for bad_mode in ["", "0000", "0", "1000", "0778", "0888", "0o660", "-660", "rwx", "07777"] {
            assert!(
                matches!(
                    ListenAddr::parse("unix:/tmp/aqi.sock", Some(bad_mode)),
                    Err(ConfigError::InvalidUnixSocketMode(_))
                ),
                "expected InvalidUnixSocketMode for {bad_mode:?}"
            );
        }

        for bad_listen in [
            "",
            "localhost:8080",
            "0.0.0.0",
            "unix:",
            "unix:   ",
            "unix:/tmp/",
            "unix:.",
            "unix:..",
            "unix:/tmp/.",
            "unix:/tmp/..",
            "unix:/tmp/a\0b.sock",
        ] {
            assert!(
                matches!(
                    ListenAddr::parse(bad_listen, None),
                    Err(ConfigError::InvalidListenAddr(_))
                ),
                "expected InvalidListenAddr for {bad_listen:?}"
            );
        }
    }

    #[test]
    fn rejects_empty_data_dir() {
        for bad in ["", "   "] {
            let mut args = base_args();
            args.extend(["--data-dir", bad]);
            assert!(
                matches!(
                    AppConfig::parse_from_iter(args),
                    Err(ConfigError::EmptyDataDir)
                ),
                "expected EmptyDataDir for {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_empty_required_values_via_cli() {
        assert!(matches!(
            AppConfig::parse_from_iter([
                "aqi-pwa",
                "--aqicn-token",
                "",
                "--location",
                "@1",
                "--public-url",
                "https://aqi.example.com",
            ]),
            Err(ConfigError::InvalidToken)
        ));
        assert!(matches!(
            AppConfig::parse_from_iter([
                "aqi-pwa",
                "--aqicn-token",
                "tok",
                "--location",
                "",
                "--public-url",
                "https://aqi.example.com",
            ]),
            Err(ConfigError::InvalidLocation(_))
        ));
        assert!(matches!(
            AppConfig::parse_from_iter([
                "aqi-pwa",
                "--aqicn-token",
                "tok",
                "--location",
                "@1",
                "--public-url",
                "",
            ]),
            Err(ConfigError::InvalidPublicUrl(_))
        ));
    }

    #[test]
    fn unix_socket_mode_with_tcp_fails_via_cli() {
        let mut args = base_args();
        args.extend(["--unix-socket-mode", "0660"]);
        assert!(matches!(
            AppConfig::parse_from_iter(args),
            Err(ConfigError::UnixSocketModeWithTcp)
        ));
    }
}
