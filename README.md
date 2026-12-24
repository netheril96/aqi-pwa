# aqi-pwa

A self-contained Rust backend and embedded Simplified Chinese (简体中文) Progressive Web App that polls [AQICN](https://aqicn.org/) for a single home location, displays current US EPA air quality and pollutant breakdown, and delivers native **iOS Declarative Web Push** notifications (no Service Worker) on upward and downward US EPA tier transitions with asymmetric downward hysteresis and local quiet hours.

## Key Features

- **Single Rust Binary, Zero Node.js**: Vanilla HTML/CSS/JS/manifest/PNG assets embedded directly into the binary.
- **Strictly CLI-Only Configuration**: All settings are supplied via CLI flags and validated upfront (no environment-variable fallbacks or `.env` files).
- **US EPA 6-Tier Scale + Downward Hysteresis**:
  - `0–50`: `🟢 优`
  - `51–100`: `🟡 良`
  - `101–150`: `🟠 轻度污染`
  - `151–200`: `🔴 中度污染`
  - `201–300`: `🟣 重度污染`
  - `301+`: `🟤 严重污染`
  - Immediate notification when worsening into a higher alert tier; asymmetric downward hysteresis prevents boundary flapping while always reporting the exact US EPA tier for the current AQI.
- **Embedded IANA Timezone Database (`chrono-tz`)**: Quiet hours (`--quiet-hours` + `--tz`) support multiple windows (repeatable or comma-separated, e.g. overnight + midday nap) and DST rules without mounting host `/etc/localtime` or installing `tzdata`.
- **iOS Declarative Web Push (Safari 18.5+, No Service Worker)**: Encrypts RFC 8291 (`aes128gcm`) payloads signed with auto-generated P-256 VAPID keys (`<data-dir>/vapid.json`, mode `0600`) and sends `Content-Type: application/notification+json` with top-level `"web_push": 8030` and integer `"app_badge"`.
- **Flexible Transport**: Supports TCP (`HOST:PORT`) or Unix domain socket (`unix:/path/to/aqi.sock`) behind an mTLS-terminating reverse proxy.

## CLI Reference

| Flag | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `--aqicn-token <TOKEN>` | Yes | — | AQICN API token (redacted from logs and API errors). |
| `--location <TARGET>` | Yes | — | `@<station-id>`, `geo:<lat>;<lon>`, or validated city slug (e.g. `beijing`, `china/beijing`). |
| `--location-name <NAME>` | No | Station name / `家` | Display label shown in the PWA and push notifications. |
| `--poll-interval <DURATION>` | No | `15m` | Base polling interval (`60s` to `7d`, e.g. `5m`, `15m`, `1h30m`). Periodic polls add a random `0–5m` jitter on top of this interval. |
| `--min-alert-tier <N>` | No | `101` | Minimum alert threshold: `101`, `151`, `201`, or `301`. |
| `--hysteresis <N>` | No | `10` | Downward AQI margin in `0..50` required before firing improvement/recovery alerts. |
| `--quiet-hours <HH:MM-HH:MM>` | No | — | Quiet hours window `[start, end)` (supports overnight wrap like `22:30-07:00`). Can be repeated or comma-separated for multiple windows (e.g. `22:30-07:00,12:30-14:00`); combined coverage must be `< 24h`. Requires explicit `--tz`. |
| `--tz <IANA_TZ>` | Conditional | `UTC` | IANA timezone (e.g. `Asia/Shanghai`, `America/Los_Angeles`). Required when `--quiet-hours` is set. |
| `--public-url <HTTPS_URL>` | Yes | — | Public HTTPS URL of the PWA used for Declarative Web Push `navigate`. |
| `--vapid-subject <URI>` | No | Origin of `--public-url` | VAPID `sub` claim (`mailto:` or `https://` URL). |
| `--data-dir <PATH>` | No | `/data` | Writable persistent directory storing `vapid.json` and `state.json`. |
| `--listen <ADDR>` | No | `0.0.0.0:8080` | Bind TCP `HOST:PORT` or Unix socket `unix:/path/to/aqi.sock`. |
| `--unix-socket-mode <OCTAL>` | No | `0666` (Unix only) | Octal socket permissions (`0001..=0777`). Only valid with `--listen unix:...`. |

## Build with Podman

Build the multi-stage image (non-root `UID 10001`, `debian:trixie-slim` runtime) with intermediate layer caching and persistent named Cargo/apt cache mounts within a 4 GB memory limit:

```bash
podman build --layers --memory=4g -t aqi-pwa:local .
```

To reclaim persistent build cache space later, run `podman image prune --build-cache`.

## Run with Podman

### TCP Mode

```bash
podman run -d --name aqi-pwa \
  --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v aqi_data:/data \
  aqi-pwa:local \
  --aqicn-token=YOUR_AQICN_TOKEN \
  --location=@1451 \
  --location-name=家 \
  --poll-interval=15m \
  --min-alert-tier=101 \
  --hysteresis=10 \
  --quiet-hours=22:30-07:00,12:30-14:00 \
  --tz=Asia/Shanghai \
  --public-url=https://aqi.example.com/ \
  --data-dir=/data \
  --listen=0.0.0.0:8080
```

### Unix Domain Socket Mode

```bash
podman run -d --name aqi-pwa \
  --restart unless-stopped \
  -v aqi_data:/data \
  -v aqi_socket:/run/aqi \
  aqi-pwa:local \
  --aqicn-token=YOUR_AQICN_TOKEN \
  --location=@1451 \
  --location-name=家 \
  --public-url=https://aqi.example.com/ \
  --data-dir=/data \
  --listen=unix:/run/aqi/aqi.sock \
  --unix-socket-mode=0666
```

## Podman Quadlet (systemd)

A ready-to-use Quadlet unit is provided at `quadlet/aqi-pwa.container` (hardened with `DropCapability=ALL`, `NoNewPrivileges=true`, and `ReadOnly=true`).

1. Build the image locally:
   ```bash
   podman build --layers --memory=4g -t aqi-pwa:local .
   ```
2. Copy `quadlet/aqi-pwa.container` to your Quadlet directory and edit the `Exec=` CLI flags (`--aqicn-token`, `--location`, `--public-url`, `--tz`, and TCP vs. Unix socket):
   - Rootless user service: `~/.config/containers/systemd/aqi-pwa.container`
   - System service: `/etc/containers/systemd/aqi-pwa.container`
3. Reload systemd and start the service (rootless example):
   ```bash
   systemctl --user daemon-reload
   systemctl --user start aqi-pwa.service
   systemctl --user status aqi-pwa.service
   ```
   For system-wide installation, omit `--user` (and change `WantedBy=default.target` to `WantedBy=multi-user.target` if preferred).

## Portainer Deployment

1. Build `aqi-pwa:local` on the target host with `podman build --layers --memory=4g -t aqi-pwa:local .` (or push to your private registry and update `image:` in `compose.yaml`).
2. Paste `compose.yaml` into a new Portainer Stack, replacing `--aqicn-token`, `--location`, `--public-url`, and `--tz` with your values.
3. Point your mTLS-terminating reverse proxy (Caddy / Nginx / Traefik) to the container's TCP port or shared Unix domain socket volume. No host timezone mounts are required.

## iOS Home Screen & Declarative Web Push Setup

1. Ensure your reverse proxy serves the app over trusted **HTTPS** at the exact `--public-url` origin (with your client certificate installed on the iPhone/iPad if using mTLS).
2. Open the site in iOS Safari, tap the **Share** button, and select **添加到主屏幕 (Add to Home Screen)**.
3. Launch **空气质量** from the Home Screen (Declarative Web Push via `window.pushManager` requires standalone Home Screen mode on iOS 18.5+).
4. Tap **开启通知** to grant notification permission and register the device, then tap **发送测试通知** to verify end-to-end delivery.
5. Opening the app automatically clears the Home Screen badge count.

## Development & Testing

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```
