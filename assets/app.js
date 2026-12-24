(() => {
  "use strict";

  const POLLUTANT_LABELS = {
    pm25: "PM2.5",
    pm10: "PM10",
    o3: "O₃",
    no2: "NO₂",
    so2: "SO₂",
    co: "CO",
  };

  const els = {
    locationName: document.getElementById("location-name"),
    subtitle: document.getElementById("subtitle"),
    refreshBtn: document.getElementById("refresh-btn"),
    staleBanner: document.getElementById("stale-banner"),
    staleTitle: document.getElementById("stale-title"),
    staleDetail: document.getElementById("stale-detail"),
    aqiCard: document.getElementById("aqi-card"),
    aqiEmoji: document.getElementById("aqi-emoji"),
    aqiTierLabel: document.getElementById("aqi-tier-label"),
    dominantBadge: document.getElementById("dominant-badge"),
    aqiValue: document.getElementById("aqi-value"),
    aqiAdvice: document.getElementById("aqi-advice"),
    pollutantGrid: document.getElementById("pollutant-grid"),
    stationCell: document.getElementById("station-cell"),
    measuredAt: document.getElementById("measured-at"),
    fetchedAt: document.getElementById("fetched-at"),
    pushStatusPill: document.getElementById("push-status-pill"),
    pushGuidance: document.getElementById("push-guidance"),
    ruleThreshold: document.getElementById("rule-threshold"),
    ruleHysteresis: document.getElementById("rule-hysteresis"),
    ruleQuietHours: document.getElementById("rule-quiet-hours"),
    pushToggleBtn: document.getElementById("push-toggle-btn"),
    testPushBtn: document.getElementById("test-push-btn"),
    pushFeedback: document.getElementById("push-feedback"),
  };

  let vapidPublicKey = null;
  let currentSubscription = null;
  let pushBusy = false;

  class UiError extends Error {
    constructor(message) {
      super(message);
      this.name = "UiError";
    }
  }

  function formatChineseError(err, fallback) {
    if (err instanceof UiError && err.message) {
      return err.message;
    }
    if (err && err.name === "NotAllowedError") {
      return "通知权限被拒绝，请在 iOS「设置 → 通知」中手动开启。";
    }
    if (err && err.name === "AbortError") {
      return "推送操作已中止，请稍后重试。";
    }
    if (err && err.name === "NotSupportedError") {
      return "当前环境不支持声明式网页推送，请从主屏幕打开本应用。";
    }
    return fallback;
  }

  const dateTimeFormatter = new Intl.DateTimeFormat("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });

  function clearBadge() {
    if (typeof navigator !== "undefined" && typeof navigator.clearAppBadge === "function") {
      navigator.clearAppBadge().catch(() => {});
    }
  }

  function formatTime(iso) {
    if (!iso) {
      return "--";
    }
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) {
      return "--";
    }
    return dateTimeFormatter.format(date);
  }

  function formatPollutantValue(value) {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      return "--";
    }
    return Number.isInteger(value) ? String(value) : value.toFixed(1);
  }

  function setFeedback(message, isError = false) {
    if (!message) {
      els.pushFeedback.hidden = true;
      els.pushFeedback.textContent = "";
      els.pushFeedback.classList.remove("error");
      return;
    }
    els.pushFeedback.hidden = false;
    els.pushFeedback.textContent = message;
    els.pushFeedback.classList.toggle("error", isError);
  }

  function base64UrlToUint8Array(base64Url) {
    const padding = "=".repeat((4 - (base64Url.length % 4)) % 4);
    const base64 = (base64Url + padding).replace(/-/g, "+").replace(/_/g, "/");
    const raw = window.atob(base64);
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i += 1) {
      bytes[i] = raw.charCodeAt(i);
    }
    return bytes;
  }

  function arrayBufferToBase64Url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function extractSubscriptionPayload(subscription) {
    let p256dh = null;
    let auth = null;

    if (typeof subscription.getKey === "function") {
      const p256dhBuf = subscription.getKey("p256dh");
      const authBuf = subscription.getKey("auth");
      if (p256dhBuf) {
        p256dh = arrayBufferToBase64Url(p256dhBuf);
      }
      if (authBuf) {
        auth = arrayBufferToBase64Url(authBuf);
      }
    }

    if ((!p256dh || !auth) && typeof subscription.toJSON === "function") {
      const json = subscription.toJSON();
      if (json && json.keys) {
        p256dh = p256dh || json.keys.p256dh || null;
        auth = auth || json.keys.auth || null;
      }
    }

    if (!subscription.endpoint || !p256dh || !auth) {
      throw new UiError("浏览器未返回完整的推送密钥信息");
    }

    return {
      endpoint: subscription.endpoint,
      p256dh,
      auth,
    };
  }

  function renderStation(stationName, stationUrl) {
    while (els.stationCell.firstChild) {
      els.stationCell.removeChild(els.stationCell.firstChild);
    }
    const label = stationName || "--";
    if (stationUrl) {
      try {
        const parsed = new URL(stationUrl);
        if (parsed.protocol === "http:" || parsed.protocol === "https:") {
          const link = document.createElement("a");
          link.setAttribute("href", parsed.href);
          link.setAttribute("target", "_blank");
          link.setAttribute("rel", "noopener noreferrer");
          link.textContent = label;
          els.stationCell.appendChild(link);
          return;
        }
      } catch (_err) {
        // Fall through to plain text.
      }
    }
    els.stationCell.textContent = label;
  }

  function renderStatus(data) {
    vapidPublicKey = data.vapid_public_key || null;
    els.locationName.textContent = data.location_name || "家庭空气质量";

    const pollStatus = data.poll_status || {};
    const intervalMin = Math.max(1, Math.round((pollStatus.poll_interval_secs || 900) / 60));
    els.subtitle.textContent = `每 ${intervalMin} 分钟自动同步 · 美国环保署 (US EPA) 标准`;

    if (pollStatus.stale || pollStatus.last_error) {
      els.staleBanner.hidden = false;
      els.staleTitle.textContent = pollStatus.last_error
        ? "最近一次同步失败，当前显示上次有效数据"
        : "数据已超过同步周期，可能不是最新读数";
      els.staleDetail.textContent = pollStatus.last_error || "";
    } else {
      els.staleBanner.hidden = true;
      els.staleDetail.textContent = "";
    }

    const reading = data.reading;
    if (reading && reading.tier) {
      const tierColor = /^#[0-9a-fA-F]{6}$/.test(reading.tier.color || "")
        ? reading.tier.color
        : "#64748b";
      document.documentElement.style.setProperty("--tier-color", tierColor);
      els.aqiEmoji.textContent = reading.tier.emoji || "";
      els.aqiTierLabel.textContent = reading.tier.label || "--";
      els.aqiValue.textContent = String(reading.aqi);
      els.aqiAdvice.textContent = reading.tier.advice || "";

      const domCode = reading.dominant_pollutant || null;
      if (domCode && POLLUTANT_LABELS[domCode]) {
        els.dominantBadge.hidden = false;
        els.dominantBadge.textContent = `主要污染物 ${POLLUTANT_LABELS[domCode]}`;
      } else {
        els.dominantBadge.hidden = true;
        els.dominantBadge.textContent = "";
      }

      const pollutants = reading.pollutants || {};
      const items = els.pollutantGrid.querySelectorAll(".pollutant-item");
      items.forEach((item) => {
        const code = item.getAttribute("data-code");
        const valEl = item.querySelector("[data-value]");
        if (valEl && code) {
          valEl.textContent = formatPollutantValue(pollutants[code]);
        }
        item.classList.toggle("dominant", Boolean(domCode && code === domCode));
      });

      renderStation(reading.station_name, reading.station_url);
      els.measuredAt.textContent = formatTime(reading.measured_at);
      els.fetchedAt.textContent = formatTime(reading.fetched_at);
    } else {
      document.documentElement.style.setProperty("--tier-color", "#64748b");
      els.aqiEmoji.textContent = "⚪";
      els.aqiTierLabel.textContent = "暂无读数";
      els.aqiValue.textContent = "--";
      els.aqiAdvice.textContent = "尚未获取到监测站数据，可点击右上角「刷新」重试。";
      els.dominantBadge.hidden = true;
      renderStation(null, null);
      els.measuredAt.textContent = "--";
      els.fetchedAt.textContent = formatTime(pollStatus.last_attempt_at);
    }

    const alertCfg = data.alert_config || {};
    els.ruleThreshold.textContent = alertCfg.min_alert_tier_label
      ? `${alertCfg.min_alert_tier_label} (AQI ≥ ${alertCfg.min_alert_tier})`
      : "--";
    els.ruleHysteresis.textContent =
      typeof alertCfg.hysteresis === "number" ? `下降缓冲 ${alertCfg.hysteresis} 点` : "--";
    const quietList = Array.isArray(alertCfg.quiet_hours) ? alertCfg.quiet_hours : [];
    if (quietList.length > 0) {
      const quietSuffix = alertCfg.in_quiet_hours ? "（当前免打扰）" : "";
      els.ruleQuietHours.textContent = `${quietList.join("、")} (${alertCfg.tz || "UTC"})${quietSuffix}`;
    } else {
      els.ruleQuietHours.textContent = "未设置";
    }
  }

  function hasDeclarativePushSupport() {
    return Boolean(
      typeof window !== "undefined" &&
        window.pushManager &&
        typeof window.pushManager.subscribe === "function" &&
        typeof window.pushManager.getSubscription === "function" &&
        typeof Notification !== "undefined"
    );
  }

  async function refreshPushUi() {
    if (!hasDeclarativePushSupport()) {
      currentSubscription = null;
      els.pushStatusPill.textContent = "未就绪";
      els.pushStatusPill.classList.remove("active");
      els.pushGuidance.textContent =
        "请先点击 Safari 分享按钮并选择「添加到主屏幕」，然后从主屏幕打开本应用以开启通知。";
      els.pushToggleBtn.textContent = "开启通知";
      els.pushToggleBtn.disabled = true;
      els.testPushBtn.hidden = true;
      els.testPushBtn.disabled = true;
      return;
    }

    if (Notification.permission === "denied") {
      currentSubscription = null;
      els.pushStatusPill.textContent = "权限已关闭";
      els.pushStatusPill.classList.remove("active");
      els.pushGuidance.textContent =
        "通知权限已被拒绝，请在 iOS「设置 → 通知」中重新开启本应用的通知权限。";
      els.pushToggleBtn.textContent = "开启通知";
      els.pushToggleBtn.disabled = true;
      els.testPushBtn.hidden = true;
      els.testPushBtn.disabled = true;
      return;
    }

    try {
      currentSubscription = await window.pushManager.getSubscription();
    } catch (_err) {
      currentSubscription = null;
    }

    if (currentSubscription) {
      els.pushStatusPill.textContent = "已开启";
      els.pushStatusPill.classList.add("active");
      els.pushGuidance.textContent = "本设备已订阅空气质量等级变化提醒（支持恶化告警与回落恢复通知）。";
      els.pushToggleBtn.textContent = "关闭通知";
      els.pushToggleBtn.disabled = pushBusy;
      els.testPushBtn.hidden = false;
      els.testPushBtn.disabled = pushBusy;
    } else {
      els.pushStatusPill.textContent = "未开启";
      els.pushStatusPill.classList.remove("active");
      els.pushGuidance.textContent = "开启后，当空气质量跨越提醒阈值或回落恢复时将直接发送原生通知。";
      els.pushToggleBtn.textContent = "开启通知";
      els.pushToggleBtn.disabled = pushBusy || !vapidPublicKey;
      els.testPushBtn.hidden = true;
      els.testPushBtn.disabled = true;
    }
  }

  async function subscribeWithRecovery(applicationServerKey) {
    try {
      return await window.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey,
      });
    } catch (err) {
      if (err && err.name === "InvalidStateError") {
        const stale = await window.pushManager.getSubscription();
        if (stale) {
          await stale.unsubscribe();
        }
        return window.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey,
        });
      }
      throw err;
    }
  }

  async function handlePushToggle() {
    if (pushBusy || !hasDeclarativePushSupport()) {
      return;
    }
    const sub = currentSubscription;
    pushBusy = true;
    els.pushToggleBtn.disabled = true;
    els.testPushBtn.disabled = true;
    setFeedback("");

    try {
      if (sub) {
        const endpoint = sub.endpoint;
        await sub.unsubscribe();
        const resp = await fetch("/api/subscribe", {
          method: "DELETE",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ endpoint }),
        });
        if (!resp.ok) {
          const errJson = await resp.json().catch(() => ({}));
          throw new UiError(errJson.error || "取消订阅失败");
        }
        currentSubscription = null;
        setFeedback("已关闭本设备的空气质量通知。");
      } else {
        if (!vapidPublicKey) {
          throw new UiError("服务器尚未提供推送公钥，请刷新重试");
        }
        const permission = await Notification.requestPermission();
        if (permission !== "granted") {
          setFeedback(
            permission === "denied"
              ? "通知权限被拒绝，请在 iOS「设置 → 通知」中手动开启。"
              : "未授予通知权限。",
            true
          );
          return;
        }
        const keyBytes = base64UrlToUint8Array(vapidPublicKey);
        const subscription = await subscribeWithRecovery(keyBytes);
        try {
          const payload = extractSubscriptionPayload(subscription);
          const resp = await fetch("/api/subscribe", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          });
          if (!resp.ok) {
            const errJson = await resp.json().catch(() => ({}));
            throw new UiError(errJson.error || "保存通知订阅失败");
          }
        } catch (regErr) {
          await subscription.unsubscribe().catch(() => {});
          throw regErr;
        }
        currentSubscription = subscription;
        setFeedback("已开启通知提醒，可点击「发送测试通知」验证接收效果。");
      }
    } catch (err) {
      setFeedback(formatChineseError(err, "操作失败，请稍后重试"), true);
    } finally {
      pushBusy = false;
      await refreshPushUi();
    }
  }

  async function handleTestPush() {
    const sub = currentSubscription;
    if (pushBusy || !sub) {
      return;
    }
    pushBusy = true;
    els.pushToggleBtn.disabled = true;
    els.testPushBtn.disabled = true;
    setFeedback("正在发送测试通知…");

    try {
      const resp = await fetch("/api/test-push", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ endpoint: sub.endpoint }),
      });
      const body = await resp.json().catch(() => ({}));
      if (resp.ok) {
        setFeedback(body.message || "测试通知已发送");
      } else {
        if (resp.status === 410 || resp.status === 404) {
          await sub.unsubscribe().catch(() => {});
          currentSubscription = null;
        }
        setFeedback(body.error || "发送测试通知失败，请稍后重试", true);
      }
    } catch (_err) {
      setFeedback("网络异常，无法发送测试通知", true);
    } finally {
      pushBusy = false;
      await refreshPushUi();
    }
  }

  async function fetchStatus(method) {
    els.refreshBtn.disabled = true;
    els.refreshBtn.textContent = method === "POST" ? "刷新中…" : "同步中…";
    try {
      const resp = await fetch(method === "POST" ? "/api/refresh" : "/api/status", {
        method,
        cache: "no-store",
      });
      if (!resp.ok) {
        throw new UiError(`状态请求失败（HTTP ${resp.status}）`);
      }
      const data = await resp.json();
      renderStatus(data);
    } catch (err) {
      els.staleBanner.hidden = false;
      els.staleTitle.textContent = "无法连接到空气质量服务";
      els.staleDetail.textContent = formatChineseError(err, "请检查网络连接后点击「刷新」重试");
    } finally {
      els.refreshBtn.disabled = false;
      els.refreshBtn.textContent = "刷新";
      if (!pushBusy) {
        await refreshPushUi();
      }
    }
  }

  els.refreshBtn.addEventListener("click", () => {
    fetchStatus("POST");
  });
  els.pushToggleBtn.addEventListener("click", handlePushToggle);
  els.testPushBtn.addEventListener("click", handleTestPush);

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      clearBadge();
      fetchStatus("GET");
    }
  });

  clearBadge();
  fetchStatus("GET");
})();
