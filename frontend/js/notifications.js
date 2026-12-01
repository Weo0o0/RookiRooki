// ==========================================
// 실시간 알림봇, 토스트, Audit Feed 및 임시 대응 시뮬레이션 (notifications.js)
// - Live 폴링 신규 경보 및 SEV1 격상 감지(기준선·오탐 제외)
// - 웹 토스트 알림 출력 및 알림·대응 이력(Audit Feed) 모달 관리
// - Discord 웹훅 전송 및 SEV1 격리 확인 페이지(isolate.html) 링크 포함
// - 승인 기반 임시 차단 시뮬레이션(10분 타이머, 실제 차단 아님)
// ==========================================

const CONT_DURATION_MS = 10 * 60 * 1000; // 10분 임시 격리
const containedIps = new Map();
const webNotificationFeed = [];

function getWebhookUrl() {
  return sessionStorage.getItem("minisiem_discord_webhook") || "";
}

function isAutoNotifyEnabled() {
  return sessionStorage.getItem("minisiem_auto_sev1") === "true";
}

function isIpContained(ip) {
  if (!ip || !containedIps.has(ip)) return false;
  const info = containedIps.get(ip);
  if (Date.now() >= info.expiresAt) {
    containedIps.delete(ip);
    return false;
  }
  return true;
}

function getRemainingSec(ip) {
  const info = containedIps.get(ip);
  if (!info) return 0;
  return Math.max(0, Math.ceil((info.expiresAt - Date.now()) / 1000));
}

function embedColorToHex(colorInt) {
  if (colorInt === 16007990) return "#f43f5e";
  if (colorInt === 16098851) return "#f59e0b";
  if (colorInt === 1096065) return "#10b981";
  return "#38bdf8";
}

function pushWebNotification(embedPayload, channelLabel, showToast = true) {
  const nowTime = new Date().toLocaleTimeString("ko-KR");
  const accentHex = embedColorToHex(embedPayload.color);

  webNotificationFeed.unshift({
    time: nowTime,
    channel: channelLabel,
    accentHex,
    title: embedPayload.title || "보안 알림",
    description: embedPayload.description || "",
    fields: Array.isArray(embedPayload.fields) ? embedPayload.fields : []
  });

  const countEl = document.getElementById("notifFeedCount");
  if (countEl) countEl.textContent = String(webNotificationFeed.length);
  renderNotifFeedList();

  if (!showToast) return;
  const container = document.getElementById("webToastContainer");
  if (!container) return;

  const toast = document.createElement("div");
  toast.className = "pointer-events-auto bg-slate-900 border border-slate-700 rounded-lg p-3 shadow-2xl text-xs space-y-1.5 transition-opacity duration-300";
  toast.style.borderLeft = `4px solid ${accentHex}`;

  const topRow = document.createElement("div");
  topRow.className = "flex items-center justify-between gap-2";

  const titleEl = document.createElement("span");
  titleEl.className = "font-bold text-slate-100 truncate";
  titleEl.textContent = embedPayload.title || "보안 알림";

  const chBadge = document.createElement("span");
  chBadge.className = "text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 whitespace-nowrap";
  chBadge.textContent = channelLabel;

  topRow.append(titleEl, chBadge);
  toast.appendChild(topRow);

  if (embedPayload.description) {
    const descEl = document.createElement("div");
    descEl.className = "text-slate-300 line-clamp-2";
    descEl.textContent = embedPayload.description;
    toast.appendChild(descEl);
  }

  const timeEl = document.createElement("div");
  timeEl.className = "text-[10px] text-slate-500 font-mono";
  timeEl.textContent = nowTime;
  toast.appendChild(timeEl);

  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = "0";
    setTimeout(() => toast.remove(), 300);
  }, 4500);
}

function renderNotifFeedList() {
  const listEl = document.getElementById("notifFeedList");
  if (!listEl) return;
  listEl.textContent = "";

  if (webNotificationFeed.length === 0) {
    const empty = document.createElement("div");
    empty.className = "text-center py-8 text-slate-500";
    empty.textContent = "아직 기록된 알림 이력이 없습니다.";
    listEl.appendChild(empty);
    return;
  }

  webNotificationFeed.forEach(item => {
    const card = document.createElement("div");
    card.className = "bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1.5";
    card.style.borderLeft = `4px solid ${item.accentHex}`;

    const header = document.createElement("div");
    header.className = "flex items-center justify-between gap-2";
    const title = document.createElement("span");
    title.className = "font-bold text-slate-100";
    title.textContent = item.title;
    const meta = document.createElement("span");
    meta.className = "text-[10px] font-mono text-slate-400";
    meta.textContent = `${item.channel} · ${item.time}`;
    header.append(title, meta);
    card.appendChild(header);

    if (item.description) {
      const desc = document.createElement("div");
      desc.className = "text-slate-300";
      desc.textContent = item.description;
      card.appendChild(desc);
    }

    if (item.fields.length > 0) {
      const fieldsWrap = document.createElement("div");
      fieldsWrap.className = "grid grid-cols-2 gap-1.5 pt-1 text-[11px] text-slate-400";
      item.fields.forEach(f => {
        const fDiv = document.createElement("div");
        fDiv.textContent = `${f.name}: ${String(f.value).replaceAll("`", "")}`;
        fieldsWrap.appendChild(fDiv);
      });
      card.appendChild(fieldsWrap);
    }
    listEl.appendChild(card);
  });
}

function updateContainmentUI(alert) {
  const badge = document.getElementById("containmentStatusBadge");
  const btn = document.getElementById("btnToggleContainment");
  if (!badge || !btn || !alert) return;

  const ip = alert.src_ip;
  if (isIpContained(ip)) {
    const sec = getRemainingSec(ip);
    const mm = String(Math.floor(sec / 60)).padStart(2, "0");
    const ss = String(sec % 60).padStart(2, "0");
    badge.textContent = `시뮬레이션 · 실제 차단 아님 (${mm}:${ss} 남음)`;
    badge.className = "text-[11px] font-bold text-rose-400";
    btn.textContent = "🔓 해제 시뮬레이션 (롤백)";
    btn.className = "bg-emerald-600 hover:bg-emerald-500 text-white font-semibold py-2 px-3 rounded-lg transition";
  } else {
    badge.textContent = "시뮬레이션 · 실제 차단 아님";
    badge.className = "text-[11px] text-slate-500";
    btn.textContent = "🛡️ 출발지 IP 차단 시뮬레이션 (10분)";
    btn.className = "bg-rose-600 hover:bg-rose-500 text-white font-semibold py-2 px-3 rounded-lg transition";
  }
}

function buildIsolateUrl(alert) {
  const u = new URL("isolate.html", location.href);
  u.searchParams.set("alert_id", String(alert.id));
  u.hash = "token=" + encodeURIComponent(alert.isolation_token);
  return u.toString();
}

async function sendDiscordWebhook(embedPayload, showToast = true, recordFeed = true, alert = null) {
  const url = getWebhookUrl();

  if (!url) {
    if (recordFeed) pushWebNotification(embedPayload, "웹 시뮬레이션", showToast);
    setStatus("🔔 [웹 알림 출력] Discord URL 미설정 상태이므로 웹 화면에만 출력했습니다.");
    return true;
  }

  const discordEmbed = (alert && alert.severity === "SEV1" && typeof alert.isolation_token === "string" && alert.isolation_token !== "")
    ? { ...embedPayload, fields: [...(embedPayload.fields || []), { name: "격리 확인", value: `[확인 페이지 열기](${buildIsolateUrl(alert)})`, inline: false }] }
    : embedPayload;

  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "Mini-SIEM SOC Bot", embeds: [discordEmbed] })
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    if (recordFeed) pushWebNotification(embedPayload, "Web + Discord", showToast);
    return true;
  } catch (err) {
    if (recordFeed) pushWebNotification(embedPayload, "웹 출력 (Discord 실패)", showToast);
    setStatus(`🔴 Discord 발송 실패 (${err.message}) · 웹 화면에는 기록되었습니다.`, true);
    return false;
  }
}

function buildAlertEmbed(alert, titlePrefix = "🚨 보안 경보 알림") {
  const colorMap = { SEV1: 16007990, SEV2: 16098851, SEV3: 3718648, SEV4: 9741240 };
  return {
    title: `${titlePrefix} [${alert.severity || "SEV4"}]`,
    description: alert.signature || "Unknown Signature",
    color: colorMap[alert.severity] || 3718648,
    fields: [
      { name: "카테고리 / SID", value: `${String(alert.category || "-").toUpperCase()} (${alert.sid ?? "-"})`, inline: true },
      { name: "MITRE ATT&CK", value: alert.mitre_id || "-", inline: true },
      { name: "출발지 → 목적지", value: `\`${alert.src_ip || "-"}\` → \`${alert.dest_ip || "-"}:${alert.dest_port ?? "-"}\``, inline: false },
      { name: "판정 상태", value: getVerdictLabel(alert.verdict || "UNREVIEWED"), inline: true }
    ],
    footer: { text: "Mini-SIEM SOC Dashboard · Human-in-the-Loop" },
    timestamp: new Date().toISOString()
  };
}

function notifyNewAlerts(list, suppressNew = false) {
  const ids = list.map(a => String(a.id));
  if (seenAlertIds === null) {
    seenAlertIds = new Set(ids);
    sev1NotifiedIds = new Set(list.filter(a => a.severity === "SEV1").map(a => String(a.id)));
    return;
  }
  const fresh = list.filter(a => !seenAlertIds.has(String(a.id)));
  const sev1Pending = list.filter(a => a.severity === "SEV1" && !sev1NotifiedIds.has(String(a.id)));
  ids.forEach(id => seenAlertIds.add(id));
  sev1Pending.forEach(a => sev1NotifiedIds.add(String(a.id)));
  const reportableFresh = suppressNew
    ? fresh.filter(alert => (alert.verdict || "UNREVIEWED") !== "FP")
    : fresh;
  const reportableSev1 = suppressNew
    ? sev1Pending.filter(alert => (alert.verdict || "UNREVIEWED") !== "FP")
    : sev1Pending;

  if (reportableFresh.length) {
    showAlertToast(reportableFresh);
    reportableFresh.forEach(alert => {
      pushWebNotification(buildAlertEmbed(alert), "Live API", false);
    });
  }

  const freshIds = new Set(fresh.map(a => String(a.id)));
  const escalated = reportableSev1.filter(a => !freshIds.has(String(a.id)));
  if (escalated.length) {
    showAlertToast(escalated, "SEV1 격상");
    escalated.forEach(alert => {
      pushWebNotification(buildAlertEmbed(alert, "🚨 [SEV1 격상] 고위험 경보"), "Live API", false);
    });
  }

  if (isAutoNotifyEnabled()) {
    reportableSev1.forEach(alert => {
      void sendDiscordWebhook(
        buildAlertEmbed(alert, "🚨 [자동 알림] 고위험 경보 탐지"),
        false,
        false,
        alert
      );
    });
  }
}

function showAlertToast(items, titleText = "새 알림") {
  let box = document.getElementById("toastBox");
  if (!box) {
    box = document.createElement("div");
    box.id = "toastBox";
    box.className = "fixed bottom-4 right-4 z-50 flex flex-col gap-2 w-80 max-w-[90vw]";
    document.body.appendChild(box);
  }
  const hasSev1 = items.some(a => a.severity === "SEV1");
  const toast = document.createElement("div");
  toast.className = "rounded-lg bg-slate-800 text-slate-100 shadow-lg p-3 text-sm border-l-4 " +
    (hasSev1 ? "border-red-500 ring-2 ring-red-500" : "border-sky-500");

  const head = document.createElement("div");
  head.className = "flex items-center justify-between mb-1";
  const title = document.createElement("span");
  title.className = "font-bold";
  title.textContent = items.length > 1 ? `${titleText} ${items.length}건` : titleText;
  head.appendChild(title);
  if (hasSev1) {
    const badge = document.createElement("span");
    badge.className = "ml-2 px-1.5 rounded bg-red-600 text-white text-xs font-bold";
    badge.textContent = "SEV1";
    head.appendChild(badge);
  }
  const close = document.createElement("button");
  close.className = "ml-auto pl-2 text-slate-400 hover:text-white";
  close.textContent = "×";
  close.addEventListener("click", () => toast.remove());
  head.appendChild(close);
  toast.appendChild(head);

  items.slice(0, 4).forEach(a => {
    const row = document.createElement("div");
    row.className = "truncate " + (a.severity === "SEV1" ? "text-red-300 font-semibold" : "text-slate-300");
    row.textContent = `[${a.severity || "-"}] ${a.category || a.signature || "-"} · ${a.src_ip || "?"} → ${a.dest_ip || "?"}`;
    toast.appendChild(row);
  });
  if (items.length > 4) {
    const more = document.createElement("div");
    more.className = "text-slate-400 text-xs mt-1";
    more.textContent = `외 ${items.length - 4}건`;
    toast.appendChild(more);
  }
  box.appendChild(toast);
  setTimeout(() => toast.remove(), 7000);
}

function initNotificationHandlers() {
  document.getElementById("btnAlertBotModal")?.addEventListener("click", () => {
    document.getElementById("discordWebhookInput").value = getWebhookUrl();
    document.getElementById("autoNotifySev1").checked = isAutoNotifyEnabled();
    document.getElementById("alertBotModal").classList.remove("hidden");
  });
  document.getElementById("btnCloseBotModal")?.addEventListener("click", () => {
    document.getElementById("alertBotModal").classList.add("hidden");
  });
  document.getElementById("btnSaveBotConfig")?.addEventListener("click", () => {
    const url = document.getElementById("discordWebhookInput").value.trim();
    const autoSev1 = document.getElementById("autoNotifySev1").checked;
    sessionStorage.setItem("minisiem_discord_webhook", url);
    sessionStorage.setItem("minisiem_auto_sev1", String(autoSev1));
    document.getElementById("alertBotModal").classList.add("hidden");
    setStatus("✅ 알림봇 설정이 세션에 저장되었습니다.");
  });
  document.getElementById("btnTestDiscord")?.addEventListener("click", async () => {
    const url = document.getElementById("discordWebhookInput").value.trim();
    sessionStorage.setItem("minisiem_discord_webhook", url);
    const ok = await sendDiscordWebhook({
      title: "✅ Mini-SIEM 알림봇 연동 테스트 성공",
      description: "실시간 고위험(SEV1) 경보를 받을 준비가 완료되었습니다. 임시 대응 표시는 시뮬레이션 전용입니다.",
      color: 1096065,
      timestamp: new Date().toISOString()
    });
    if (ok && url) setStatus("✅ Discord 및 웹 화면에 테스트 알림을 발송했습니다.");
  });

  document.getElementById("btnNotifFeedModal")?.addEventListener("click", () => {
    renderNotifFeedList();
    document.getElementById("notifFeedModal").classList.remove("hidden");
  });
  document.getElementById("btnCloseNotifFeed")?.addEventListener("click", () => {
    document.getElementById("notifFeedModal").classList.add("hidden");
  });
  document.getElementById("btnCloseNotifFeedBottom")?.addEventListener("click", () => {
    document.getElementById("notifFeedModal").classList.add("hidden");
  });
  document.getElementById("btnClearNotifFeed")?.addEventListener("click", () => {
    webNotificationFeed.length = 0;
    const countEl = document.getElementById("notifFeedCount");
    if (countEl) countEl.textContent = "0";
    renderNotifFeedList();
  });

  document.getElementById("btnToggleContainment")?.addEventListener("click", () => {
    const alert = alertsData.find(a => String(a.id) === String(selectedAlertId));
    if (!alert || !alert.src_ip) return;
    const ip = alert.src_ip;

    if (isIpContained(ip)) {
      containedIps.delete(ip);
      pushWebNotification({
        title: `🔓 [해제 시뮬레이션] ${ip}`,
        description: "시뮬레이션 상태가 해제되었습니다. 실제 차단은 적용되지 않았습니다.",
        color: 1096065
      }, "SOAR 시뮬레이션");
      setStatus(`🔓 ${ip} 대응 상태를 시뮬레이션에서 해제했습니다. 실제 차단은 적용되지 않았습니다.`);
    } else {
      containedIps.set(ip, { expiresAt: Date.now() + CONT_DURATION_MS });
      pushWebNotification({
        title: `🛡️ [차단 시뮬레이션] ${ip}`,
        description: "화면에만 임시 대응 상태를 표시했습니다. 실제 차단은 적용되지 않았습니다.",
        color: 16098851
      }, "SOAR 시뮬레이션");
      setStatus(`🛡️ ${ip} 대응 상태를 10분간 시뮬레이션합니다. 실제 차단은 적용되지 않았습니다.`);
    }
    updateContainmentUI(alert);
    renderAlertTable();
  });

  document.getElementById("btnSendDiscordAlert")?.addEventListener("click", async () => {
    const alert = alertsData.find(a => String(a.id) === String(selectedAlertId));
    if (!alert) return;
    const ok = await sendDiscordWebhook(buildAlertEmbed(alert), true, true, alert);
    if (ok && getWebhookUrl()) setStatus(`✅ 경보 #${alert.id} 웹 및 Discord 알림 발송 완료`);
  });

  // 1초 주기로 선택된 경보의 임시 차단 시뮬레이션 남은 시간 갱신
  setInterval(() => {
    if (selectedAlertId !== null) {
      const alert = alertsData.find(a => String(a.id) === String(selectedAlertId));
      if (alert) updateContainmentUI(alert);
    }
  }, 1000);
}
