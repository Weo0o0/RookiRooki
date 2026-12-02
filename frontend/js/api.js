// ==========================================
// API 통신, 5초 폴링, 실시간 캡처 상태 및 PCAP 업로드 (api.js)
// - Mock / Live API 모드 데이터 로딩 및 5초 주기 폴링 제어
// - 실시간 캡처 상태(/api/live/status) 조회 및 시작/중지 명령 복사
// - PCAP 파일 업로드(/api/pcap/upload) 및 오탐 건수 계산용 total 조회
// ==========================================

async function fetchAlertTotal(includeFp) {
  const params = new URLSearchParams({ limit: "1" });
  if (includeFp) params.set("include_fp", "1");
  const res = await fetch(`${API_BASE}/api/alerts?${params.toString()}`);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const data = await res.json();
  const total = Number(data?.total);
  if (data?.total === null || !Number.isFinite(total) || total < 0) {
    throw new Error("API 응답에 유효한 total 값이 없습니다.");
  }
  return total;
}

function setLiveCommand(action, command) {
  const isStart = action === "start";
  const commandEl = document.getElementById(isStart ? "liveStartCommand" : "liveStopCommand");
  const copyButton = document.getElementById(isStart ? "btnCopyLiveStartCommand" : "btnCopyLiveStopCommand");
  const hasCommand = typeof command === "string" && command.trim().length > 0;
  commandEl.textContent = hasCommand ? command : "-";
  copyButton.disabled = !hasCommand;
  copyButton.textContent = "복사";
}

async function copyLiveCommand(action) {
  const isStart = action === "start";
  const commandEl = document.getElementById(isStart ? "liveStartCommand" : "liveStopCommand");
  const copyButton = document.getElementById(isStart ? "btnCopyLiveStartCommand" : "btnCopyLiveStopCommand");
  if (copyButton.disabled) return;

  try {
    await navigator.clipboard.writeText(commandEl.textContent);
    copyButton.textContent = "복사됨!";
    setTimeout(() => { copyButton.textContent = "복사"; }, 1200);
  } catch (err) {
    const notice = document.getElementById("liveStatusNotice");
    notice.textContent = `클립보드 복사 실패: ${err.message}`;
    notice.classList.remove("hidden");
  }
}

async function fetchLiveStatus(generation = pollingGeneration) {
  const panel = document.getElementById("liveStatusPanel");
  if (!isLiveMode || generation !== pollingGeneration) {
    panel.classList.add("hidden");
    return;
  }

  panel.classList.remove("hidden");
  try {
    const res = await fetch(`${API_BASE}/api/live/status`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const status = await res.json();
    if (!isLiveMode || generation !== pollingGeneration) return;

    const stateEl = document.getElementById("liveCaptureState");
    const hasLastError = typeof status.last_error === "string" && status.last_error.trim().length > 0;
    stateEl.className = "text-xs font-semibold " + (status.enabled === true
      ? (hasLastError ? "text-amber-400" : "text-emerald-400")
      : "text-slate-400");
    stateEl.textContent =
      typeof status.enabled === "boolean"
        ? (status.enabled ? (hasLastError ? "ON · 오류 확인 필요" : "ON · 캡처 켜짐") : "OFF(기본 꺼짐)")
        : "상태 알 수 없음";
    document.getElementById("liveEvePath").textContent = status.eve_path ?? "-";
    document.getElementById("liveLastPollAt").textContent = status.last_poll_at ?? "-";
    document.getElementById("liveRowsStored").textContent = status.rows_stored ?? "-";
    document.getElementById("liveRowsSkipped").textContent = status.rows_skipped_out_of_scope ?? "-";
    document.getElementById("liveLastError").textContent = status.last_error || "없음";
    document.getElementById("liveStatusNotice").classList.add("hidden");
    setLiveCommand("start", status.start_command);
    setLiveCommand("stop", status.stop_command);
  } catch (err) {
    if (!isLiveMode || generation !== pollingGeneration) return;
    const notice = document.getElementById("liveStatusNotice");
    notice.textContent = `상태 조회 실패: ${err.message}`;
    notice.classList.remove("hidden");
    const failedStateEl = document.getElementById("liveCaptureState");
    failedStateEl.className = "text-xs font-semibold text-slate-300";
    failedStateEl.textContent = "상태 조회 실패";
  }
}

async function fetchDashboardData(generation = pollingGeneration) {
  const requestId = ++dashboardRequestId;
  const isCurrentRequest = () =>
    generation === pollingGeneration && requestId === dashboardRequestId;

  if (!isLiveMode) {
    if (!isCurrentRequest()) return;
    document.getElementById("liveStatusPanel").classList.add("hidden");
    const includeFp = shouldIncludeFp();
    const allAlerts = JSON.parse(JSON.stringify(MOCK_ALERTS));
    alertsData = includeFp
      ? allAlerts
      : allAlerts.filter(alert => (alert.verdict || "UNREVIEWED") !== "FP");
    updateFpHiddenCount(includeFp ? null : allAlerts.length - alertsData.length);
    if (
      alertsData.length === 0 ||
      (selectedAlertId !== null && !alertsData.some(a => String(a.id) === String(selectedAlertId)))
    ) {
      clearDetailPanel();
    }
    renderDashboardOverview();
    if (typeof updatePracticeUI === "function") updatePracticeUI();
    setStatus("🟡 Mock 데이터 모드로 동작 중입니다. (백엔드 없이 테스트 가능)");
    return;
  }

  fetchLiveStatus(generation);
  try {
    const includeFp = shouldIncludeFp();
    const params = new URLSearchParams({ limit: "200" });
    if (includeFp) params.set("include_fp", "1");
    const res = await fetch(`${API_BASE}/api/alerts?${params.toString()}`);
    if (!isCurrentRequest() || !isLiveMode) return;
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (!isCurrentRequest() || !isLiveMode) return;
    if (!data || !Array.isArray(data.items)) {
      throw new Error("API 응답에 items 목록이 없습니다.");
    }
    alertsData = includeFp
      ? data.items
      : data.items.filter(alert => (alert.verdict || "UNREVIEWED") !== "FP");
    notifyNewAlerts(alertsData, suppressNextAlertNotifications);
    suppressNextAlertNotifications = false;
    lastLiveIncludeFp = includeFp;

    let fpCountError = "";
    if (includeFp) {
      updateFpHiddenCount(null);
    } else {
      try {
        const includedTotal = await fetchAlertTotal(true);
        if (!isCurrentRequest() || !isLiveMode) return;
        const defaultTotal = Number(data.total);
        if (data.total === null || !Number.isFinite(defaultTotal) || defaultTotal < 0) {
          throw new Error("API 응답에 유효한 total 값이 없습니다.");
        }
        updateFpHiddenCount(Math.max(0, includedTotal - defaultTotal));
      } catch (err) {
        if (!isCurrentRequest() || !isLiveMode) return;
        updateFpHiddenCount(null);
        fpCountError = ` · 오탐 숨김 건수 확인 실패 (${err.message})`;
      }
    }

    let stats = null;
    let statsError = "";
    try {
      const statsQuery = includeFp ? "?include_fp=1" : "";
      const statsRes = await fetch(`${API_BASE}/api/stats${statsQuery}`);
      if (!statsRes.ok) throw new Error(`HTTP ${statsRes.status}`);
      stats = await statsRes.json();
    } catch (err) {
      statsError = ` · 통계 조회 실패 (${err.message})`;
    }
    if (!isCurrentRequest() || !isLiveMode) return;

    if (
      alertsData.length === 0 ||
      (selectedAlertId !== null && !alertsData.some(a => String(a.id) === String(selectedAlertId)))
    ) {
      clearDetailPanel();
    }

    renderDashboardOverview(stats);
    setStatus(
      `🟢 Live API 연결됨 (${API_BASE}) · 5초 주기 자동 갱신 중${fpCountError}${statsError}`,
      Boolean(fpCountError || statsError)
    );
  } catch (err) {
    if (!isCurrentRequest() || !isLiveMode) return;
    setStatus(`🔴 API 연결 실패 (${err.message}) - 백엔드 서버 상태를 확인하세요.`, true);
  }
}

function startPolling() {
  if (pollingTimer) clearInterval(pollingTimer);
  seenAlertIds = null;
  sev1NotifiedIds = new Set();
  lastLiveIncludeFp = null;
  suppressNextAlertNotifications = false;
  const generation = ++pollingGeneration;
  fetchDashboardData(generation);
  pollingTimer = setInterval(() => fetchDashboardData(generation), 5000);
}

async function handlePcapUpload(e) {
  const file = e.target.files[0];
  if (!file) return;
  if (!isLiveMode) {
    setStatus(`🟡 [Mock] '${file.name}' 업로드 시뮬레이션 완료 (Live API 모드에서 실제 전송됩니다)`);
    e.target.value = "";
    return;
  }
  const formData = new FormData();
  formData.append("file", file);
  try {
    setStatus(`⏳ '${file.name}' 업로드 및 Suricata 분석 요청 중...`);
    const res = await fetch(`${API_BASE}/api/pcap/upload`, { method: "POST", body: formData });
    if (!res.ok) throw new Error(`HTTP ${res.status} - ${await res.text() || "서버 오류"}`);
    setStatus(`✅ '${file.name}' 분석 완료! 경보를 갱신합니다.`);
    fetchDashboardData();
  } catch (err) {
    setStatus(`🔴 PCAP 업로드 실패: ${err.message}`, true);
  } finally {
    e.target.value = "";
  }
}

function switchToMockMode() {
  if (!isLiveMode) return;
  isLiveMode = false;
  topologyFilter = null;
  document.getElementById("liveStatusPanel").classList.add("hidden");
  resetFpInclusion();
  clearDetailPanel();
  document.getElementById("btnMockMode").className = "px-3 py-1 rounded-md font-semibold bg-sky-600 text-white transition";
  document.getElementById("btnLiveMode").className = "px-3 py-1 rounded-md font-semibold text-slate-400 hover:text-white transition";
  if (typeof onEducationModeChanged === "function") onEducationModeChanged();
  startPolling();
}

function switchToLiveMode() {
  if (isLiveMode) return;
  isLiveMode = true;
  topologyFilter = null;
  resetFpInclusion();
  alertsData = [];
  clearDetailPanel();
  renderDashboardOverview();
  setStatus("⏳ Live API에서 경보를 불러오는 중입니다.");
  document.getElementById("btnLiveMode").className = "px-3 py-1 rounded-md font-semibold bg-emerald-600 text-white transition";
  document.getElementById("btnMockMode").className = "px-3 py-1 rounded-md font-semibold text-slate-400 hover:text-white transition";
  if (typeof onEducationModeChanged === "function") onEducationModeChanged();
  startPolling();
}
