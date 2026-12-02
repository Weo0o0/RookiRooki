// ==========================================
// 애플리케이션 진입점 및 모듈 오케스트레이션 (app.js)
// - 전체 대시보드 렌더링 조정(renderDashboardOverview)
// - URL 쿼리(?mock=real|synthetic) 기반 초기 Mock 데이터셋 선택
// - 각 기능 모듈의 이벤트 핸들러 초기화 및 5초 폴링 시작
// ==========================================

function renderDashboardOverview(serverStats = null) {
  renderKPIAndChart(serverStats);
  renderAlertTable();
  renderCurrentViz();
  if (currentMainView === "analytics") {
    renderAnalyticsDashboard();
  }
}

function initMockDatasetFromUrl() {
  const wanted = new URLSearchParams(location.search).get("mock");
  if (wanted === "real" || wanted === "synthetic") {
    document.getElementById("mockDataset").value = wanted;
    setMockDataset(wanted);
  }
}

function initApp() {
  // 상단 제어 바(PCAP 업로드, Mock 데이터셋 선택, Mock/Live 모드 전환, Live 명령 복사)
  document.getElementById("pcapFileInput").addEventListener("change", handlePcapUpload);
  document.getElementById("mockDataset").addEventListener("change", (e) => {
    setMockDataset(e.target.value);
    clearDetailPanel();
    if (typeof onEducationDatasetChanged === "function") onEducationDatasetChanged();
    if (!isLiveMode) fetchDashboardData();
  });
  document.getElementById("btnMockMode").addEventListener("click", switchToMockMode);
  document.getElementById("btnLiveMode").addEventListener("click", switchToLiveMode);
  document.getElementById("btnCopyLiveStartCommand").addEventListener("click", () => copyLiveCommand("start"));
  document.getElementById("btnCopyLiveStopCommand").addEventListener("click", () => copyLiveCommand("stop"));

  // URL 쿼리 파라미터 기반 초기 데이터셋 반영
  initMockDatasetFromUrl();

  // 각 기능 모듈 핸들러 등록
  initAlertFilterHandlers();
  initTriageHandlers();
  initVisualizationHandlers();
  initAnalyticsHandlers();
  initNotificationHandlers();
  if (typeof initEducationHandlers === "function") initEducationHandlers();

  // 초기 데이터 로드 및 5초 폴링 시작
  startPolling();
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initApp);
} else {
  initApp();
}
