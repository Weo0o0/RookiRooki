// ==========================================
// 실시간 경보 목록 테이블, 필터 및 오탐(FP) 숨김 관리 (alerts.js)
// - 검색어, 판정, 카테고리, 심각도, 네트워크 구성도 필터링
// - 오탐(FP) 포함 토글 및 숨김 건수 배지 제어
// - 경보 행 클릭 시 상세 패널 및 시각화 동기화
// ==========================================

function shouldIncludeFp() {
  return document.getElementById("includeFpToggle").checked ||
    document.getElementById("filterVerdict").value === "FP";
}

function resetFpInclusion() {
  document.getElementById("includeFpToggle").checked = false;
  updateFpHiddenCount(null);
}

function refreshAlertListForFilterChange() {
  suppressNextAlertNotifications =
    isLiveMode && shouldIncludeFp() && lastLiveIncludeFp === false;
  void fetchDashboardData();
}

function updateFpHiddenCount(count) {
  const countEl = document.getElementById("fpHiddenCount");
  if (count === null || shouldIncludeFp()) {
    countEl.textContent = "";
    countEl.classList.add("hidden");
    return;
  }
  countEl.textContent = `오탐 ${count}건 숨김`;
  countEl.classList.remove("hidden");
}

function renderAlertTable() {
  const catFilter = document.getElementById("filterCategory").value;
  const sevFilter = document.getElementById("filterSeverity").value;
  const verdictFilter = document.getElementById("filterVerdict").value;
  const keyword = document.getElementById("searchKeyword").value.trim().toLowerCase();
  const tbody = document.getElementById("alertTableBody");
  const topologyFilterNotice = document.getElementById("topologyFilterNotice");
  const topologyFilterLabel = document.getElementById("topologyFilterLabel");
  if (topologyFilterNotice && topologyFilterLabel) {
    topologyFilterNotice.classList.toggle("hidden", !topologyFilter);
    if (topologyFilter) {
      topologyFilterLabel.textContent = topologyFilter.type === "host"
        ? `구성도 필터: ${topologyFilter.ip} 출발/목적 경보`
        : `구성도 필터: ${topologyFilter.src} → ${topologyFilter.dst} (${topologyFilter.categories.join(", ")})`;
    }
  }

  const filtered = alertsData.filter(a => {
    const cat = String(a.category || "").toLowerCase();
    const verdict = a.verdict || "UNREVIEWED";
    const matchCat = catFilter === "ALL" || cat === catFilter;
    const matchSev = sevFilter === "ALL" || a.severity === sevFilter;
    const matchVerdict = verdictFilter === "ALL" || verdict === verdictFilter;

    const searchTarget = [
      a.src_ip, a.dest_ip, a.signature, a.raw_url, a.mitre_id, a.sid, a.category
    ].join(" ").toLowerCase();
    const matchKeyword = !keyword || searchTarget.includes(keyword);
    const matchTopology = !topologyFilter || (topologyFilter.type === "host"
      ? a.src_ip === topologyFilter.ip || a.dest_ip === topologyFilter.ip
      : a.src_ip === topologyFilter.src
        && a.dest_ip === topologyFilter.dst
        && topologyFilter.categories.includes(cat));

    return matchCat && matchSev && matchVerdict && matchKeyword && matchTopology;
  });

  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="text-center py-8 text-slate-500">조건에 맞는 경보가 없습니다.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map(alert => {
    const isSelected = String(alert.id) === String(selectedAlertId);
    const rowBg = isSelected ? "bg-sky-950/60" : "hover:bg-slate-800/50";
    const riskBadge = alert.is_confirmed_risk
      ? `<span class="ml-1 px-1.5 py-0.5 text-[10px] bg-rose-600 text-white rounded">확정위험</span>`
      : "";
    const containedBadge = isIpContained(alert.src_ip)
      ? `<span class="ml-1 px-1.5 py-0.5 text-[10px] bg-amber-600 text-white rounded">🧪 시뮬</span>`
      : "";
    const verdict = alert.verdict || "UNREVIEWED";
    const verdictStyle = verdict === "TP"
      ? "bg-rose-500/20 text-rose-300 border-rose-500/40"
      : verdict === "FP"
        ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/40"
        : "bg-slate-700 text-slate-300 border-slate-600";
    const actionStatus = alert.action_status || "NONE";
    const actionStyle = actionStatus === "ISOLATED"
      ? "bg-rose-500/20 text-rose-300 border-rose-500/40"
      : actionStatus === "GUIDE_ONLY"
        ? "bg-sky-500/20 text-sky-300 border-sky-500/40"
        : "bg-slate-700 text-slate-300 border-slate-600";
    const categoryText = String(alert.category || "unknown").toUpperCase();
    const timeText = String(alert.timestamp || "").slice(11, 19) || "-";

    const actionBadge = (actionStatus === "ISOLATED" || actionStatus === "GUIDE_ONLY")
      ? `<span class="inline-flex mt-1 px-1.5 py-0.5 rounded border text-[10px] ${actionStyle}">${escapeHtml(getActionStatusLabel(actionStatus))}</span>`
      : "";
    const practiceBadge = typeof getPracticeRowBadgeHtml === "function"
      ? getPracticeRowBadgeHtml(alert.id)
      : "";

    return `
      <tr data-alert-id="${escapeHtml(alert.id)}" class="cursor-pointer transition ${rowBg}">
        <td class="px-4 py-3 font-mono text-slate-400 whitespace-nowrap">${escapeHtml(timeText)}</td>
        <td class="px-3 py-3"><span class="px-2 py-0.5 rounded font-bold ${getSeverityClass(alert.severity)}">${escapeHtml(alert.severity || "SEV4")}</span></td>
        <td class="px-3 py-3">
          <div class="font-semibold text-slate-200">${escapeHtml(categoryText)} <span class="text-slate-500 font-mono">(${escapeHtml(alert.sid ?? "-")})</span>${riskBadge}</div>
          <div class="text-slate-400 truncate max-w-[260px]">${escapeHtml(alert.signature || "-")}</div>
        </td>
        <td class="px-3 py-3 font-mono text-slate-300 whitespace-nowrap">
          ${escapeHtml(alert.src_ip || "-")}${containedBadge} → ${escapeHtml(alert.dest_ip || "-")}:${escapeHtml(alert.dest_port ?? "-")}
        </td>
        <td class="px-3 py-3 whitespace-nowrap">
          <span class="inline-flex px-1.5 py-0.5 rounded border text-[10px] font-bold ${verdictStyle}">${escapeHtml(getVerdictLabel(verdict))}</span>
          ${actionBadge}${practiceBadge}
        </td>
      </tr>
    `;
  }).join("");

  tbody.querySelectorAll("tr[data-alert-id]").forEach(row => {
    row.addEventListener("click", () => {
      selectedAlertId = row.getAttribute("data-alert-id");
      const alert = alertsData.find(a => String(a.id) === String(selectedAlertId));
      if (alert) {
        renderAlertTable();
        renderDetailPanel(alert);
        renderCurrentViz();
      }
    });
  });
}

function initAlertFilterHandlers() {
  document.getElementById("filterCategory").addEventListener("change", renderAlertTable);
  document.getElementById("filterSeverity").addEventListener("change", renderAlertTable);
  document.getElementById("filterVerdict").addEventListener("change", refreshAlertListForFilterChange);
  document.getElementById("includeFpToggle").addEventListener("change", refreshAlertListForFilterChange);
  document.getElementById("searchKeyword").addEventListener("input", renderAlertTable);
  document.getElementById("clearTopologyFilter").addEventListener("click", () => {
    topologyFilter = null;
    renderAlertTable();
    renderCurrentViz();
  });
}
