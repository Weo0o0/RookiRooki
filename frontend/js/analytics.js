// ==========================================
// 통계, 차트 및 MITRE ATT&CK 커버리지 모듈 (analytics.js)
// - SOC 상단 KPI 카드 및 6종 공격 카테고리 분포 차트 (Chart.js)
// - 분석 통계 탭: 종합 Executive Summary 콤보 차트, 시간대별 타임라인 차트,
//   룰별(SID) 정탐/오탐 판정 비율 차트, MITRE ATT&CK 탐지 커버리지/사각지대 매트릭스
// - 메인 뷰 탭 전환 (실시간 관제 SOC <-> 분석 통계 Analytics)
// ==========================================

let categoryChartInstance = null;
let timelineChartInstance = null;
let timelineGranularity = "hour";
let ruleVerdictChartInstance = null;
let summaryComboChartInstance = null;

const MITRE_TACTICS_CATALOG = [
  { id: "TA0007", name: "정찰 (Discovery)", techniques: [{ id: "T1046", name: "Network Service Discovery", categories: ["portscan"] }] },
  { id: "TA0001", name: "최초 침투 (Initial Access)", techniques: [
    { id: "T1190", name: "Exploit Public-Facing App (SQLi/SSRF)", categories: ["sqli", "ssrf"] },
    { id: "T1189", name: "Drive-by Compromise (XSS)", categories: ["xss"] }
  ]},
  { id: "TA0006", name: "인증 탈취 (Credential Access)", techniques: [{ id: "T1110.001", name: "Brute Force: Password Guessing", categories: ["bruteforce"] }] },
  { id: "TA0011", name: "명령 및 제어 (C2)", techniques: [{ id: "T1071.001", name: "Application Layer Protocol", categories: ["c2_beacon"] }] },
  { id: "TA0002", name: "실행 (Execution)", techniques: [] },
  { id: "TA0004", name: "권한 상승 (Privilege Escalation)", techniques: [] },
  { id: "TA0008", name: "내부 확산 (Lateral Movement)", techniques: [] },
  { id: "TA0010", name: "데이터 유출 (Exfiltration)", techniques: [] }
];

function renderKPIAndChart(serverStats) {
  const total = serverStats?.total ?? alertsData.length;
  const sevCounts = serverStats?.severity_counts;
  const high = sevCounts
    ? (Number(sevCounts.SEV1 || 0) + Number(sevCounts.SEV2 || 0))
    : alertsData.filter(a => a.severity === "SEV1" || a.severity === "SEV2").length;
  const confirmed = alertsData.filter(a => a.is_confirmed_risk).length;
  const unreviewed = alertsData.filter(a => (a.verdict || "UNREVIEWED") === "UNREVIEWED").length;

  document.getElementById("kpiTotal").textContent = total;
  document.getElementById("kpiHigh").textContent = high;
  document.getElementById("kpiConfirmed").textContent = confirmed;
  document.getElementById("kpiUnreviewed").textContent = unreviewed;

  const countsMap = {};
  BASE_CATEGORIES.forEach(c => { countsMap[c.key] = 0; });

  if (serverStats?.category_counts && typeof serverStats.category_counts === "object") {
    Object.entries(serverStats.category_counts).forEach(([k, v]) => {
      const key = String(k || "unknown").toLowerCase();
      countsMap[key] = Number(v || 0);
    });
  } else {
    alertsData.forEach(a => {
      const key = String(a.category || "unknown").toLowerCase();
      countsMap[key] = (countsMap[key] || 0) + 1;
    });
  }

  const labels = [];
  const values = [];
  const colors = [];

  BASE_CATEGORIES.forEach(c => {
    labels.push(c.label);
    values.push(countsMap[c.key] || 0);
    colors.push(c.color);
  });

  Object.keys(countsMap).forEach(k => {
    if (!BASE_CATEGORIES.some(c => c.key === k) && countsMap[k] > 0) {
      labels.push(k.toUpperCase());
      values.push(countsMap[k]);
      colors.push("#94a3b8");
    }
  });

  if (!categoryChartInstance) {
    const ctx = document.getElementById("categoryChart").getContext("2d");
    categoryChartInstance = new Chart(ctx, {
      type: "bar",
      data: {
        labels,
        datasets: [{ data: values, backgroundColor: colors, borderRadius: 4 }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          y: { beginAtZero: true, ticks: { stepSize: 1, color: "#94a3b8" }, grid: { color: "#1e293b" } },
          x: { ticks: { color: "#cbd5e1", font: { size: 10 } }, grid: { display: false } }
        }
      }
    });
  } else {
    categoryChartInstance.data.labels = labels;
    categoryChartInstance.data.datasets[0].data = values;
    categoryChartInstance.data.datasets[0].backgroundColor = colors;
    categoryChartInstance.update("none");
  }
}

function calcAlertTimeline(items, granularity = "minute") {
  const severities = ["SEV1", "SEV2", "SEV3"];
  const series = Object.fromEntries(severities.map(severity => [severity, []]));
  const hourMs = 60 * 60 * 1000;
  const now = Date.now();
  const period = document.getElementById("timelinePeriodSelect")?.value || "3h";
  const validAlerts = (items || []).map(alert => ({
    alert,
    timestamp: Date.parse(alert.timestamp || "")
  })).filter(({ alert, timestamp }) =>
    Number.isFinite(timestamp) && timestamp <= now && severities.includes(alert.severity)
  );

  if (granularity === "hour") {
    const rangeHours = { "3h": 3, "24h": 24, "7d": 7 * 24 };
    const periodAlerts = period === "all"
      ? validAlerts
      : validAlerts.filter(({ timestamp }) => timestamp >= now - rangeHours[period] * hourMs);
    const startMs = period === "all" && periodAlerts.length
      ? Math.floor(Math.min(...periodAlerts.map(({ timestamp }) => timestamp)) / hourMs) * hourMs
      : now - (rangeHours[period] || 3) * hourMs;
    const bucketCount = period === "all" && !periodAlerts.length
      ? 0
      : Math.max(1, Math.ceil((now - startMs) / hourMs));
    const buckets = Array.from({ length: bucketCount }, () => ({ SEV1: 0, SEV2: 0, SEV3: 0 }));
    periodAlerts.forEach(({ alert, timestamp }) => {
      const bucketIndex = Math.min(buckets.length - 1, Math.floor((timestamp - startMs) / hourMs));
      if (bucketIndex >= 0 && bucketIndex < buckets.length) buckets[bucketIndex][alert.severity] += 1;
    });

    const bucketTimes = buckets.map((_, index) => [
      startMs + index * hourMs,
      Math.min(now, startMs + (index + 1) * hourMs)
    ]);
    const hasMultipleDays = new Set(bucketTimes.flatMap(([start, end]) =>
      [new Date(start).toISOString().slice(0, 10), new Date(end).toISOString().slice(0, 10)]
    )).size > 1;
    const formatUtc = timestamp => {
      const value = new Date(timestamp).toISOString();
      return hasMultipleDays ? `${value.slice(5, 10)} ${value.slice(11, 16)}` : value.slice(11, 16);
    };
    const labels = bucketTimes.map(([bucketStart, bucketEnd]) => {
      const startLabel = formatUtc(bucketStart);
      const endLabel = formatUtc(bucketEnd);
      return `${startLabel}–${endLabel}`;
    });
    severities.forEach(severity => {
      series[severity] = buckets.map(bucket => bucket[severity]);
    });
    const hourlyTotals = buckets.map(bucket => severities.reduce((sum, severity) => sum + bucket[severity], 0));
    return {
      labels,
      series,
      hourlyTotals,
      total: hourlyTotals.reduce((sum, count) => sum + count, 0)
    };
  }

  const buckets = new Map();
  validAlerts.filter(({ timestamp }) => timestamp >= now - 3 * hourMs).forEach(({ alert, timestamp }) => {
    const key = new Date(timestamp).toISOString().slice(0, 16);
    if (!buckets.has(key)) buckets.set(key, { SEV1: 0, SEV2: 0, SEV3: 0 });
    buckets.get(key)[alert.severity] += 1;
  });
  const minuteKeys = Array.from(buckets.keys()).sort();
  const multipleDays = new Set(minuteKeys.map(key => key.slice(0, 10))).size > 1;
  const labels = minuteKeys.map(key => multipleDays
    ? `${key.slice(5, 10)} ${key.slice(11, 16)}`
    : key.slice(11, 16));
  severities.forEach(severity => {
    series[severity] = minuteKeys.map(key => buckets.get(key)[severity]);
  });
  return { labels, series, hourlyTotals: [], total: 0 };
}

function renderTimelineChart(items) {
  const canvas = document.getElementById("timelineChart");
  if (!canvas) return;
  const isHourly = timelineGranularity === "hour";
  const { labels, series, hourlyTotals, total } = calcAlertTimeline(items, timelineGranularity);
  const datasets = ["SEV1", "SEV2", "SEV3"].map((severity, index) => ({
    label: `SEV ${index + 1}`,
    data: series[severity],
    backgroundColor: getSeverityHexColor(severity),
    borderRadius: 4,
    categoryPercentage: 0.76,
    barPercentage: 0.82,
    maxBarThickness: 26
  }));
  if (isHourly) {
    datasets.push({
      label: "총 누적 경보",
      data: hourlyTotals,
      backgroundColor: "#cbd5e1",
      borderRadius: 4,
      categoryPercentage: 0.76,
      barPercentage: 0.82,
      maxBarThickness: 26
    });
  }
  const totalEl = document.getElementById("timelineWindowTotal");
  totalEl.classList.toggle("hidden", !isHourly);
  const periodLabels = { "3h": "최근 3시간", "24h": "최근 24시간", "7d": "최근 7일", all: "전체 기간" };
  if (isHourly) totalEl.textContent = `${periodLabels[document.getElementById("timelinePeriodSelect")?.value || "3h"]} 누적: ${total}건`;
  const emptyState = document.getElementById("timelineEmptyState");
  const hasTimelineData = isHourly ? total > 0 : labels.length > 0;
  emptyState.textContent = isHourly
    ? `${periodLabels[document.getElementById("timelinePeriodSelect")?.value || "3h"]} 내 SEV 1~3 경보가 없습니다.`
    : "최근 3시간 내 SEV 1~3 경보가 없습니다.";
  emptyState.classList.toggle("hidden", hasTimelineData);

  if (!timelineChartInstance) {
    timelineChartInstance = new Chart(canvas.getContext("2d"), {
      type: "bar",
      data: { labels, datasets },
      options: {
        indexAxis: "x",
        responsive: true,
        maintainAspectRatio: false,
        layout: { padding: { top: 4, right: 8, bottom: 0, left: 0 } },
        plugins: {
          legend: {
            position: "top",
            align: "start",
            labels: { color: "#cbd5e1", boxWidth: 9, boxHeight: 9, padding: 14, font: { size: 10 } }
          },
          tooltip: {
            backgroundColor: "rgba(15, 23, 42, 0.96)",
            borderColor: "#334155",
            borderWidth: 1,
            padding: 9,
            callbacks: {
              label: context => `${context.dataset.label}: ${context.parsed.y}건`
            }
          }
        },
        scales: {
          x: {
            stacked: false,
            title: { display: true, text: isHourly ? "시간 구간 (UTC)" : "분 단위 (UTC)", color: "#94a3b8" },
            ticks: {
              autoSkip: true,
              maxTicksLimit: isHourly ? (document.getElementById("timelinePeriodSelect")?.value === "3h" ? 3 : 8) : 8,
              maxRotation: 0,
              minRotation: 0,
              color: "#cbd5e1",
              padding: 8,
              font: { size: 10 }
            },
            grid: { display: false }
          },
          y: {
            stacked: false,
            beginAtZero: true,
            title: { display: true, text: "경보 건수", color: "#94a3b8" },
            ticks: { stepSize: 1, color: "#94a3b8" },
            grid: { color: "#1e293b" }
          }
        }
      }
    });
  } else {
    timelineChartInstance.data.labels = labels;
    timelineChartInstance.data.datasets = datasets;
    timelineChartInstance.options.indexAxis = "x";
    timelineChartInstance.options.scales.x.stacked = false;
    timelineChartInstance.options.scales.x.title.text = isHourly ? "시간 구간 (UTC)" : "분 단위 (UTC)";
    timelineChartInstance.options.scales.x.ticks.maxTicksLimit = isHourly
      ? (document.getElementById("timelinePeriodSelect")?.value === "3h" ? 3 : 8)
      : 8;
    timelineChartInstance.options.scales.y.stacked = false;
    timelineChartInstance.update("none");
  }
}

function calcRuleVerdictStats(items, periodKey) {
  const map = new Map();
  const endMs = Date.now();
  const periodMs = { "3h": 3 * 60 * 60 * 1000, "24h": 24 * 60 * 60 * 1000, "7d": 7 * 24 * 60 * 60 * 1000 }[periodKey];
  (items || []).forEach(alert => {
    if (periodKey !== "all") {
      const timestamp = Date.parse(alert.timestamp || "");
      if (!Number.isFinite(timestamp) || timestamp < endMs - periodMs || timestamp > endMs) return;
    }
    const sid = alert.sid ?? "UNKNOWN";
    const cat = String(alert.category || "unknown").toUpperCase();
    const key = String(sid);
    if (!map.has(key)) map.set(key, { sid: key, label: `${key} (${cat})`, TP: 0, FP: 0, FN: 0, TN: 0, UNREVIEWED: 0, total: 0 });
    const row = map.get(key);
    const verdict = ["TP", "FP", "FN", "TN", "UNREVIEWED"].includes(alert.verdict) ? alert.verdict : "UNREVIEWED";
    row[verdict] += 1;
    row.total += 1;
  });
  const rows = Array.from(map.values()).sort((a, b) => b.total - a.total);
  return {
    labels: rows.map(r => r.label),
    counts: Object.fromEntries(["TP", "FP", "FN", "TN", "UNREVIEWED"].map(verdict => [
      verdict,
      rows.map(row => row[verdict])
    ])),
    rows
  };
}

function renderRuleVerdictChart(items) {
  const canvas = document.getElementById("ruleVerdictChart");
  if (!canvas) return;
  const periodKey = document.getElementById("rulePeriodSelect").value;
  const stats = calcRuleVerdictStats(items, periodKey);
  const visibleVerdicts = new Set(
    Array.from(document.querySelectorAll("[data-rule-verdict]:checked"), input => input.dataset.ruleVerdict)
  );
  const verdictDatasets = [
    { verdict: "TP", label: "정탐 (TP)", backgroundColor: "#f43f5e" },
    { verdict: "FP", label: "오탐 (FP)", backgroundColor: "#10b981" },
    { verdict: "FN", label: "미탐 (FN · API 미지원)", backgroundColor: "#f59e0b" },
    { verdict: "TN", label: "정미탐 (TN · API 미지원)", backgroundColor: "#06b6d4" },
    { verdict: "UNREVIEWED", label: "보류(미확정)", backgroundColor: "#64748b" }
  ];
  const datasets = verdictDatasets
    .filter(item => visibleVerdicts.has(item.verdict))
    .map(item => ({ label: item.label, data: stats.counts[item.verdict], backgroundColor: item.backgroundColor, borderRadius: 3 }));
  const emptyState = document.getElementById("ruleVerdictEmptyState");
  const hasSelectedData = Array.from(visibleVerdicts).some(verdict =>
    stats.counts[verdict].some(count => count > 0)
  );
  emptyState.textContent = visibleVerdicts.size === 0
    ? "표시할 판정을 선택하세요."
    : "선택한 기간과 판정에 해당하는 경보가 없습니다.";
  emptyState.classList.toggle("hidden", visibleVerdicts.size > 0 && hasSelectedData);
  const fpTooltipCb = (tooltipItems) => {
    const row = stats.rows[tooltipItems[0]?.dataIndex];
    if (!row) return "";
    const reviewed = row.TP + row.FP;
    if (reviewed === 0) return "검토된 경보 없음 (오탐률 계산 불가)";
    return `검토 기준 오탐률(FP Rate): ${((row.FP / reviewed) * 100).toFixed(1)}% (${row.FP}/${reviewed})`;
  };
  const verdictTooltipCb = context => {
    const row = stats.rows[context.dataIndex];
    const count = Number(context.raw) || 0;
    const rate = row && row.total > 0 ? (count / row.total) * 100 : 0;
    return `${context.dataset.label}: ${count}건 (${rate.toFixed(1)}%)`;
  };
  if (!ruleVerdictChartInstance) {
    ruleVerdictChartInstance = new Chart(canvas.getContext("2d"), {
      type: "bar",
      data: { labels: stats.labels, datasets },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { position: "top", labels: { color: "#cbd5e1", boxWidth: 10, font: { size: 11 } } },
          tooltip: {
            callbacks: {
              label: verdictTooltipCb,
              afterBody: fpTooltipCb
            }
          }
        },
        scales: {
          x: { stacked: true, beginAtZero: true, ticks: { stepSize: 1, color: "#94a3b8" }, grid: { color: "#1e293b" } },
          y: { stacked: true, ticks: { color: "#cbd5e1", font: { size: 11 } }, grid: { display: false } }
        }
      }
    });
  } else {
    ruleVerdictChartInstance.data.labels = stats.labels;
    ruleVerdictChartInstance.data.datasets = datasets;
    ruleVerdictChartInstance.options.plugins.tooltip.callbacks.label = verdictTooltipCb;
    ruleVerdictChartInstance.options.plugins.tooltip.callbacks.afterBody = fpTooltipCb;
    ruleVerdictChartInstance.update("none");
  }
}

function calcMitreCoverage(items) {
  const sevOrder = { SEV1: 1, SEV2: 2, SEV3: 3, SEV4: 4 };
  const alertList = items || [];
  let coveredTactics = 0, activeTechniques = 0, totalTechniques = 0;

  const tactics = MITRE_TACTICS_CATALOG.map(tactic => {
    const hasRules = tactic.techniques.length > 0;
    if (hasRules) coveredTactics += 1;
    const techniques = tactic.techniques.map(tech => {
      totalTechniques += 1;
      const matched = alertList.filter(a =>
        tech.categories.includes(String(a.category || "").toLowerCase()) ||
        String(a.mitre_id || "").toUpperCase() === tech.id
      );
      let highestSev = null;
      if (matched.length > 0) {
        activeTechniques += 1;
        highestSev = matched.reduce((best, cur) =>
          (sevOrder[cur.severity] || 4) < (sevOrder[best] || 4) ? cur.severity : best, "SEV4"
        );
      }
      return { ...tech, count: matched.length, highestSev };
    });
    return { id: tactic.id, name: tactic.name, hasRules, techniques };
  });

  const totalTactics = MITRE_TACTICS_CATALOG.length;
  return {
    totalTactics, coveredTactics,
    coveragePct: totalTactics > 0 ? ((coveredTactics / totalTactics) * 100).toFixed(1) : "0.0",
    totalTechniques, activeTechniques, tactics
  };
}

function renderMitreCoverage(items) {
  const summaryEl = document.getElementById("mitreCoverageSummary");
  const gridEl = document.getElementById("mitreCoverageGrid");
  if (!gridEl) return;
  const data = calcMitreCoverage(items);

  if (summaryEl) {
    summaryEl.textContent = `전술 커버리지: ${data.coveredTactics}/${data.totalTactics} (${data.coveragePct}%) · 활성 탐지 기법: ${data.activeTechniques}/${data.totalTechniques}종`;
  }
  gridEl.textContent = "";

  data.tactics.forEach(tactic => {
    const card = document.createElement("div");
    card.className = tactic.hasRules
      ? "bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-2"
      : "bg-slate-950/40 border border-dashed border-slate-800 rounded-lg p-3 space-y-2 opacity-65";

    const header = document.createElement("div");
    header.className = "flex items-center justify-between border-b border-slate-800 pb-1.5";
    const nameSpan = document.createElement("span");
    nameSpan.className = "text-xs font-bold text-slate-200";
    nameSpan.textContent = tactic.name;
    const idSpan = document.createElement("span");
    idSpan.className = "text-[10px] font-mono text-slate-500";
    idSpan.textContent = tactic.id;
    header.append(nameSpan, idSpan);
    card.appendChild(header);

    if (!tactic.hasRules) {
      const gap = document.createElement("div");
      gap.className = "text-[11px] text-slate-500 py-2 text-center";
      gap.textContent = "탐지 룰 미지원 (보안 사각지대)";
      card.appendChild(gap);
    } else {
      tactic.techniques.forEach(tech => {
        const isDetected = tech.count > 0;
        const row = document.createElement("div");
        row.className = "p-2 rounded border text-[11px] space-y-1 " + (isDetected ? "bg-slate-900 border-slate-700" : "bg-slate-900/40 border-slate-800/80");

        const top = document.createElement("div");
        top.className = "flex items-center justify-between gap-1";
        const techId = document.createElement("span");
        techId.className = "font-mono font-bold text-sky-400";
        techId.textContent = tech.id;

        const badge = document.createElement("span");
        badge.className = "px-1.5 py-0.5 rounded text-[10px] font-bold";
        if (isDetected) {
          const hex = getSeverityHexColor(tech.highestSev);
          badge.style.backgroundColor = hex + "33";
          badge.style.color = hex;
          badge.textContent = `${tech.count}건 (${tech.highestSev})`;
        } else {
          badge.className += " bg-slate-800 text-slate-400";
          badge.textContent = "룰 보유 (0건)";
        }
        top.append(techId, badge);

        const techName = document.createElement("div");
        techName.className = "text-slate-300 truncate";
        techName.textContent = tech.name;
        row.append(top, techName);
        card.appendChild(row);
      });
    }
    gridEl.appendChild(card);
  });
}

function calcExecutiveSummary(items) {
  const alertList = items || [];
  const rows = BASE_CATEGORIES.map(cat => {
    const matched = alertList.filter(a => String(a.category || "").toLowerCase() === cat.key);
    const total = matched.length;
    const highRisk = matched.filter(a => a.severity === "SEV1" || a.severity === "SEV2").length;
    const reviewed = matched.filter(a => a.verdict === "TP" || a.verdict === "FP").length;
    return {
      label: cat.label, total, highRisk,
      reviewRate: total > 0 ? Number(((reviewed / total) * 100).toFixed(1)) : 0
    };
  });
  return {
    labels: rows.map(r => r.label),
    totals: rows.map(r => r.total),
    highRisks: rows.map(r => r.highRisk),
    reviewRates: rows.map(r => r.reviewRate)
  };
}

function renderSummaryComboChart(items) {
  const canvas = document.getElementById("summaryComboChart");
  if (!canvas) return;
  const data = calcExecutiveSummary(items);
  const datasets = [
    { type: "bar", label: "전체 탐지 (건)", data: data.totals, backgroundColor: "rgba(56, 189, 248, 0.55)", borderColor: "#38bdf8", borderWidth: 1, borderRadius: 4, yAxisID: "y" },
    { type: "bar", label: "고위험 SEV1~2 (건)", data: data.highRisks, backgroundColor: "rgba(244, 63, 94, 0.75)", borderColor: "#f43f5e", borderWidth: 1, borderRadius: 4, yAxisID: "y" },
    { type: "line", label: "트리아지 검토율 (%)", data: data.reviewRates, borderColor: "#fbbf24", backgroundColor: "#fbbf24", borderWidth: 2, tension: 0.25, pointRadius: 4, yAxisID: "y1" }
  ];
  if (!summaryComboChartInstance) {
    summaryComboChartInstance = new Chart(canvas.getContext("2d"), {
      type: "bar",
      data: { labels: data.labels, datasets },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: "index", intersect: false },
        plugins: { legend: { position: "top", labels: { color: "#cbd5e1", boxWidth: 12, font: { size: 11 } } } },
        scales: {
          x: { ticks: { color: "#cbd5e1", font: { size: 11 } }, grid: { display: false } },
          y: { type: "linear", position: "left", beginAtZero: true, title: { display: true, text: "탐지 건수", color: "#94a3b8", font: { size: 10 } }, ticks: { stepSize: 1, color: "#94a3b8" }, grid: { color: "#1e293b" } },
          y1: { type: "linear", position: "right", min: 0, max: 100, title: { display: true, text: "검토율 (%)", color: "#fbbf24", font: { size: 10 } }, ticks: { color: "#fbbf24", callback: v => `${v}%` }, grid: { drawOnChartArea: false } }
        }
      }
    });
  } else {
    summaryComboChartInstance.data.labels = data.labels;
    summaryComboChartInstance.data.datasets = datasets;
    summaryComboChartInstance.update("none");
  }
}

function renderAnalyticsDashboard() {
  renderSummaryComboChart(alertsData);
  renderTimelineChart(alertsData);
  renderRuleVerdictChart(alertsData);
  renderMitreCoverage(alertsData);
}

function switchMainView(view) {
  currentMainView = view;
  const isSoc = view === "soc";
  const socBtn = document.getElementById("mainTabSoc");
  const anaBtn = document.getElementById("mainTabAnalytics");
  const activeCls = "px-4 py-2 rounded-lg text-xs font-bold bg-sky-600 text-white transition";
  const inactiveCls = "px-4 py-2 rounded-lg text-xs font-bold bg-slate-900 text-slate-400 hover:text-white border border-slate-800 transition";

  if (socBtn) { socBtn.className = isSoc ? activeCls : inactiveCls; socBtn.setAttribute("aria-selected", String(isSoc)); }
  if (anaBtn) { anaBtn.className = !isSoc ? activeCls : inactiveCls; anaBtn.setAttribute("aria-selected", String(!isSoc)); }

  document.getElementById("viewSoc")?.classList.toggle("hidden", !isSoc);
  document.getElementById("viewAnalytics")?.classList.toggle("hidden", isSoc);

  if (!isSoc) renderAnalyticsDashboard();
}

function initAnalyticsHandlers() {
  document.getElementById("mainTabSoc")?.addEventListener("click", () => switchMainView("soc"));
  document.getElementById("mainTabAnalytics")?.addEventListener("click", () => switchMainView("analytics"));

  document.getElementById("btnTimelineMin")?.addEventListener("click", () => {
    timelineGranularity = "minute";
    document.getElementById("timelinePeriodSelect").disabled = true;
    document.getElementById("btnTimelineMin").className = "px-2.5 py-1 rounded font-semibold bg-sky-600 text-white transition";
    document.getElementById("btnTimelineHour").className = "px-2.5 py-1 rounded font-semibold text-slate-400 hover:text-white transition";
    renderTimelineChart(alertsData);
  });
  document.getElementById("btnTimelineHour")?.addEventListener("click", () => {
    timelineGranularity = "hour";
    document.getElementById("timelinePeriodSelect").disabled = false;
    document.getElementById("btnTimelineHour").className = "px-2.5 py-1 rounded font-semibold bg-sky-600 text-white transition";
    document.getElementById("btnTimelineMin").className = "px-2.5 py-1 rounded font-semibold text-slate-400 hover:text-white transition";
    renderTimelineChart(alertsData);
  });
  document.getElementById("timelinePeriodSelect")?.addEventListener("change", () => renderTimelineChart(alertsData));
  document.getElementById("rulePeriodSelect")?.addEventListener("change", () => renderRuleVerdictChart(alertsData));
  document.querySelectorAll("[data-rule-verdict]").forEach(input => {
    input.addEventListener("change", () => renderRuleVerdictChart(alertsData));
  });
}
