// ==========================================
// 트리아지 저장 및 침해사고 보고서(.md) 내보내기 (triage.js)
// - 사실(Observation) / 추정(Assessment) 기반 트리아지 저장 (Mock 로컬 / Live PATCH API)
// - 정탐(TP) 또는 전체 경보 기준 마크다운 보고서 원클릭 다운로드
// ==========================================

async function saveTriageResult() {
  if (selectedAlertId === null) return;
  const alertId = selectedAlertId;
  const payload = {
    verdict: document.getElementById("triageVerdict").value,
    confidence: document.getElementById("triageConfidence").value,
    analyst: document.getElementById("triageAnalyst").value.trim(),
    action_status: document.getElementById("triageActionStatus").value,
    observation: document.getElementById("triageObservation").value.trim(),
    assessment: document.getElementById("triageAssessment").value.trim()
  };

  if (!isLiveMode) {
    const target = MOCK_ALERTS.find(a => String(a.id) === String(alertId));
    if (!target) {
      const message = `Mock 경보 #${alertId}를 찾지 못해 저장하지 못했습니다.`;
      setStatus(`🔴 ${message}`, true);
      showTriageToast(message, true);
      return;
    }
    Object.assign(target, payload);
    const savedSnapshot = JSON.parse(JSON.stringify(target));
    await fetchDashboardData();
    const updated = alertsData.find(a => String(a.id) === String(alertId));
    if (updated) renderDetailPanel(updated);
    const message = `[Mock] 경보 #${alertId}의 트리아지 결과를 이 브라우저에만 저장했습니다. 새로고침하면 사라집니다`;
    setStatus(`✅ ${message}`);
    showTriageToast(message);
    if (typeof gradePracticeSubmission === "function") {
      gradePracticeSubmission(updated || savedSnapshot, payload.verdict);
    }
    return;
  }

  try {
    const res = await fetch(`${API_BASE}/api/alerts/${encodeURIComponent(alertId)}/triage`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    if (!res.ok) {
      let errorMsg = "";
      try {
        const errJson = await res.json();
        if (errJson && typeof errJson.detail === "string" && errJson.detail.trim().length > 0) {
          errorMsg = errJson.detail;
        }
      } catch (_) {}
      if (!errorMsg) {
        errorMsg = String(res.status);
      }
      setStatus(`🔴 ${errorMsg}`, true);
      showTriageToast(errorMsg, true);
      return;
    }
    const message = `경보 #${alertId}의 트리아지 결과를 저장했습니다.`;
    setStatus(`✅ ${message}`);
    showTriageToast(message);
    await fetchDashboardData();
    const updated = alertsData.find(a => String(a.id) === String(alertId));
    if (updated) renderDetailPanel(updated);
  } catch (err) {
    const message = `트리아지 저장 실패 (${err.message})`;
    setStatus(`🔴 ${message}`, true);
    showTriageToast(message, true);
  }
}

function exportIncidentReport() {
  if (!alertsData.length) {
    setStatus("🔴 내보낼 경보 데이터가 없습니다.", true);
    return;
  }
  const tpAlerts = alertsData.filter(a => a.verdict === "TP");
  const targetAlerts = tpAlerts.length > 0 ? tpAlerts : alertsData;
  const scopeLabel = tpAlerts.length > 0 ? "정탐(TP) 확정 경보 기준" : "전체 탐지 경보 기준";
  const nowStr = new Date().toLocaleString("ko-KR");

  let md = `# Mini-SIEM 침해사고 분석 보고서\n\n`;
  md += `- **생성 시각**: ${nowStr}\n`;
  md += `- **대상 범위**: ${scopeLabel} (총 ${targetAlerts.length}건)\n`;
  md += `- **실습망 대역**: 172.28.0.0/24\n\n---\n\n`;

  targetAlerts.forEach((a, idx) => {
    const groups = extractPlaybookGroups(a);
    md += `## ${idx + 1}. [${a.severity || "SEV4"}] ${a.signature || "Unknown Signature"}\n\n`;
    md += `| 항목 | 내용 |\n|---|---|\n`;
    md += `| **발생 시각** | ${a.timestamp || "-"} |\n`;
    md += `| **카테고리 / SID** | ${(a.category || "-").toUpperCase()} (${a.sid ?? "-"}) |\n`;
    md += `| **MITRE ATT&CK** | ${a.mitre_id || "-"} |\n`;
    md += `| **출발지 → 목적지** | \`${a.src_ip || "-"}\` → \`${a.dest_ip || "-"}:${a.dest_port ?? "-"}\` |\n`;
    md += `| **HTTP 상태 / 확정위험** | ${a.http_status ?? "-"} / ${a.is_confirmed_risk ? "예 (격상됨)" : "아니오"} |\n`;
    md += `| **판정 / 신뢰도** | **${getVerdictLabel(a.verdict || "UNREVIEWED")}** (${a.confidence || "MEDIUM"}) |\n`;
    md += `| **담당자 / 조치 상태** | ${a.analyst || "-"} / ${getActionStatusLabel(a.action_status || "NONE")} |\n\n`;
    md += `### 1) 관찰된 사실 (Observation / Fact)\n${a.observation || "_작성된 관찰 사실 없음_"}\n\n`;
    md += `### 2) 분석가 추정 (Assessment)\n${a.assessment || "_작성된 분석가 추정 없음_"}\n\n`;
    md += `### 3) 대응 플레이북 (수동 적용 안내)\n`;
    if (groups.length === 0) {
      md += `_명령어 없음_\n\n`;
    } else {
      groups.forEach(g => {
        md += `#### ${g.env}\n\`\`\`bash\n# [검증]\n${g.verify || "명령어 없음"}\n\n# [차단]\n${g.block || "명령어 없음"}\n\n# [롤백]\n${g.rollback || "명령어 없음"}\n\`\`\`\n\n`;
      });
    }
    md += `---\n\n`;
  });

  const blob = new Blob([md], { type: "text/markdown;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  const dateTag = new Date().toISOString().slice(0, 10);
  link.href = url;
  link.download = `mini-siem-report-${dateTag}.md`;
  link.click();
  URL.revokeObjectURL(url);
  setStatus(`✅ 침해사고 보고서(mini-siem-report-${dateTag}.md) 다운로드 완료`);
}

function initTriageHandlers() {
  document.getElementById("btnSaveTriage").addEventListener("click", saveTriageResult);
  document.getElementById("btnExportReport").addEventListener("click", exportIncidentReport);
}
