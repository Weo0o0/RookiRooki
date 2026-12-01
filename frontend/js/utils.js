// ==========================================
// 공용 유틸리티 및 보안 헬퍼 (utils.js)
// - XSS 차단(HTML 이스케이프) 및 CLI 인젝션 방어(토큰 검증·치환)
// - 심각도/판정/조치 상태 라벨 및 색상 매핑
// - 상단 상태 배너 갱신 및 트리아지 토스트 표시
// ==========================================

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sanitizeCliToken(value, type) {
  const str = String(value ?? "").trim();
  if (type === "ip") {
    return /^[0-9a-fA-F.:]+$/.test(str) ? str : "INVALID_IP";
  }
  if (type === "port") {
    const num = Number(str);
    return Number.isInteger(num) && num >= 1 && num <= 65535 ? String(num) : "INVALID_PORT";
  }
  return "";
}

function replacePlaybookVars(template, alert) {
  if (!template) return "";
  return String(template)
    .replaceAll("{{SRC_IP}}", sanitizeCliToken(alert.src_ip, "ip"))
    .replaceAll("{{DEST_IP}}", sanitizeCliToken(alert.dest_ip, "ip"))
    .replaceAll("{{DEST_PORT}}", sanitizeCliToken(alert.dest_port, "port"));
}

function replaceAnalysisVars(template, alert) {
  if (!template) return "";
  return String(template)
    .replaceAll("{{SRC_IP}}", sanitizeCliToken(alert.src_ip, "ip"))
    .replaceAll("{{DEST_PORT}}", sanitizeCliToken(alert.dest_port, "port"));
}

function extractPlaybookGroups(alert) {
  const pb = alert.playbook || {};
  const groups = [];
  if (pb.actions?.linux) {
    groups.push({
      env: "Linux (iptables)",
      verify: replacePlaybookVars(pb.actions.linux.verify, alert),
      block: replacePlaybookVars(pb.actions.linux.block, alert),
      rollback: replacePlaybookVars(pb.actions.linux.rollback, alert)
    });
  }
  if (pb.actions?.ufw) {
    groups.push({
      env: "UFW",
      verify: replacePlaybookVars(pb.actions.ufw.verify, alert),
      block: replacePlaybookVars(pb.actions.ufw.block, alert),
      rollback: replacePlaybookVars(pb.actions.ufw.rollback, alert)
    });
  }
  return groups;
}

function getSeverityClass(sev) {
  const map = {
    SEV1: "bg-rose-500/20 text-rose-400 border border-rose-500/40",
    SEV2: "bg-amber-500/20 text-amber-400 border border-amber-500/40",
    SEV3: "bg-sky-500/20 text-sky-400 border border-sky-500/40",
    SEV4: "bg-slate-700 text-slate-300 border border-slate-600"
  };
  return map[sev] || map.SEV4;
}

function getSeverityHexColor(sev) {
  const map = { SEV1: "#f43f5e", SEV2: "#f59e0b", SEV3: "#38bdf8", SEV4: "#94a3b8" };
  return map[sev] || "#94a3b8";
}

function getVerdictLabel(verdict) {
  if (verdict === "UNREVIEWED") return "보류(미확정)";
  if (verdict === "TP") return "정탐";
  if (verdict === "FP") return "오탐";
  if (verdict === "FN") return "미탐";
  if (verdict === "TN") return "정미탐";
  return "알 수 없음";
}

function getActionStatusLabel(status) {
  const labels = { ISOLATED: "격리함", GUIDE_ONLY: "안내만", NONE: "없음" };
  return labels[status] || "상태 미확인";
}

function setStatus(message, isError = false) {
  const el = document.getElementById("statusMessage");
  el.textContent = message;
  el.className = isError ? "text-rose-400 font-semibold" : "text-slate-300";
  document.getElementById("lastUpdated").textContent =
    "마지막 갱신: " + new Date().toLocaleTimeString("ko-KR");
}

function showTriageToast(message, isError = false) {
  const container = document.getElementById("webToastContainer");
  const toast = document.createElement("div");
  toast.className = `pointer-events-auto rounded-lg p-3 text-sm shadow-lg border ${
    isError
      ? "bg-rose-950 border-rose-700 text-rose-100"
      : "bg-slate-800 border-sky-600 text-slate-100"
  }`;
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 5000);
}
