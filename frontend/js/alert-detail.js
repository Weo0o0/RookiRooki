// ==========================================
// 경보 상세, 대응 플레이북 및 분석 명령어 패널 (alert-detail.js)
// - 선택된 경보 메타데이터 및 트리아지 입력 폼 바인딩
// - 대응 플레이북(Linux iptables / UFW) 변수 치환 및 클립보드 복사
// - 분석 명령어 안내 및 토큰 해설 테이블 렌더링·복사
// ==========================================

function clearDetailPanel() {
  selectedAlertId = null;
  document.getElementById("detailPanel").classList.add("hidden");
  document.getElementById("emptyDetail").classList.remove("hidden");
  document.getElementById("triageVerdict").value = "UNREVIEWED";
  document.getElementById("triageConfidence").value = "MEDIUM";
  document.getElementById("triageAnalyst").value = "";
  document.getElementById("triageActionStatus").value = "NONE";
  document.getElementById("triageObservation").value = "";
  document.getElementById("triageAssessment").value = "";
  document.getElementById("playbookContainer").innerHTML = "";
  const analysisPanel = document.getElementById("analysisPanel");
  const analysisContainer = document.getElementById("analysisContainer");
  if (analysisContainer) {
    while (analysisContainer.firstChild) {
      analysisContainer.removeChild(analysisContainer.firstChild);
    }
  }
  if (analysisPanel) analysisPanel.classList.add("hidden");
  if (typeof clearSuricataRulePanel === "function") clearSuricataRulePanel();
  if (typeof clearDetailPracticeFeedback === "function") clearDetailPracticeFeedback();
  if (typeof clearVisualEduPanel === "function") clearVisualEduPanel();
}

function renderAnalysisPanel(alert) {
  const panel = document.getElementById("analysisPanel");
  const analysisContainer = document.getElementById("analysisContainer");
  if (!panel || !analysisContainer) return;

  while (analysisContainer.firstChild) {
    analysisContainer.removeChild(analysisContainer.firstChild);
  }

  const raw = alert && alert.playbook ? alert.playbook.analysis : null;
  if (raw == null || !Array.isArray(raw) || raw.length === 0) {
    panel.classList.add("hidden");
    return;
  }

  panel.classList.remove("hidden");
  raw.forEach(item => {
    const card = document.createElement("div");
    card.className = "bg-slate-950 border border-slate-800 rounded-lg p-2.5 space-y-2";

    const header = document.createElement("div");
    header.className = "flex items-center justify-between";

    const titleWrap = document.createElement("div");
    titleWrap.className = "flex items-center gap-2";

    const titleSpan = document.createElement("span");
    titleSpan.className = "font-semibold text-teal-300 text-[11px]";
    titleSpan.textContent = item.title || "분석 명령";
    titleWrap.appendChild(titleSpan);

    if (item.where) {
      const whereBadge = document.createElement("span");
      whereBadge.className = "px-1.5 py-0.2 rounded text-[10px] bg-slate-800 text-slate-400 border border-slate-700";
      whereBadge.textContent = item.where;
      titleWrap.appendChild(whereBadge);
    }
    header.appendChild(titleWrap);

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "px-2 py-0.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-[11px] transition";
    copyBtn.textContent = "복사";

    const substitutedCmd = replaceAnalysisVars(item.command || "", alert);
    copyBtn.addEventListener("click", async () => {
      if (!substitutedCmd) return;
      try {
        await navigator.clipboard.writeText(substitutedCmd);
        copyBtn.textContent = "복사됨!";
        setTimeout(() => { copyBtn.textContent = "복사"; }, 1200);
      } catch (_) {
        setStatus("클립보드 복사 권한이 차단되어 있습니다.", true);
      }
    });
    header.appendChild(copyBtn);
    card.appendChild(header);

    const codeBlock = document.createElement("code");
    codeBlock.className = "block font-mono text-[11px] text-slate-300 break-all bg-slate-900/60 p-2 rounded border border-slate-800/80";
    codeBlock.textContent = substitutedCmd || "명령어 없음";
    card.appendChild(codeBlock);

    const tokens = Array.isArray(item.tokens) ? item.tokens : [];
    if (tokens.length > 0) {
      const table = document.createElement("table");
      table.className = "w-full text-[10px] border-collapse mt-1 border border-slate-800";

      const thead = document.createElement("thead");
      const trHead = document.createElement("tr");
      trHead.className = "bg-slate-900/80 text-slate-400 border-b border-slate-800";

      const thTok = document.createElement("th");
      thTok.className = "text-left py-1 px-2 font-medium w-1/3";
      thTok.textContent = "항목";
      trHead.appendChild(thTok);

      const thDesc = document.createElement("th");
      thDesc.className = "text-left py-1 px-2 font-medium";
      thDesc.textContent = "해설";
      trHead.appendChild(thDesc);

      thead.appendChild(trHead);
      table.appendChild(thead);

      const tbody = document.createElement("tbody");
      tokens.forEach(tok => {
        const tr = document.createElement("tr");
        tr.className = "border-b border-slate-800/50 hover:bg-slate-900/30";

        const tdTok = document.createElement("td");
        tdTok.className = "py-1 px-2 font-mono text-teal-300";
        tdTok.textContent = tok.token || "";
        tr.appendChild(tdTok);

        const tdDesc = document.createElement("td");
        tdDesc.className = "py-1 px-2 text-slate-300";
        tdDesc.textContent = tok.desc || "";
        tr.appendChild(tdDesc);

        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      card.appendChild(table);
    }

    analysisContainer.appendChild(card);
  });
}

function renderDetailPanel(alert) {
  document.getElementById("emptyDetail").classList.add("hidden");
  document.getElementById("detailPanel").classList.remove("hidden");

  const sevBadge = document.getElementById("detailSevBadge");
  sevBadge.textContent = alert.severity || "SEV4";
  sevBadge.className = `px-2 py-0.5 rounded text-xs font-bold ${getSeverityClass(alert.severity)}`;

  document.getElementById("detailMitre").textContent = `MITRE: ${alert.mitre_id || "-"}`;
  document.getElementById("detailSignature").textContent = alert.signature || "-";
  document.getElementById("detailSid").textContent = alert.sid ?? "-";
  document.getElementById("detailHttp").textContent = alert.http_status ?? "-";
  document.getElementById("detailSrc").textContent = alert.src_ip || "-";
  document.getElementById("detailDest").textContent = `${alert.dest_ip || "-"}:${alert.dest_port ?? "-"}`;
  document.getElementById("detailUrl").textContent = alert.raw_url || "-";

  const flagsEl = document.getElementById("detailFlags");
  flagsEl.innerHTML = `
    ${alert.is_confirmed_risk ? `<span class="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/30">⚠️ 확정 위험 (200 격상 등)</span>` : ""}
    ${alert.pii_masked ? `<span class="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/30">🔒 PII 마스킹 적용됨</span>` : ""}
  `;

  document.getElementById("triageVerdict").value = alert.verdict || "UNREVIEWED";
  document.getElementById("triageConfidence").value = alert.confidence || "MEDIUM";
  document.getElementById("triageAnalyst").value = alert.analyst || "";
  document.getElementById("triageActionStatus").value = alert.action_status || "NONE";
  document.getElementById("triageObservation").value = alert.observation || "";
  document.getElementById("triageAssessment").value = alert.assessment || "";

  updateContainmentUI(alert);
  if (typeof renderVisualEduPanel === "function") renderVisualEduPanel(alert);
  if (typeof renderDetailPracticeFeedback === "function") renderDetailPracticeFeedback(alert);
  if (typeof renderSuricataRulePanel === "function") renderSuricataRulePanel(alert);

  const pb = alert.playbook || {};
  document.getElementById("playbookTitle").textContent = pb.name ? `대응 플레이북: ${pb.name}` : "대응 플레이북 (CLI 안내용)";

  const evidenceEl = document.getElementById("playbookEvidenceNote");
  if (pb.preserve_evidence_first) {
    evidenceEl.textContent = `📌 증거 보존 우선: ${pb.preserve_evidence_first}`;
    evidenceEl.classList.remove("hidden");
  } else {
    evidenceEl.classList.add("hidden");
  }

  const pbContainer = document.getElementById("playbookContainer");
  const groups = extractPlaybookGroups(alert);

  renderAnalysisPanel(alert);

  if (groups.length === 0) {
    pbContainer.innerHTML = `<div class="bg-slate-950 border border-slate-800 rounded-lg p-3 text-slate-500">명령어 없음</div>`;
    return;
  }

  const copyList = [];
  pbContainer.innerHTML = groups.map(group => {
    const rows = [
      { label: "검증 (Verify)", cmd: group.verify, color: "text-sky-300" },
      { label: "차단 (Block)", cmd: group.block, color: "text-rose-300" },
      { label: "롤백 (Rollback)", cmd: group.rollback, color: "text-emerald-300" }
    ];

    const rowsHtml = rows.map(r => {
      const idx = copyList.length;
      copyList.push(r.cmd || "");
      return `
        <div class="bg-slate-950 border border-slate-800 rounded-lg p-2">
          <div class="flex items-center justify-between mb-1">
            <span class="font-semibold ${r.color}">${escapeHtml(r.label)}</span>
            <button data-copy-idx="${idx}" class="copy-btn px-2 py-0.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-[11px] transition">복사</button>
          </div>
          <code class="block font-mono text-[11px] text-slate-300 break-all">${escapeHtml(r.cmd || "명령어 없음")}</code>
        </div>
      `;
    }).join("");

    return `
      <div class="space-y-1.5 pt-1">
        <div class="text-[11px] font-bold text-slate-400">${escapeHtml(group.env)}</div>
        ${rowsHtml}
      </div>
    `;
  }).join("");

  pbContainer.querySelectorAll(".copy-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      const idx = Number(btn.getAttribute("data-copy-idx"));
      const textToCopy = copyList[idx] || "";
      if (!textToCopy) return;
      try {
        await navigator.clipboard.writeText(textToCopy);
        btn.textContent = "복사됨!";
        setTimeout(() => (btn.textContent = "복사"), 1200);
      } catch (_) {
        setStatus("클립보드 복사 권한이 차단되어 있습니다.", true);
      }
    });
  });
}
