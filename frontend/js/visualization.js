// ==========================================
// 시각화 분석 모듈 (visualization.js)
// - 공격 진행 타임라인(MITRE ATT&CK 전술 단계 스토리)
// - 공격 경로 토폴로지 SVG (Suricata 관찰자 및 C2 방향 미정 표시)
// - 실습망 네트워크 구성도 SVG (br-minisiem 172.28.0.0/24 · 클릭 필터)
// - OSI 7계층 공격 분포 뷰 및 시각화 카드 확대 모달
// ==========================================

function getTacticsLabel(category) {
  const cat = String(category || "").toLowerCase();
  if (cat === "portscan") return "정찰(Discovery)";
  if (cat === "bruteforce") return "인증 정보 탈취 시도(Credential Access)";
  if (cat === "sqli" || cat === "xss") return "최초 침투(Initial Access)";
  if (cat === "ssrf") return "최초 침투(Initial Access) (가안)";
  if (cat === "c2_beacon") return "장악 후 통신(Command and Control) (가안)";
  return "기타";
}

function renderStory(items, targetId = "storyContainer") {
  const emptyStateEl = document.getElementById("vizEmptyState");
  const vizContentEl = document.getElementById("vizContent");
  const storyContainer = document.getElementById(targetId);

  if (!items || items.length === 0) {
    if (targetId === "storyContainer") {
      if (emptyStateEl) emptyStateEl.classList.remove("hidden");
      if (vizContentEl) vizContentEl.classList.add("hidden");
    }
    if (storyContainer) storyContainer.textContent = "";
    return;
  }

  if (targetId === "storyContainer") {
    if (emptyStateEl) emptyStateEl.classList.add("hidden");
    if (vizContentEl) vizContentEl.classList.remove("hidden");
  }
  if (!storyContainer) return;

  const sorted = [...items].sort((a, b) => new Date(a.timestamp || 0) - new Date(b.timestamp || 0));
  const uniqueSrcs = new Set(sorted.map(a => a.src_ip || "unknown"));
  const isMultiSrc = uniqueSrcs.size >= 2;
  storyContainer.textContent = "";

  const createItemEl = (alert) => {
    const itemDiv = document.createElement("div");
    itemDiv.className = "flex items-start gap-2.5 p-2 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 transition cursor-pointer";
    itemDiv.addEventListener("click", () => {
      selectedAlertId = alert.id;
      renderAlertTable();
      renderDetailPanel(alert);
      renderCurrentViz();
    });

    const dot = document.createElement("span");
    dot.className = "w-2 h-2 rounded-full mt-1.5 flex-shrink-0";
    dot.style.backgroundColor = getSeverityHexColor(alert.severity);
    itemDiv.appendChild(dot);

    const body = document.createElement("div");
    body.className = "flex-1 min-w-0";

    const topRow = document.createElement("div");
    topRow.className = "flex items-center justify-between gap-1 mb-0.5";

    const tacticSpan = document.createElement("span");
    tacticSpan.className = "font-bold text-sky-400 truncate";
    tacticSpan.textContent = getTacticsLabel(alert.category);
    topRow.appendChild(tacticSpan);

    const timeSpan = document.createElement("span");
    timeSpan.className = "text-[10px] font-mono text-slate-500 whitespace-nowrap";
    timeSpan.textContent = String(alert.timestamp || "").slice(11, 19) || "-";
    topRow.appendChild(timeSpan);
    body.appendChild(topRow);

    const sigDiv = document.createElement("div");
    sigDiv.className = "text-slate-300 truncate";
    sigDiv.textContent = alert.signature || "-";
    body.appendChild(sigDiv);

    const metaRow = document.createElement("div");
    metaRow.className = "flex items-center gap-2 mt-1 text-[11px] text-slate-400 font-mono";

    const flowSpan = document.createElement("span");
    flowSpan.textContent = `${alert.src_ip || "-"} → ${alert.dest_ip || "-"}:${alert.dest_port ?? "-"}`;
    metaRow.appendChild(flowSpan);

    if (alert.is_confirmed_risk && alert.severity === "SEV1") {
      const successBadge = document.createElement("span");
      successBadge.className = "px-1.5 py-0.2 rounded text-[10px] bg-rose-500/20 text-rose-300 border border-rose-500/40 font-sans";
      successBadge.textContent = "성공 가능성 높음";
      metaRow.appendChild(successBadge);
    }

    body.appendChild(metaRow);
    itemDiv.appendChild(body);
    return itemDiv;
  };

  if (!isMultiSrc) {
    sorted.forEach(alert => storyContainer.appendChild(createItemEl(alert)));
  } else {
    const groups = {};
    sorted.forEach(alert => {
      const src = alert.src_ip || "unknown";
      if (!groups[src]) groups[src] = [];
      groups[src].push(alert);
    });
    Object.keys(groups).forEach(src => {
      const groupHeader = document.createElement("div");
      groupHeader.className = "pt-2 pb-1 text-[11px] font-bold text-amber-400 border-b border-slate-800 flex items-center justify-between";
      const headerTitle = document.createElement("span");
      headerTitle.textContent = `출발지 IP: ${src}`;
      const countSpan = document.createElement("span");
      countSpan.className = "text-slate-500 font-normal";
      countSpan.textContent = `${groups[src].length}건`;
      groupHeader.append(headerTitle, countSpan);
      storyContainer.appendChild(groupHeader);
      groups[src].forEach(alert => storyContainer.appendChild(createItemEl(alert)));
    });
  }
}

const renderOsilayers = renderStory;

function renderPath(items, selected, targetId = "pathSvgContainer") {
  const container = document.getElementById(targetId);
  if (!container) return;
  container.textContent = "";
  container.style.justifyContent = "flex-start";
  if (!items || items.length === 0) return;

  const markerPrefix = targetId === "pathSvgContainer" ? "arrow" : "arrow-exp";
  const linksMap = new Map();
  items.forEach(a => {
    const src = a.src_ip || "unknown";
    const dst = `${a.dest_ip || "unknown"}:${a.dest_port ?? "unknown"}`;
    const key = `${src} -> ${dst}`;
    if (!linksMap.has(key)) linksMap.set(key, { src, dst, c2Alerts: [], otherAlerts: [] });
    const bucket = linksMap.get(key);
    if (String(a.category || "").toLowerCase() === "c2_beacon") bucket.c2Alerts.push(a);
    else bucket.otherAlerts.push(a);
  });

  const getPathHighestSev = (alertList) => {
    const sevOrder = { SEV1: 1, SEV2: 2, SEV3: 3, SEV4: 4 };
    let highest = "SEV4", minRank = 4;
    alertList.forEach(a => {
      const rank = sevOrder[a.severity] || 4;
      if (rank < minRank) { minRank = rank; highest = a.severity; }
    });
    return highest;
  };

  const links = Array.from(linksMap.values());
  const uniqueSrcs = Array.from(new Set(links.map(l => l.src)));
  const uniqueDsts = Array.from(new Set(links.map(l => l.dst)));
  const maxNodes = Math.max(uniqueSrcs.length, uniqueDsts.length, 1);
  const svgHeight = Math.max(160, maxNodes * 65 + 40);
  const svgWidth = 460;

  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("width", "100%");
  svg.setAttribute("viewBox", `0 0 ${svgWidth} ${svgHeight}`);
  svg.setAttribute("class", "overflow-visible select-none text-xs");

  const defs = document.createElementNS(svgNS, "defs");
  ["SEV1", "SEV2", "SEV3", "SEV4"].forEach(sev => {
    const marker = document.createElementNS(svgNS, "marker");
    marker.setAttribute("id", `${markerPrefix}-${sev}`);
    marker.setAttribute("viewBox", "0 0 10 10");
    marker.setAttribute("refX", "9");
    marker.setAttribute("refY", "5");
    marker.setAttribute("markerWidth", "6");
    marker.setAttribute("markerHeight", "6");
    marker.setAttribute("orient", "auto-start-reverse");
    const path = document.createElementNS(svgNS, "path");
    path.setAttribute("d", "M 0 1 L 10 5 L 0 9 z");
    path.setAttribute("fill", getSeverityHexColor(sev));
    marker.appendChild(path);
    defs.appendChild(marker);
  });
  svg.appendChild(defs);

  const srcCoords = new Map(), dstCoords = new Map();
  uniqueSrcs.forEach((src, idx) => srcCoords.set(src, { x: 75, y: 20 + ((svgHeight - 40) / (uniqueSrcs.length + 1)) * (idx + 1) }));
  uniqueDsts.forEach((dst, idx) => dstCoords.set(dst, { x: 385, y: 20 + ((svgHeight - 40) / (uniqueDsts.length + 1)) * (idx + 1) }));

  const drawPathLink = (src, dst, alerts, isC2, yOffset) => {
    if (!alerts.length) return;
    const start = srcCoords.get(src), end = dstCoords.get(dst);
    if (!start || !end) return;

    const isCurrentSelected = selected && alerts.some(a => String(a.id) === String(selected.id));
    const highestSev = getPathHighestSev(alerts);
    const strokeColor = getSeverityHexColor(highestSev);
    const g = document.createElementNS(svgNS, "g");

    const line = document.createElementNS(svgNS, "line");
    line.setAttribute("x1", String(start.x));
    line.setAttribute("y1", String(start.y + yOffset));
    line.setAttribute("x2", String(end.x));
    line.setAttribute("y2", String(end.y + yOffset));
    line.setAttribute("stroke", strokeColor);
    line.setAttribute("stroke-width", String(isCurrentSelected ? 4 : 2));
    if (!isC2) line.setAttribute("marker-end", `url(#${markerPrefix}-${highestSev})`);
    else line.setAttribute("stroke-dasharray", "4 3");
    line.setAttribute("stroke-opacity", isCurrentSelected ? "1" : "0.75");
    g.appendChild(line);

    const midX = (start.x + end.x) / 2, midY = (start.y + end.y) / 2 + yOffset;
    const labelText = isC2 ? `${alerts.length}건 (방향 미정)` : `${alerts.length}건`;
    const textWidth = isC2 ? 84 : 32;

    const badgeBg = document.createElementNS(svgNS, "rect");
    badgeBg.setAttribute("x", String(midX - textWidth / 2));
    badgeBg.setAttribute("y", String(midY - 9));
    badgeBg.setAttribute("width", String(textWidth));
    badgeBg.setAttribute("height", "18");
    badgeBg.setAttribute("rx", "9");
    badgeBg.setAttribute("fill", "#0f172a");
    badgeBg.setAttribute("stroke", isCurrentSelected ? "#38bdf8" : strokeColor);
    badgeBg.setAttribute("stroke-width", isCurrentSelected ? "1.5" : "1");
    g.appendChild(badgeBg);

    const countSvgText = document.createElementNS(svgNS, "text");
    countSvgText.setAttribute("x", String(midX));
    countSvgText.setAttribute("y", String(midY + 4));
    countSvgText.setAttribute("text-anchor", "middle");
    countSvgText.setAttribute("fill", isCurrentSelected ? "#38bdf8" : strokeColor);
    countSvgText.setAttribute("font-size", "10");
    countSvgText.setAttribute("font-weight", "bold");
    countSvgText.textContent = labelText;
    g.appendChild(countSvgText);
    svg.appendChild(g);
  };

  links.forEach(bucket => {
    const hasBoth = bucket.c2Alerts.length > 0 && bucket.otherAlerts.length > 0;
    drawPathLink(bucket.src, bucket.dst, bucket.c2Alerts, true, hasBoth ? -8 : 0);
    drawPathLink(bucket.src, bucket.dst, bucket.otherAlerts, false, hasBoth ? 8 : 0);
  });

  const suricataX = svgWidth / 2, suricataY = svgHeight - 24;
  const suriGroup = document.createElementNS(svgNS, "g");
  const suriLine = document.createElementNS(svgNS, "line");
  suriLine.setAttribute("x1", String(suricataX));
  suriLine.setAttribute("y1", String(svgHeight / 2));
  suriLine.setAttribute("x2", String(suricataX));
  suriLine.setAttribute("y2", String(suricataY - 14));
  suriLine.setAttribute("stroke", "#64748b");
  suriLine.setAttribute("stroke-dasharray", "3 3");
  suriLine.setAttribute("stroke-width", "1.5");
  suriGroup.appendChild(suriLine);

  const suriRect = document.createElementNS(svgNS, "rect");
  suriRect.setAttribute("x", String(suricataX - 60));
  suriRect.setAttribute("y", String(suricataY - 14));
  suriRect.setAttribute("width", "120");
  suriRect.setAttribute("height", "24");
  suriRect.setAttribute("rx", "12");
  suriRect.setAttribute("fill", "#1e1b4b");
  suriRect.setAttribute("stroke", "#818cf8");
  suriRect.setAttribute("stroke-width", "1.5");
  suriGroup.appendChild(suriRect);

  const suriText = document.createElementNS(svgNS, "text");
  suriText.setAttribute("x", String(suricataX));
  suriText.setAttribute("y", String(suricataY + 2));
  suriText.setAttribute("text-anchor", "middle");
  suriText.setAttribute("fill", "#c7d2fe");
  suriText.setAttribute("font-size", "10");
  suriText.setAttribute("font-weight", "bold");
  suriText.textContent = "👁️ Suricata (관찰자)";
  suriGroup.appendChild(suriText);
  svg.appendChild(suriGroup);

  uniqueSrcs.forEach(src => {
    const coord = srcCoords.get(src);
    const isHighlight = selected && selected.src_ip === src;
    const g = document.createElementNS(svgNS, "g");
    const circle = document.createElementNS(svgNS, "circle");
    circle.setAttribute("cx", String(coord.x));
    circle.setAttribute("cy", String(coord.y));
    circle.setAttribute("r", "16");
    circle.setAttribute("fill", "#1e293b");
    circle.setAttribute("stroke", isHighlight ? "#f43f5e" : "#475569");
    circle.setAttribute("stroke-width", isHighlight ? "2.5" : "1.5");
    g.appendChild(circle);

    const iconText = document.createElementNS(svgNS, "text");
    iconText.setAttribute("x", String(coord.x));
    iconText.setAttribute("y", String(coord.y + 4));
    iconText.setAttribute("text-anchor", "middle");
    iconText.setAttribute("font-size", "12");
    iconText.textContent = "💻";
    g.appendChild(iconText);

    const label = document.createElementNS(svgNS, "text");
    label.setAttribute("x", String(coord.x));
    label.setAttribute("y", String(coord.y + 28));
    label.setAttribute("text-anchor", "middle");
    label.setAttribute("fill", isHighlight ? "#f43f5e" : "#cbd5e1");
    label.setAttribute("font-size", "10");
    label.setAttribute("font-family", "monospace");
    label.setAttribute("font-weight", isHighlight ? "bold" : "normal");
    label.textContent = src;
    g.appendChild(label);
    svg.appendChild(g);
  });

  uniqueDsts.forEach(dst => {
    const coord = dstCoords.get(dst);
    const isHighlight = selected && `${selected.dest_ip || "unknown"}:${selected.dest_port ?? "unknown"}` === dst;
    const g = document.createElementNS(svgNS, "g");
    const circle = document.createElementNS(svgNS, "circle");
    circle.setAttribute("cx", String(coord.x));
    circle.setAttribute("cy", String(coord.y));
    circle.setAttribute("r", "16");
    circle.setAttribute("fill", "#1e293b");
    circle.setAttribute("stroke", isHighlight ? "#10b981" : "#475569");
    circle.setAttribute("stroke-width", isHighlight ? "2.5" : "1.5");
    g.appendChild(circle);

    const iconText = document.createElementNS(svgNS, "text");
    iconText.setAttribute("x", String(coord.x));
    iconText.setAttribute("y", String(coord.y + 4));
    iconText.setAttribute("text-anchor", "middle");
    iconText.setAttribute("font-size", "12");
    iconText.textContent = "🎯";
    g.appendChild(iconText);

    const label = document.createElementNS(svgNS, "text");
    label.setAttribute("x", String(coord.x));
    label.setAttribute("y", String(coord.y + 28));
    label.setAttribute("text-anchor", "middle");
    label.setAttribute("fill", isHighlight ? "#10b981" : "#cbd5e1");
    label.setAttribute("font-size", "10");
    label.setAttribute("font-family", "monospace");
    label.setAttribute("font-weight", isHighlight ? "bold" : "normal");
    label.textContent = dst;
    g.appendChild(label);
    svg.appendChild(g);
  });

  container.appendChild(svg);
}

// ---- 네트워크 구성도 (토폴로지) SVG 렌더링 ----
function getKnownHostName(ip) {
  if (ip === "172.28.0.100") return "attacker";
  if (ip === "172.28.0.10") return "victim-web";
  if (ip === "172.28.0.11") return "victim-pc";
  return null;
}

function applyTopologyFilter(filter) {
  topologyFilter = filter;
  const modal = document.getElementById("vizExpandModal");
  if (modal && !modal.classList.contains("hidden")) modal.classList.add("hidden");
  renderAlertTable();
  renderCurrentViz();
  document.getElementById("alertTableBody")?.closest("section")?.scrollIntoView({ behavior: "smooth", block: "center" });
}

function renderTopology(items, selected, targetId = "topologySvgContainer") {
  const container = document.getElementById(targetId);
  if (!container) return;
  container.textContent = "";
  if (!items || items.length === 0) return;

  const markerPrefix = targetId === "topologySvgContainer" ? "topo-arrow" : "topo-arrow-exp";
  const svgNS = "http://www.w3.org/2000/svg";
  const hostWidth = 146, hostHeight = 54;
  const sourceIps = Array.from(new Set(items.map(alert => alert.src_ip).filter(ip => ip && ip !== "unknown")));
  const destinationIps = Array.from(new Set(items.map(alert => alert.dest_ip).filter(ip => ip && ip !== "unknown")));
  const pairAttackMap = new Map();
  items.forEach(alert => {
    if (!alert.src_ip || !alert.dest_ip) return;
    const key = `${alert.src_ip}->${alert.dest_ip}`;
    if (!pairAttackMap.has(key)) pairAttackMap.set(key, { src: alert.src_ip, dst: alert.dest_ip, c2Alerts: [], otherAlerts: [] });
    const bucket = pairAttackMap.get(key);
    if (String(alert.category || "").toLowerCase() === "c2_beacon") bucket.c2Alerts.push(alert);
    else bucket.otherAlerts.push(alert);
  });
  const flowLinks = [];
  pairAttackMap.forEach(bucket => {
    if (bucket.otherAlerts.length) flowLinks.push({ src: bucket.src, dst: bucket.dst, alerts: bucket.otherAlerts, isC2: false });
    if (bucket.c2Alerts.length) flowLinks.push({ src: bucket.src, dst: bucket.dst, alerts: bucket.c2Alerts, isC2: true });
  });

  const topRouteStartY = 220;
  const routeLaneGap = 40;
  const topRouteEndY = topRouteStartY + Math.max(0, flowLinks.length - 1) * routeLaneGap;
  const rowCount = Math.max(sourceIps.length, destinationIps.length);
  const hostTop = Math.max(130, topRouteStartY - 40);
  const hostBottom = Math.max(topRouteEndY, hostTop + Math.max(0, rowCount - 1) * 64);
  const svgWidth = 760;
  const svgHeight = Math.max(440, rowCount * 72 + 210, topRouteEndY + 80, hostBottom + hostHeight / 2 + 60);
  const networkBoundaryBottom = Math.max(180, topRouteEndY + 8);
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("width", "100%");
  svg.setAttribute("viewBox", `0 0 ${svgWidth} ${svgHeight}`);
  svg.setAttribute("class", "overflow-visible select-none text-xs");
  svg.style.minWidth = "min(760px, 100%)";

  const defs = document.createElementNS(svgNS, "defs");
  ["SEV1", "SEV2", "SEV3", "SEV4"].forEach(severity => {
    const marker = document.createElementNS(svgNS, "marker");
    marker.setAttribute("id", `${markerPrefix}-${severity}`);
    marker.setAttribute("viewBox", "0 0 10 10");
    marker.setAttribute("refX", "9");
    marker.setAttribute("refY", "5");
    marker.setAttribute("markerWidth", "6");
    marker.setAttribute("markerHeight", "6");
    marker.setAttribute("orient", "auto");
    const path = document.createElementNS(svgNS, "path");
    path.setAttribute("d", "M 0 1 L 10 5 L 0 9 z");
    path.setAttribute("fill", getSeverityHexColor(severity));
    marker.appendChild(path);
    defs.appendChild(marker);
  });
  svg.appendChild(defs);

  const boundary = document.createElementNS(svgNS, "rect");
  boundary.setAttribute("x", "235");
  boundary.setAttribute("y", "18");
  boundary.setAttribute("width", "290");
  boundary.setAttribute("height", String(networkBoundaryBottom - 18));
  boundary.setAttribute("rx", "10");
  boundary.setAttribute("fill", "#0b1220");
  boundary.setAttribute("fill-opacity", "0.55");
  boundary.setAttribute("stroke", "#38bdf8");
  boundary.setAttribute("stroke-dasharray", "7 5");
  boundary.setAttribute("stroke-width", "1.5");
  svg.appendChild(boundary);

  const networkLabel = document.createElementNS(svgNS, "text");
  networkLabel.setAttribute("x", "252");
  networkLabel.setAttribute("y", "39");
  networkLabel.setAttribute("fill", "#7dd3fc");
  networkLabel.setAttribute("font-size", "12");
  networkLabel.setAttribute("font-weight", "bold");
  networkLabel.textContent = "실습망 · 172.28.0.0/24";
  svg.appendChild(networkLabel);

  const sourceX = 92, destinationX = 668, bridgeX = 380, observerX = 380;
  const observerY = 76;
  const bridgeY = observerY + 69;
  const getRowY = (index, count) => count <= 1
    ? Math.round((hostTop + hostBottom) / 2)
    : Math.round(hostTop + index * (hostBottom - hostTop) / (count - 1));
  const sourceCoords = new Map(sourceIps.map((ip, index) => [ip, { x: sourceX, y: getRowY(index, sourceIps.length) }]));
  const destinationCoords = new Map(destinationIps.map((ip, index) => [ip, { x: destinationX, y: getRowY(index, destinationIps.length) }]));

  const addLine = (x1, y1, x2, y2, stroke, width, dash) => {
    const line = document.createElementNS(svgNS, "line");
    line.setAttribute("x1", String(x1));
    line.setAttribute("y1", String(y1));
    line.setAttribute("x2", String(x2));
    line.setAttribute("y2", String(y2));
    line.setAttribute("stroke", stroke);
    line.setAttribute("stroke-width", String(width));
    if (dash) line.setAttribute("stroke-dasharray", dash);
    svg.appendChild(line);
  };

  const bridgeLeft = bridgeX - 70, bridgeRight = bridgeX + 70;
  sourceCoords.forEach(coord => addLine(sourceX + hostWidth / 2, coord.y, bridgeLeft, bridgeY, "#475569", 1.5, "3 5"));
  destinationCoords.forEach(coord => addLine(bridgeRight, bridgeY, destinationX - hostWidth / 2, coord.y, "#475569", 1.5, "3 5"));
  addLine(bridgeX, bridgeY + 28, observerX, observerY - 26, "#818cf8", 1.5, "3 4");

  const getHighestSeverity = alertList => {
    const order = { SEV1: 1, SEV2: 2, SEV3: 3, SEV4: 4 };
    return alertList.reduce((highest, alert) =>
      (order[alert.severity] || 4) < (order[highest] || 4) ? alert.severity : highest, "SEV4");
  };

  const makeClickable = (element, label, onClick) => {
    element.setAttribute("role", "button");
    element.setAttribute("tabindex", "0");
    element.setAttribute("aria-label", label);
    element.style.cursor = "pointer";
    element.addEventListener("click", onClick);
    element.addEventListener("keydown", event => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        onClick();
      }
    });
  };

  flowLinks.forEach((link, index) => {
    const start = sourceCoords.get(link.src), end = destinationCoords.get(link.dst);
    if (!start || !end) return;
    const routeY = topRouteStartY + index * routeLaneGap;
    const highestSeverity = getHighestSeverity(link.alerts);
    const stroke = getSeverityHexColor(highestSeverity);
    const path = document.createElementNS(svgNS, "path");
    path.setAttribute("d", `M ${start.x + hostWidth / 2} ${start.y} C ${start.x + hostWidth / 2 + 20} ${start.y}, 205 ${routeY}, 235 ${routeY} L 525 ${routeY} C 555 ${routeY}, ${end.x - hostWidth / 2 - 20} ${end.y}, ${end.x - hostWidth / 2} ${end.y}`);
    path.setAttribute("fill", "none");
    path.setAttribute("stroke", stroke);
    path.setAttribute("stroke-width", String(Math.min(4, 2 + Math.log10(link.alerts.length + 1))));
    if (link.isC2) {
      path.setAttribute("class", "c2-blink-line");
    } else {
      path.setAttribute("class", "flow-line");
      path.setAttribute("marker-end", `url(#${markerPrefix}-${highestSeverity})`);
    }
    svg.appendChild(path);

    const labelX = (235 + 525) / 2;
    const labelY = routeY - 15;
    const labelText = link.isC2 ? `${link.alerts.length}건 · C2 미정` : `${link.alerts.length}건`;
    const badgeWidth = Math.max(54, labelText.length * 7 + 18);
    const isHighlighted = topologyFilter?.type === "flow"
      && topologyFilter.src === link.src
      && topologyFilter.dst === link.dst
      && link.alerts.some(alert => topologyFilter.categories.includes(String(alert.category || "").toLowerCase()));
    const badge = document.createElementNS(svgNS, "g");
    const badgeRect = document.createElementNS(svgNS, "rect");
    badgeRect.setAttribute("x", String(labelX - badgeWidth / 2));
    badgeRect.setAttribute("y", String(labelY - 11));
    badgeRect.setAttribute("width", String(badgeWidth));
    badgeRect.setAttribute("height", "22");
    badgeRect.setAttribute("rx", "11");
    badgeRect.setAttribute("fill", "#090d16");
    badgeRect.setAttribute("stroke", isHighlighted ? "#38bdf8" : stroke);
    badgeRect.setAttribute("stroke-width", isHighlighted ? "2" : "1.2");
    badge.appendChild(badgeRect);

    const badgeText = document.createElementNS(svgNS, "text");
    badgeText.setAttribute("x", String(labelX));
    badgeText.setAttribute("y", String(labelY + 4));
    badgeText.setAttribute("text-anchor", "middle");
    badgeText.setAttribute("fill", isHighlighted ? "#38bdf8" : stroke);
    badgeText.setAttribute("font-size", link.alerts.length >= 50 ? "12" : link.alerts.length >= 10 ? "11" : "10");
    badgeText.setAttribute("font-weight", "bold");
    badgeText.textContent = labelText;
    badge.appendChild(badgeText);
    const title = document.createElementNS(svgNS, "title");
    title.textContent = link.isC2
      ? `${link.alerts.length}건 · C2 방향 미정 · 클릭하여 경보 필터링`
      : `${link.alerts.length}건 · 클릭하여 경보 필터링`;
    badge.appendChild(title);
    makeClickable(
      badge,
      `${link.alerts.length}건 ${link.src}에서 ${link.dst}로${link.isC2 ? " (C2 방향 미정)" : ""} · 관련 경보 필터링`,
      () => applyTopologyFilter({
        type: "flow",
        src: link.src,
        dst: link.dst,
        categories: Array.from(new Set(link.alerts.map(alert => String(alert.category || "").toLowerCase())))
      })
    );
    svg.appendChild(badge);
  });

  const addHostNode = (ip, coord, role) => {
    const isSource = role === "source";
    const hostName = getKnownHostName(ip);
    const isHighlighted = topologyFilter?.type === "host" && topologyFilter.ip === ip
      || selected && (selected.src_ip === ip || selected.dest_ip === ip);
    const group = document.createElementNS(svgNS, "g");
    const rect = document.createElementNS(svgNS, "rect");
    rect.setAttribute("x", String(coord.x - hostWidth / 2));
    rect.setAttribute("y", String(coord.y - hostHeight / 2));
    rect.setAttribute("width", String(hostWidth));
    rect.setAttribute("height", String(hostHeight));
    rect.setAttribute("rx", "8");
    rect.setAttribute("fill", isHighlighted ? "#172554" : "#0f172a");
    rect.setAttribute("stroke", isHighlighted ? "#38bdf8" : "#475569");
    rect.setAttribute("stroke-width", isHighlighted ? "2.5" : "1.4");
    group.appendChild(rect);

    const name = document.createElementNS(svgNS, "text");
    name.setAttribute("x", String(coord.x));
    name.setAttribute("y", String(coord.y - 5));
    name.setAttribute("text-anchor", "middle");
    name.setAttribute("fill", isHighlighted ? "#e0f2fe" : "#f1f5f9");
    name.setAttribute("font-size", "11");
    name.setAttribute("font-weight", "bold");
    name.textContent = hostName || (isSource ? "발신 호스트" : "목적지 호스트");
    group.appendChild(name);

    const address = document.createElementNS(svgNS, "text");
    address.setAttribute("x", String(coord.x));
    address.setAttribute("y", String(coord.y + 13));
    address.setAttribute("text-anchor", "middle");
    address.setAttribute("fill", "#94a3b8");
    address.setAttribute("font-size", "10");
    address.setAttribute("font-family", "monospace");
    address.textContent = ip;
    group.appendChild(address);

    makeClickable(group, `${hostName || ip} ${ip} 관련 경보 필터링`, () => applyTopologyFilter({ type: "host", ip }));
    svg.appendChild(group);
  };

  sourceCoords.forEach((coord, ip) => addHostNode(ip, coord, "source"));
  destinationCoords.forEach((coord, ip) => addHostNode(ip, coord, "destination"));

  const addNetworkNode = (x, y, width, height, titleText, subtitle, stroke, fill) => {
    const group = document.createElementNS(svgNS, "g");
    const rect = document.createElementNS(svgNS, "rect");
    rect.setAttribute("x", String(x - width / 2));
    rect.setAttribute("y", String(y - height / 2));
    rect.setAttribute("width", String(width));
    rect.setAttribute("height", String(height));
    rect.setAttribute("rx", "8");
    rect.setAttribute("fill", fill);
    rect.setAttribute("stroke", stroke);
    rect.setAttribute("stroke-width", "1.8");
    group.appendChild(rect);

    const title = document.createElementNS(svgNS, "text");
    title.setAttribute("x", String(x));
    title.setAttribute("y", String(y - 3));
    title.setAttribute("text-anchor", "middle");
    title.setAttribute("fill", stroke);
    title.setAttribute("font-size", "11");
    title.setAttribute("font-weight", "bold");
    title.textContent = titleText;
    group.appendChild(title);

    const detail = document.createElementNS(svgNS, "text");
    detail.setAttribute("x", String(x));
    detail.setAttribute("y", String(y + 13));
    detail.setAttribute("text-anchor", "middle");
    detail.setAttribute("fill", "#94a3b8");
    detail.setAttribute("font-size", "9");
    detail.textContent = subtitle;
    group.appendChild(detail);
    svg.appendChild(group);
  };

  addNetworkNode(bridgeX, bridgeY, 148, 54, "br-minisiem (스위치)", "트래픽 연결 구조", "#38bdf8", "#0f172a");
  addNetworkNode(observerX, observerY, 170, 48, "Suricata (관찰자)", "미러링 · 탐지 센서", "#a5b4fc", "#1e1b4b");
  container.appendChild(svg);
}

// ---- OSI 7계층 공격 분포 뷰 렌더링 ----
function renderOsiLayers(items, selected, targetId = "osiLayersContainer") {
  const container = document.getElementById(targetId);
  if (!container) return;
  container.textContent = "";
  if (!items || items.length === 0) return;

  const layers = [
    { id: "L7", num: 7, name: "응용 (Application)", desc: "웹·이메일·API 등 사용자가 직접 접하는 서비스 계층", cats: new Set(), alerts: [] },
    { id: "L6", num: 6, name: "표현 (Presentation)", desc: "데이터 인코딩·암호화 및 포맷 변환 계층", cats: new Set(), alerts: [] },
    { id: "L5", num: 5, name: "세션 (Session)", desc: "통신 장치 간의 연결 세션 수립·관리 계층", cats: new Set(), alerts: [] },
    { id: "L4", num: 4, name: "전송 (Transport)", desc: "포트(Port) 번호 및 TCP/UDP 신뢰성 연결 계층", cats: new Set(), alerts: [] },
    { id: "L3", num: 3, name: "네트워크 (Network)", desc: "IP 주소 기반 최적의 패킷 라우팅 경로 제어 계층", cats: new Set(), alerts: [] },
    { id: "L2", num: 2, name: "데이터링크 (Data Link)", desc: "MAC 주소 기반 브리지 및 프레임 전송 계층", cats: new Set(), alerts: [] },
    { id: "L1", num: 1, name: "물리 (Physical)", desc: "전기 신호 및 네트워크 케이블 하드웨어 계층", cats: new Set(), alerts: [] }
  ];

  const unclassified = { id: "UNCLASSIFIED", name: "미분류 계층", desc: "분석되지 않았거나 정의되지 않은 공격 카테고리", cats: new Set(), alerts: [] };

  items.forEach(alert => {
    const cat = String(alert.category || "").toLowerCase();
    let matched = false;
    if (cat === "sqli" || cat === "xss" || cat === "ssrf") {
      layers[0].alerts.push(alert); layers[0].cats.add(cat.toUpperCase()); matched = true;
    } else if (cat === "portscan" || cat === "c2_beacon") {
      layers[3].alerts.push(alert); layers[3].cats.add(cat.toUpperCase());
      layers[4].alerts.push(alert); layers[4].cats.add(cat.toUpperCase()); matched = true;
    } else if (cat === "bruteforce") {
      layers[0].alerts.push(alert); layers[0].cats.add("BRUTEFORCE(SSH)");
      layers[3].alerts.push(alert); layers[3].cats.add("BRUTEFORCE(L4탐지)"); matched = true;
    }
    if (!matched) {
      unclassified.alerts.push(alert); unclassified.cats.add(cat ? cat.toUpperCase() : "UNKNOWN");
    }
  });

  const allBuckets = unclassified.alerts.length > 0 ? [...layers, unclassified] : [...layers];
  const getHighestSev = (alertList) => {
    const sevOrder = { SEV1: 1, SEV2: 2, SEV3: 3, SEV4: 4 };
    let highest = "SEV4", minRank = 4;
    alertList.forEach(a => {
      const rank = sevOrder[a.severity] || 4;
      if (rank < minRank) { minRank = rank; highest = a.severity; }
    });
    return highest;
  };

  allBuckets.forEach(layer => {
    const hasAttack = layer.alerts.length > 0;
    const highestSev = hasAttack ? getHighestSev(layer.alerts) : null;
    const isSelectedLayer = selected && layer.alerts.some(a => String(a.id) === String(selected.id));

    const card = document.createElement("div");
    let baseClass = "p-3 rounded-lg border transition space-y-2 ";
    if (isSelectedLayer) baseClass += "border-sky-400 bg-slate-900/90 ring-1 ring-sky-400/50 shadow-md shadow-sky-950 ";
    else if (hasAttack) baseClass += "border-slate-700 bg-slate-900/60 ";
    else baseClass += "border-slate-800/60 bg-slate-950/40 opacity-70 ";
    if (hasAttack) baseClass += "layer-pulse ";
    card.className = baseClass;

    const header = document.createElement("div");
    header.className = "flex flex-wrap items-center justify-between gap-1";
    const titleDiv = document.createElement("div");
    titleDiv.className = "flex items-center gap-2";

    const badge = document.createElement("span");
    badge.className = "px-2 py-0.5 rounded text-[11px] font-bold font-mono";
    if (hasAttack) {
      badge.style.backgroundColor = getSeverityHexColor(highestSev) + "33";
      badge.style.color = getSeverityHexColor(highestSev);
      badge.style.border = `1px solid ${getSeverityHexColor(highestSev)}66`;
    } else {
      badge.className += " bg-slate-800 text-slate-400 border border-slate-700";
    }
    badge.textContent = layer.id;
    titleDiv.appendChild(badge);

    const nameSpan = document.createElement("span");
    nameSpan.className = isSelectedLayer ? "font-bold text-white" : "font-semibold text-slate-200";
    nameSpan.textContent = layer.name;
    titleDiv.appendChild(nameSpan);
    header.appendChild(titleDiv);

    const countBadge = document.createElement("span");
    countBadge.className = "text-[11px] font-bold";
    if (hasAttack) {
      countBadge.style.color = getSeverityHexColor(highestSev);
      countBadge.textContent = `${layer.alerts.length}건 탐지 (${highestSev})`;
    } else {
      countBadge.className += " text-slate-500 font-normal";
      countBadge.textContent = "탐지 없음";
    }
    header.appendChild(countBadge);
    card.appendChild(header);

    const descDiv = document.createElement("div");
    descDiv.className = "text-[11px] text-slate-400 leading-relaxed";
    descDiv.textContent = layer.desc;
    card.appendChild(descDiv);

    if (hasAttack) {
      const chipsDiv = document.createElement("div");
      chipsDiv.className = "flex flex-wrap gap-1.5 pt-1 border-t border-slate-800/80";
      layer.cats.forEach(catName => {
        const chip = document.createElement("span");
        chip.className = "px-2 py-0.5 rounded text-[10px] font-semibold bg-slate-800 text-slate-300 border border-slate-700";
        chip.textContent = catName;
        chipsDiv.appendChild(chip);
      });
      card.appendChild(chipsDiv);
    }
    container.appendChild(card);
  });
}

function renderCurrentViz() {
  const currentSelected = alertsData.find(a => String(a.id) === String(selectedAlertId));
  const emptyStateEl = document.getElementById("vizEmptyState");
  const vizContentEl = document.getElementById("vizContent");

  if (!alertsData || alertsData.length === 0) {
    if (emptyStateEl) emptyStateEl.classList.remove("hidden");
    if (vizContentEl) vizContentEl.classList.add("hidden");
    return;
  }

  if (emptyStateEl) emptyStateEl.classList.add("hidden");
  if (vizContentEl) vizContentEl.classList.remove("hidden");

  if (currentVizTab === "flow") {
    renderStory(alertsData);
    renderPath(alertsData, currentSelected);
  } else if (currentVizTab === "topology") {
    renderTopology(alertsData, currentSelected);
  } else if (currentVizTab === "osi") {
    renderOsiLayers(alertsData, currentSelected);
  }
}

function switchVizTab(tab) {
  currentVizTab = tab;
  const flowBtn = document.getElementById("tabBtnFlow");
  const topoBtn = document.getElementById("tabBtnTopology");
  const osiBtn = document.getElementById("tabBtnOsi");
  const activeClass = "px-2.5 py-1 rounded-md font-semibold transition bg-indigo-600 text-white";
  const inactiveClass = "px-2.5 py-1 rounded-md font-semibold transition text-slate-400 hover:text-slate-200";

  if (flowBtn) { flowBtn.className = tab === "flow" ? activeClass : inactiveClass; flowBtn.setAttribute("aria-selected", String(tab === "flow")); }
  if (topoBtn) { topoBtn.className = tab === "topology" ? activeClass : inactiveClass; topoBtn.setAttribute("aria-selected", String(tab === "topology")); }
  if (osiBtn) { osiBtn.className = tab === "osi" ? activeClass : inactiveClass; osiBtn.setAttribute("aria-selected", String(tab === "osi")); }

  document.getElementById("vizViewFlow")?.classList.toggle("hidden", tab !== "flow");
  document.getElementById("vizViewTopology")?.classList.toggle("hidden", tab !== "topology");
  document.getElementById("vizViewOsi")?.classList.toggle("hidden", tab !== "osi");
  renderCurrentViz();
}

function openExpandedVizCard(mode) {
  const modal = document.getElementById("vizExpandModal");
  const titleEl = document.getElementById("vizExpandTitle");
  const bodyEl = document.getElementById("vizExpandBody");
  if (!modal || !bodyEl) return;

  const currentSelected = alertsData.find(a => String(a.id) === String(selectedAlertId));
  bodyEl.textContent = "";

  if (!alertsData || alertsData.length === 0) {
    bodyEl.textContent = "표시할 공격 데이터가 없습니다.";
    modal.classList.remove("hidden");
    return;
  }

  if (mode === "path") {
    if (titleEl) titleEl.textContent = "⛶ 공격 경로 토폴로지 (확대 분석)";
    const wrap = document.createElement("div");
    wrap.id = "expandedPathOnlyContainer";
    wrap.className = "w-full py-2";
    bodyEl.appendChild(wrap);
    renderPath(alertsData, currentSelected, "expandedPathOnlyContainer");
  } else if (mode === "story") {
    if (titleEl) titleEl.textContent = "⛶ 공격 진행 타임라인 (MITRE ATT&CK 전술 단계 · 확대 분석)";
    const wrap = document.createElement("div");
    wrap.id = "expandedStoryOnlyContainer";
    wrap.className = "space-y-2.5";
    bodyEl.appendChild(wrap);
    renderStory(alertsData, "expandedStoryOnlyContainer");
  } else if (mode === "topology") {
    if (titleEl) titleEl.textContent = "⛶ 실습망 네트워크 구성도 (br-minisiem 172.28.0.0/24 · 확대 분석)";
    const wrap = document.createElement("div");
    wrap.id = "expandedTopoOnlyContainer";
    wrap.className = "w-full py-2";
    bodyEl.appendChild(wrap);
    renderTopology(alertsData, currentSelected, "expandedTopoOnlyContainer");
  } else if (mode === "osi") {
    if (titleEl) titleEl.textContent = "⛶ OSI 7계층 공격 분포 (확대 분석)";
    const wrap = document.createElement("div");
    wrap.id = "expandedOsiOnlyContainer";
    wrap.className = "space-y-2.5";
    bodyEl.appendChild(wrap);
    renderOsiLayers(alertsData, currentSelected, "expandedOsiOnlyContainer");
  }

  modal.classList.remove("hidden");
}

function initVisualizationHandlers() {
  document.getElementById("tabBtnFlow").addEventListener("click", () => switchVizTab("flow"));
  document.getElementById("tabBtnTopology").addEventListener("click", () => switchVizTab("topology"));
  document.getElementById("tabBtnOsi").addEventListener("click", () => switchVizTab("osi"));
  document.getElementById("btnExpandPath")?.addEventListener("click", () => openExpandedVizCard("path"));
  document.getElementById("btnExpandStory")?.addEventListener("click", () => openExpandedVizCard("story"));
  document.getElementById("btnExpandTopology")?.addEventListener("click", () => openExpandedVizCard("topology"));
  document.getElementById("btnExpandOsi")?.addEventListener("click", () => openExpandedVizCard("osi"));
  document.getElementById("btnCloseVizExpandModal")?.addEventListener("click", () => {
    document.getElementById("vizExpandModal")?.classList.add("hidden");
  });
}
