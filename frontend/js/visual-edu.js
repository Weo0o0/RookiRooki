// ==========================================
// 시각적 교육 인터랙션 모듈 (visual-edu.js)
// 1. [1순위-A] 3초 패킷 공격 재현 애니메이션 (SVG + 1줄 한글 자막)
// 2. [1순위-B] '정상 vs 공격' 형광펜 X-Ray 비교 & 마스킹 전/후 체험 스위치
// 3. [2순위]   '오탐(FP) vs 미탐(FN)' 임계치(Threshold) 체험 슬라이더
// ==========================================

let visualEduAnimTimers = [];
let visualEduCurrentAlert = null;

// ---- 1. 카테고리별 교육 메타데이터 (6종 + 기본값) ----
const VISUAL_EDU_CATEGORY_META = {
  sqli: {
    packetLabel: "SQLi",
    packetColor: "#f43f5e",
    isWeb: true,
    baseSeverity: "SEV3",
    defaultThreshold: 4,
    thresholdRuleLabel: "웹 패턴(PCRE) 룰 · 임계치 체험 기본 4회",
    normalRequest: "GET /api/user?id=42",
    normalDesc: "숫자 ID 하나만 전달해 본인 정보 1건만 안전하게 조회하는 정상 요청입니다.",
    fallbackAttack: "/api/user?id=1' OR 1=1 --",
    dangerPatterns: [
      /(?:'|%27|"|%22)[\s+]*(?:or|and|\|\|)[\s+]*(?:(?:'|%27|"|%22)?[\w]+(?:'|%27|"|%22)?(?:[\s+]*(?:=|%3d)[\s+]*(?:'|%27|"|%22)?[\w]+(?:'|%27|"|%22)?)?)(?:[\s+]*(?:--|%2d%2d|#|\/\*))?/gi,
      /(?:'|%27|"|%22)[\s+]*(?:--|%2d%2d|#|\/\*)/gi,
      /union(?:[\s+]|\/\*.*?\*\/)+(?:all(?:[\s+]|\/\*.*?\*\/)+)?select\b/gi
    ],
    whyDangerous: "따옴표(')와 OR/UNION 구문을 끼워 넣어 DB가 조건을 '항상 참(True)'으로 착각하게 만들어 비밀번호 없이 로그인하거나 전체 회원 정보를 빼낼 수 있습니다."
  },
  xss: {
    packetLabel: "XSS",
    packetColor: "#f59e0b",
    isWeb: true,
    baseSeverity: "SEV3",
    defaultThreshold: 4,
    thresholdRuleLabel: "웹 패턴(PCRE) 룰 · 임계치 체험 기본 4회",
    normalRequest: "GET /search?q=보안관제+입문",
    normalDesc: "일반 텍스트 검색어만 전달해 화면에 글자 그대로 출력되는 정상 요청입니다.",
    fallbackAttack: "/search?q=<script>alert('XSS_TEST')</script>",
    dangerPatterns: [
      /(?:<|%3c)[\s\/]*(?:script|iframe|svg|img|body|object|embed)\b[^&]*(?:>|%3e)?/gi,
      /\bon[a-z]{3,20}[\s+]*=[^&\s]*/gi,
      /javascript[\s+]*:[^&\s]*/gi
    ],
    whyDangerous: "URL·검색창에 <script> 태그나 이벤트 코드를 몰래 심어 피해자의 브라우저에서 악성 자바스크립트를 실행시키고 세션 쿠키를 탈취할 수 있습니다."
  },
  ssrf: {
    packetLabel: "SSRF",
    packetColor: "#ec4899",
    isWeb: true,
    baseSeverity: "SEV3",
    defaultThreshold: 4,
    thresholdRuleLabel: "웹 패턴(PCRE) 룰 · 임계치 체험 기본 4회",
    normalRequest: "GET /fetch?url=https://example.com/news.rss",
    normalDesc: "외부 공개 웹사이트 주소만 불러오는 정상적인 URL 미리보기 요청입니다.",
    fallbackAttack: "/fetch?url=http://127.0.0.1/admin",
    dangerPatterns: [
      /(?:https?|file|gopher)(?::|%3a)(?:\/|%2f){2}(?:[^\/@?#&\s]*@)?(?:172\.28\.|127\.|localhost|10\.|192\.168\.|169\.254\.)[^&\s]*/gi,
      /\/fetch\?/gi
    ],
    whyDangerous: "외부에서 직접 접근할 수 없는 내부망 주소(127.0.0.1, 172.28.x.x 등)를 웹 서버가 대신 조회하게 속여 내부 관리자 페이지나 민감 정보를 빼냅니다."
  },
  bruteforce: {
    packetLabel: "SSH",
    packetColor: "#38bdf8",
    isWeb: false,
    baseSeverity: "SEV2",
    defaultThreshold: 4,
    thresholdRuleLabel: "SSH 브루트포스 룰 기본값: 4회 / 60초 (SID 1000003)",
    normalRequest: "TCP SYN 1회 → 172.28.0.11:22 (정상 관리자 SSH 1회 로그인)",
    normalDesc: "관리자가 정상 비밀번호로 SSH(22번 포트)에 1회만 연결하는 일상 트래픽입니다.",
    fallbackAttack: "TCP SYN ×4회 이상 / 60초 → 172.28.0.11:22 (반복 로그인 시도)",
    dangerPatterns: [
      /SYN\s*×?\d+회\s*이상\s*\/\s*\d+초/gi,
      /:\d{2,5}/g
    ],
    whyDangerous: "사람이 직접 입력하기 어려운 속도로 60초 안에 여러 번 SSH 접속을 반복해 비밀번호를 무차별 대입(찍기)하여 서버 원격 제어권을 노립니다."
  },
  portscan: {
    packetLabel: "포트스캔",
    packetColor: "#a855f7",
    isWeb: false,
    baseSeverity: "SEV3",
    defaultThreshold: 20,
    thresholdRuleLabel: "포트스캔 룰 기본값: 20회 / 10초 (SID 1000004)",
    normalRequest: "TCP SYN 1회 → 172.28.0.10:80 (정상 웹 서비스 포트만 접속)",
    normalDesc: "허가된 웹(80)·SSH(22) 서비스 포트에만 단발로 연결하는 정상 트래픽입니다.",
    fallbackAttack: "TCP SYN ×20회 이상 / 10초 → 172.28.0.11:445 등 비서비스 포트 다수 탐색 (![22,80])",
    dangerPatterns: [
      /SYN\s*×?\d+회\s*이상\s*\/\s*\d+초/gi,
      /비서비스 포트 다수 탐색 \(!\[22,80\]\)/gi
    ],
    whyDangerous: "집 문과 창문을 하나씩 두드려 보듯 10초 안에 20개 이상의 포트를 빠르게 찔러, 열려 있는 취약한 침입 통로를 사전에 정찰하는 행위입니다."
  },
  c2_beacon: {
    packetLabel: "C2",
    packetColor: "#10b981",
    isWeb: false,
    baseSeverity: "SEV2",
    defaultThreshold: 5,
    thresholdRuleLabel: "C2 비콘 룰 기본값: 5회 / 30초 (SID 1000005)",
    normalRequest: "TCP 연결 1회 → 172.28.0.10:80 (사용자 클릭 시에만 단발 통신)",
    normalDesc: "사용자가 웹페이지를 열 때만 일시적으로 연결하고 종료하는 정상 통신입니다.",
    fallbackAttack: "TCP SYN ×5회 이상 / 30초 → 172.28.0.10:8443 (일정 간격 C2 체크인 반복)",
    dangerPatterns: [
      /SYN\s*×?\d+회\s*이상\s*\/\s*\d+초/gi,
      /:8443/g
    ],
    whyDangerous: "감염된 PC가 공격자의 지령 서버(C2)로 30초마다 반복 신호(비콘)를 보내 '다음 명령을 기다리는 중'이라고 보고하는 원격 제어 징후입니다."
  }
};

// 교육용 가짜 마스킹 체험 문자열 (실제 비밀값 절대 사용 금지)
const VISUAL_EDU_MASK_DEMO = {
  prefix: "/login?user=admin&password=",
  fakePassword: "fake_demo_1234",
  middle: "&token=",
  fakeToken: "demo_tok_999"
};

// 임계치 체험용 가상 호스트 샘플 (정상 1~3회 vs 공격자 6~18회)
const VISUAL_EDU_THRESHOLD_SAMPLES = [
  { id: "n1", label: "정상 직원 A", isAttacker: false, count: 1 },
  { id: "n2", label: "정상 직원 B", isAttacker: false, count: 2 },
  { id: "n3", label: "정상 직원 C", isAttacker: false, count: 2 },
  { id: "n4", label: "정상 직원 D", isAttacker: false, count: 3 },
  { id: "a1", label: "공격자 #1", isAttacker: true, count: 6 },
  { id: "a2", label: "공격자 #2", isAttacker: true, count: 9 },
  { id: "a3", label: "공격자 #3", isAttacker: true, count: 12 },
  { id: "a4", label: "공격자 #4", isAttacker: true, count: 15 },
  { id: "a5", label: "공격자 #5", isAttacker: true, count: 18 }
];

// ---- 2. 공용 유틸리티 ----
function clearVisualEduTimers() {
  visualEduAnimTimers.forEach(timerId => clearTimeout(timerId));
  visualEduAnimTimers = [];
}

function getVisualEduCategoryKey(alert) {
  const raw = String(alert?.category || "").toLowerCase();
  if (VISUAL_EDU_CATEGORY_META[raw]) return raw;
  const sid = Number(alert?.sid);
  const sidMap = {
    1000001: "sqli",
    1000002: "xss",
    1000003: "bruteforce",
    1000004: "portscan",
    1000005: "c2_beacon",
    1000006: "ssrf"
  };
  return sidMap[sid] || "unknown";
}

function getVisualEduMeta(alert) {
  const key = getVisualEduCategoryKey(alert);
  if (VISUAL_EDU_CATEGORY_META[key]) {
    return { key, ...VISUAL_EDU_CATEGORY_META[key] };
  }
  const fallbackLabel = String(alert?.category || "ALERT").toUpperCase().slice(0, 8);
  return {
    key: "unknown",
    packetLabel: fallbackLabel || "ALERT",
    packetColor: "#38bdf8",
    isWeb: Boolean(alert?.http_status !== null && alert?.http_status !== undefined),
    baseSeverity: alert?.severity || "SEV3",
    defaultThreshold: 4,
    thresholdRuleLabel: "임계치 체험 기본값: 4회",
    normalRequest: "GET /index.html (정상 일반 서비스 요청)",
    normalDesc: "정상적인 업무·서비스 이용 과정에서 발생하는 일반 요청입니다.",
    fallbackAttack: alert?.raw_url && alert.raw_url !== "-" ? String(alert.raw_url) : "탐지 시그니처 매칭 패킷",
    dangerPatterns: [],
    whyDangerous: "Suricata 탐지 룰과 일치하는 의심 패턴이 포착되어 분석가의 정탐/오탐 검토가 필요합니다."
  };
}

function getTargetHostLabel(destIp) {
  if (destIp === "172.28.0.10") return "victim-web";
  if (destIp === "172.28.0.11") return "victim-pc";
  return "피해 서버";
}

// XSS 안전 형광펜 하이라이터: 모든 텍스트를 escapeHtml로 이스케이프한 뒤 일치 구간만 <mark>로 감쌈
function highlightDangerText(rawText, patterns, markClass = "edu-xray-mark") {
  const text = String(rawText || "");
  if (!text) return "";
  if (!Array.isArray(patterns) || patterns.length === 0) {
    return escapeHtml(text);
  }

  const ranges = [];
  patterns.forEach(pattern => {
    const flags = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
    const re = new RegExp(pattern.source, flags);
    let match;
    while ((match = re.exec(text)) !== null) {
      if (match[0].length === 0) {
        re.lastIndex += 1;
        continue;
      }
      ranges.push([match.index, match.index + match[0].length]);
    }
  });

  if (ranges.length === 0) {
    return escapeHtml(text);
  }

  ranges.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  const merged = [];
  ranges.forEach(([start, end]) => {
    if (merged.length === 0 || start > merged[merged.length - 1][1]) {
      merged.push([start, end]);
    } else if (end > merged[merged.length - 1][1]) {
      merged[merged.length - 1][1] = end;
    }
  });

  let html = "";
  let cursor = 0;
  merged.forEach(([start, end]) => {
    if (start > cursor) {
      html += escapeHtml(text.slice(cursor, start));
    }
    html += `<mark class="${markClass}">${escapeHtml(text.slice(start, end))}</mark>`;
    cursor = end;
  });
  if (cursor < text.length) {
    html += escapeHtml(text.slice(cursor));
  }
  return html;
}

function buildAttackDisplayString(alert, meta) {
  const destIp = alert?.dest_ip || "172.28.0.10";
  const destPort = alert?.dest_port ?? "-";
  if (meta.isWeb) {
    const rawUrl = String(alert?.raw_url || "").trim();
    if (rawUrl && rawUrl !== "-") {
      return `GET ${rawUrl}`;
    }
    return `GET ${meta.fallbackAttack}`;
  }
  if (meta.key === "bruteforce") {
    return `TCP SYN ×4회 이상 / 60초 → ${destIp}:${destPort} (SSH 반복 로그인 시도)`;
  }
  if (meta.key === "portscan") {
    return `TCP SYN ×20회 이상 / 10초 → ${destIp}:${destPort} 등 비서비스 포트 다수 탐색 (![22,80])`;
  }
  if (meta.key === "c2_beacon") {
    return `TCP SYN ×5회 이상 / 30초 → ${destIp}:${destPort} (일정 간격 C2 체크인 반복)`;
  }
  return meta.fallbackAttack;
}

// ---- 3. [1순위-A] 3초 패킷 공격 재현 애니메이션 ----
function getPacketAnimationScenario(alert, meta) {
  const srcIp = alert?.src_ip || "172.28.0.100";
  const destIp = alert?.dest_ip || "172.28.0.10";
  const destPort = alert?.dest_port ?? "-";
  const sidText = alert?.sid ?? "-";
  const httpStatus = alert?.http_status !== null && alert?.http_status !== undefined
    ? Number(alert.http_status)
    : null;
  const isWeb200 = meta.isWeb && httpStatus === 200;
  const isWebBlocked = meta.isWeb && !isWeb200;

  let step1Text = `[1/3] 공격자(${srcIp})가 ${meta.packetLabel} 공격 패킷을 ${destIp}:${destPort} 방향으로 발사했습니다.`;
  if (meta.key === "bruteforce") {
    step1Text = `[1/3] 공격자(${srcIp})가 SSH(${destPort}번 포트)로 짧은 시간 내 다수 연결 패킷을 연속 발사합니다.`;
  } else if (meta.key === "portscan") {
    step1Text = `[1/3] 공격자(${srcIp})가 열린 포트를 찾기 위해 비서비스 포트로 SYN 스캔 패킷을 쏟아냅니다.`;
  } else if (meta.key === "c2_beacon") {
    step1Text = `[1/3] 출발지(${srcIp})에서 ${destPort}/tcp로 일정 주기의 C2 비콘 패킷이 반복 전송됩니다.`;
  }

  const step2Text = meta.isWeb
    ? `[2/3] 🚨 Suricata 감지기가 룰(SID ${sidText})과 일치하는 ${meta.packetLabel} 위험 문자열을 포착했습니다!`
    : `[2/3] 🚨 Suricata 감지기가 룰(SID ${sidText})의 반복 임계치 초과 패턴을 포착해 경보를 기록했습니다!`;

  let step3Text = "";
  let outcomeBadgeText = "";
  let outcomeTone = "neutral"; // "danger" | "safe" | "warn"

  if (isWeb200) {
    step3Text = `[3/3] 🔥 피해 서버가 HTTP 200 OK로 응답했습니다! 침투 성공 가능성이 높아 SEV3 → 🔥 SEV1 (침투 의심)로 격상됩니다.`;
    outcomeBadgeText = "SEV3 → 🔥 SEV1 (침투 의심)";
    outcomeTone = "danger";
  } else if (isWebBlocked) {
    const statusLabel = httpStatus !== null && !Number.isNaN(httpStatus) ? `HTTP ${httpStatus}` : "비정상/미응답";
    step3Text = `[3/3] 🛡️ 피해 서버가 요청을 거절/차단했습니다(${statusLabel}). 실제 침투가 막혔으므로 방어됨(SEV3 유지)으로 분류합니다.`;
    outcomeBadgeText = `🛡️ 방어됨 (${meta.baseSeverity} 유지 · ${statusLabel})`;
    outcomeTone = "safe";
  } else if (meta.key === "bruteforce") {
    step3Text = `[3/3] 🔑 60초 내 4회 이상 SSH 반복 로그인 패턴이 확인되었습니다. 비웹 공격이므로 기본 심각도 SEV2를 유지합니다.`;
    outcomeBadgeText = "🔑 반복 연결 패턴 (SEV2 유지)";
    outcomeTone = "warn";
  } else if (meta.key === "portscan") {
    step3Text = `[3/3] 📡 10초 내 20회 이상 다중 포트 SYN 스캔이 확인되었습니다. 정찰 단계이므로 기본 심각도 SEV3을 유지합니다.`;
    outcomeBadgeText = "📡 다중 포트 스캔 (SEV3 유지)";
    outcomeTone = "warn";
  } else if (meta.key === "c2_beacon") {
    step3Text = `[3/3] 🛰️ 30초 내 5회 이상 ${destPort}/tcp 주기적 비콘 연결이 확인되었습니다. 기본 심각도 SEV2를 유지합니다.`;
    outcomeBadgeText = "🛰️ 주기적 비콘 (SEV2 유지)";
    outcomeTone = "warn";
  } else {
    const curSev = alert?.severity || meta.baseSeverity || "SEV3";
    step3Text = `[3/3] 피해 서버(${destIp}:${destPort}) 도달이 확인되었습니다. 현재 심각도 ${curSev}를 유지합니다.`;
    outcomeBadgeText = `${curSev} 유지`;
    outcomeTone = "warn";
  }

  return {
    isWeb200,
    isWebBlocked,
    isNonWeb: !meta.isWeb,
    step1Text,
    step2Text,
    step3Text,
    outcomeBadgeText,
    outcomeTone
  };
}

function buildPacketStageCardHtml(alert, meta) {
  const srcIp = alert?.src_ip || "-";
  const destIp = alert?.dest_ip || "-";
  const destPort = alert?.dest_port ?? "-";
  const sidText = alert?.sid ?? "-";
  const targetTitle = getTargetHostLabel(destIp);
  const packetColor = meta.packetColor || "#38bdf8";

  // 비웹 공격(bruteforce / portscan / c2_beacon) 전용 시각화 오버레이
  let nonWebPatternSvg = "";
  if (meta.key === "bruteforce") {
    nonWebPatternSvg = `
      <g id="eduNonWebPattern" opacity="0" class="transition-opacity duration-300">
        <circle cx="294" cy="67" r="4.5" fill="#38bdf8" class="edu-burst-pulse" />
        <circle cx="308" cy="67" r="4.5" fill="#38bdf8" class="edu-burst-pulse" />
        <circle cx="322" cy="67" r="4.5" fill="#38bdf8" class="edu-burst-pulse" />
        <circle cx="335" cy="67" r="4.5" fill="#f59e0b" class="edu-burst-pulse" />
        <text x="313" y="54" text-anchor="middle" fill="#7dd3fc" font-size="9" font-weight="700">🔑 ×4 반복</text>
      </g>
    `;
  } else if (meta.key === "portscan") {
    nonWebPatternSvg = `
      <g id="eduNonWebPattern" opacity="0" class="transition-opacity duration-300">
        <line x1="286" y1="67" x2="340" y2="46" stroke="#c084fc" stroke-width="2" stroke-dasharray="4 3" class="flow-line" />
        <line x1="286" y1="67" x2="340" y2="67" stroke="#c084fc" stroke-width="2" stroke-dasharray="4 3" class="flow-line" />
        <line x1="286" y1="67" x2="340" y2="88" stroke="#c084fc" stroke-width="2" stroke-dasharray="4 3" class="flow-line" />
        <text x="313" y="42" text-anchor="middle" fill="#d8b4fe" font-size="8.5" font-weight="700">📡 다중 포트</text>
      </g>
    `;
  } else if (meta.key === "c2_beacon") {
    nonWebPatternSvg = `
      <g id="eduNonWebPattern" opacity="0" class="transition-opacity duration-300">
        <path d="M 120 98 Q 230 124 340 98" fill="none" stroke="#10b981" stroke-width="2" stroke-dasharray="5 4" class="c2-blink-line" />
        <text x="230" y="122" text-anchor="middle" fill="#6ee7b7" font-size="9" font-weight="700">🛰️ 30초 주기 비콘 ×5 (:8443)</text>
      </g>
    `;
  }

  return `
    <div id="eduPacketCard" class="bg-slate-950 border border-slate-800 rounded-xl p-3 space-y-2.5">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex items-center gap-1.5">
          <span class="text-xs font-bold text-sky-300">🎬 3초 패킷 공격 재현</span>
          <span id="eduPacketStepPill" class="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-[10px] text-slate-300 font-mono">대기</span>
        </div>
        <button type="button" id="btnReplayPacketAnim"
          class="px-2.5 py-1 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-semibold transition shadow-sm">
          ▶ 이 공격 3초 재현 보기
        </button>
      </div>

      <!-- 미니 스테이지 SVG -->
      <div id="eduPacketStage" data-stage="idle" class="bg-slate-900/70 border border-slate-800/80 rounded-lg p-2 space-y-2">
        <svg id="eduPacketSvg" viewBox="0 0 460 136" class="w-full h-auto block select-none" role="img" aria-label="패킷 공격 재현 다이어그램">
          <defs>
            <marker id="eduArrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
            </marker>
            <marker id="eduArrowReturn" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#f43f5e" />
            </marker>
          </defs>

          <!-- 연결 트랙 -->
          <line id="eduTrack1" x1="118" y1="67" x2="173" y2="67" stroke="#475569" stroke-width="2.5" marker-end="url(#eduArrow)" />
          <line id="eduTrack2" x1="284" y1="67" x2="339" y2="67" stroke="#475569" stroke-width="2.5" marker-end="url(#eduArrow)" />

          <!-- 웹 200 OK 응답 리턴 경로 -->
          <path id="eduReturnPath" d="M 342 86 Q 230 124 118 86" fill="none" stroke="#f43f5e" stroke-width="2" stroke-dasharray="5 3" marker-end="url(#eduArrowReturn)" opacity="0" />

          <!-- 비웹 공격 패턴 시각화 -->
          ${nonWebPatternSvg}

          <!-- 노드 1: 공격자 -->
          <g id="eduNodeAttacker">
            <rect x="12" y="38" width="106" height="58" rx="10" fill="#1e1b2e" stroke="#f43f5e" stroke-width="1.5" />
            <text x="65" y="57" text-anchor="middle" fill="#fda4af" font-size="10.5" font-weight="700">💻 공격자</text>
            <text x="65" y="73" text-anchor="middle" fill="#e2e8f0" font-size="9.5" font-family="monospace">${escapeHtml(srcIp)}</text>
            <text x="65" y="87" text-anchor="middle" fill="#94a3b8" font-size="8.5">출발지 (src_ip)</text>
          </g>

          <!-- 노드 2: Suricata 감지기 -->
          <g id="eduNodeSuricata">
            <rect id="eduSuricataRect" x="176" y="38" width="108" height="58" rx="10" fill="#171b2e" stroke="#8b5cf6" stroke-width="1.5" />
            <text x="230" y="57" text-anchor="middle" fill="#c4b5fd" font-size="10.5" font-weight="700">📡 Suricata</text>
            <text x="230" y="72" text-anchor="middle" fill="#cbd5e1" font-size="9">실시간 감지기</text>
            <text x="230" y="86" text-anchor="middle" fill="#94a3b8" font-size="8.5" font-family="monospace">SID ${escapeHtml(sidText)}</text>
          </g>

          <!-- 노드 3: 피해 서버 -->
          <g id="eduNodeTarget">
            <rect id="eduTargetRect" x="342" y="38" width="106" height="58" rx="10" fill="#0f2424" stroke="#10b981" stroke-width="1.5" />
            <text x="395" y="57" text-anchor="middle" fill="#6ee7b7" font-size="10" font-weight="700">🖥️ ${escapeHtml(targetTitle)}</text>
            <text x="395" y="73" text-anchor="middle" fill="#e2e8f0" font-size="9" font-family="monospace">${escapeHtml(destIp)}:${escapeHtml(destPort)}</text>
            <text x="395" y="87" text-anchor="middle" fill="#94a3b8" font-size="8.5">피해 서버</text>
          </g>

          <!-- Suricata 탐지 배지 (2단계에서 번쩍임) -->
          <g id="eduDetectBadge" opacity="0">
            <rect x="166" y="6" width="128" height="22" rx="11" fill="#9f1239" stroke="#fb7185" stroke-width="1.2" />
            <text x="230" y="20" text-anchor="middle" fill="#fff1f2" font-size="9.5" font-weight="700">🚨 탐지! SID ${escapeHtml(sidText)}</text>
          </g>

          <!-- 서버 방패 (웹 차단/거절 시 3단계에서 표시) -->
          <g id="eduServerShield" opacity="0">
            <circle cx="337" cy="67" r="14" fill="#064e3b" stroke="#34d399" stroke-width="1.8" />
            <text x="337" y="71" text-anchor="middle" font-size="13">🛡️</text>
          </g>

          <!-- 이동 패킷 (공격자 -> Suricata -> 피해 서버) -->
          <g id="eduPacketMover" class="edu-packet-mover" style="transform: translateX(118px); opacity: 0;">
            <rect x="-26" y="55" width="52" height="24" rx="12" fill="${escapeHtml(packetColor)}" stroke="#ffffff" stroke-width="1.2" />
            <text x="0" y="70" text-anchor="middle" fill="#ffffff" font-size="9.5" font-weight="800">${escapeHtml(meta.packetLabel)}</text>
          </g>

          <!-- 응답 리턴 패킷 (웹 HTTP 200 OK 시 서버 -> 공격자) -->
          <g id="eduReturnMover" class="edu-return-mover" style="transform: translateX(342px); opacity: 0;">
            <rect x="-28" y="99" width="56" height="20" rx="10" fill="#e11d48" stroke="#fecdd3" stroke-width="1" />
            <text x="0" y="112" text-anchor="middle" fill="#ffffff" font-size="9" font-weight="800">200 OK</text>
          </g>
        </svg>

        <!-- 결과 배지 + 진행 바 + 1줄 한글 해설 자막 -->
        <div class="flex flex-wrap items-center justify-between gap-2 pt-0.5">
          <div class="flex-1 min-w-[140px] h-1.5 bg-slate-800 rounded-full overflow-hidden">
            <div id="eduPacketProgress" class="edu-progress-bar h-full bg-sky-500 rounded-full" style="width: 0%;"></div>
          </div>
          <span id="eduOutcomeBadge" class="hidden px-2 py-0.5 rounded-full text-[10px] font-bold border"></span>
        </div>
        <p id="eduPacketSubtitle" class="text-[11px] text-slate-300 leading-relaxed min-h-[1.25rem]">
          '▶ 이 공격 3초 재현 보기' 버튼을 눌러 패킷이 감지기(Suricata)를 지나 서버에 도달하는 과정을 확인해 보세요.
        </p>
      </div>
    </div>
  `;
}

function resetPacketStageVisuals() {
  const stage = document.getElementById("eduPacketStage");
  const packet = document.getElementById("eduPacketMover");
  const returnMover = document.getElementById("eduReturnMover");
  const returnPath = document.getElementById("eduReturnPath");
  const detectBadge = document.getElementById("eduDetectBadge");
  const shield = document.getElementById("eduServerShield");
  const nonWeb = document.getElementById("eduNonWebPattern");
  const suricataRect = document.getElementById("eduSuricataRect");
  const targetRect = document.getElementById("eduTargetRect");
  const track1 = document.getElementById("eduTrack1");
  const track2 = document.getElementById("eduTrack2");
  const progress = document.getElementById("eduPacketProgress");
  const outcomeBadge = document.getElementById("eduOutcomeBadge");

  if (stage) stage.setAttribute("data-stage", "idle");
  if (packet) {
    packet.style.transition = "none";
    packet.style.transform = "translateX(118px)";
    packet.style.opacity = "0";
    // 강제 리플로우로 초기 위치 즉시 반영
    void packet.getBoundingClientRect();
    packet.style.transition = "";
  }
  if (returnMover) {
    returnMover.style.transition = "none";
    returnMover.style.transform = "translateX(342px)";
    returnMover.style.opacity = "0";
    void returnMover.getBoundingClientRect();
    returnMover.style.transition = "";
  }
  if (returnPath) returnPath.setAttribute("opacity", "0");
  if (detectBadge) {
    detectBadge.setAttribute("opacity", "0");
    detectBadge.classList.remove("edu-detect-flash");
  }
  if (shield) {
    shield.setAttribute("opacity", "0");
    shield.classList.remove("edu-shield-pop");
  }
  if (nonWeb) nonWeb.setAttribute("opacity", "0");
  if (suricataRect) {
    suricataRect.setAttribute("stroke", "#8b5cf6");
    suricataRect.setAttribute("stroke-width", "1.5");
  }
  if (targetRect) {
    targetRect.setAttribute("stroke", "#10b981");
    targetRect.setAttribute("stroke-width", "1.5");
    targetRect.setAttribute("fill", "#0f2424");
  }
  if (track1) track1.setAttribute("stroke", "#475569");
  if (track2) track2.setAttribute("stroke", "#475569");
  if (progress) {
    progress.style.transition = "none";
    progress.style.width = "0%";
    void progress.getBoundingClientRect();
    progress.style.transition = "";
    progress.className = "edu-progress-bar h-full bg-sky-500 rounded-full";
  }
  if (outcomeBadge) {
    outcomeBadge.className = "hidden px-2 py-0.5 rounded-full text-[10px] font-bold border";
    outcomeBadge.textContent = "";
  }
}

function playPacketAttackAnimation(alert, meta) {
  clearVisualEduTimers();
  resetPacketStageVisuals();

  const scenario = getPacketAnimationScenario(alert, meta);
  const btn = document.getElementById("btnReplayPacketAnim");
  const stage = document.getElementById("eduPacketStage");
  const stepPill = document.getElementById("eduPacketStepPill");
  const subtitle = document.getElementById("eduPacketSubtitle");
  const packet = document.getElementById("eduPacketMover");
  const returnMover = document.getElementById("eduReturnMover");
  const returnPath = document.getElementById("eduReturnPath");
  const detectBadge = document.getElementById("eduDetectBadge");
  const shield = document.getElementById("eduServerShield");
  const nonWeb = document.getElementById("eduNonWebPattern");
  const suricataRect = document.getElementById("eduSuricataRect");
  const targetRect = document.getElementById("eduTargetRect");
  const track1 = document.getElementById("eduTrack1");
  const track2 = document.getElementById("eduTrack2");
  const progress = document.getElementById("eduPacketProgress");
  const outcomeBadge = document.getElementById("eduOutcomeBadge");

  if (!stage || !packet || !subtitle) return;

  if (btn) btn.textContent = "⏳ 재현 중...";

  // 1단계 (0.04s ~ 0.95s): 공격자에서 패킷 발사 → Suricata 감지기 도달
  visualEduAnimTimers.push(setTimeout(() => {
    stage.setAttribute("data-stage", "1");
    if (stepPill) stepPill.textContent = "1/3 발사";
    if (track1) track1.setAttribute("stroke", meta.packetColor || "#38bdf8");
    packet.style.opacity = "1";
    packet.style.transform = "translateX(230px)";
    if (progress) progress.style.width = "33%";
    subtitle.textContent = scenario.step1Text;
  }, 40));

  // 2단계 (0.95s ~ 1.85s): Suricata 통과 시 탐지 배지 번쩍임
  visualEduAnimTimers.push(setTimeout(() => {
    stage.setAttribute("data-stage", "2");
    if (stepPill) stepPill.textContent = "2/3 탐지";
    if (detectBadge) {
      detectBadge.setAttribute("opacity", "1");
      detectBadge.classList.add("edu-detect-flash");
    }
    if (suricataRect) {
      suricataRect.setAttribute("stroke", "#fb7185");
      suricataRect.setAttribute("stroke-width", "2.4");
    }
    if (track2) track2.setAttribute("stroke", meta.packetColor || "#38bdf8");
    if (progress) {
      progress.style.width = "66%";
      progress.className = "edu-progress-bar h-full bg-amber-500 rounded-full";
    }
    subtitle.textContent = scenario.step2Text;
  }, 950));

  // 3단계 (1.85s ~ 3.0s): 피해 서버 도달 및 결과 분기
  visualEduAnimTimers.push(setTimeout(() => {
    stage.setAttribute("data-stage", "3");
    if (stepPill) stepPill.textContent = "3/3 결과";
    if (progress) progress.style.width = "100%";
    subtitle.textContent = scenario.step3Text;

    if (scenario.isWeb200) {
      packet.style.transform = "translateX(354px)";
      if (targetRect) {
        targetRect.setAttribute("stroke", "#f43f5e");
        targetRect.setAttribute("stroke-width", "2.4");
        targetRect.setAttribute("fill", "#2c0f18");
      }
      if (returnPath) returnPath.setAttribute("opacity", "0.9");
      if (returnMover) {
        returnMover.style.opacity = "1";
        returnMover.style.transform = "translateX(118px)";
      }
      if (progress) progress.className = "edu-progress-bar h-full bg-rose-500 rounded-full";
      if (outcomeBadge) {
        outcomeBadge.textContent = scenario.outcomeBadgeText;
        outcomeBadge.className = "px-2 py-0.5 rounded-full text-[10px] font-bold border bg-rose-500/20 text-rose-200 border-rose-500/50 edu-sev-escalate";
      }
    } else if (scenario.isWebBlocked) {
      packet.style.transform = "translateX(308px)";
      if (shield) {
        shield.setAttribute("opacity", "1");
        shield.classList.add("edu-shield-pop");
      }
      if (targetRect) {
        targetRect.setAttribute("stroke", "#34d399");
        targetRect.setAttribute("stroke-width", "2.2");
      }
      if (progress) progress.className = "edu-progress-bar h-full bg-emerald-500 rounded-full";
      if (outcomeBadge) {
        outcomeBadge.textContent = scenario.outcomeBadgeText;
        outcomeBadge.className = "px-2 py-0.5 rounded-full text-[10px] font-bold border bg-emerald-500/20 text-emerald-200 border-emerald-500/50";
      }
    } else {
      packet.style.transform = "translateX(352px)";
      if (nonWeb) nonWeb.setAttribute("opacity", "1");
      if (targetRect) {
        targetRect.setAttribute("stroke", "#f59e0b");
        targetRect.setAttribute("stroke-width", "2.2");
      }
      if (progress) progress.className = "edu-progress-bar h-full bg-amber-500 rounded-full";
      if (outcomeBadge) {
        outcomeBadge.textContent = scenario.outcomeBadgeText;
        outcomeBadge.className = "px-2 py-0.5 rounded-full text-[10px] font-bold border bg-amber-500/20 text-amber-200 border-amber-500/50";
      }
    }
  }, 1850));

  // 완료 (3.0s): 다시 재생 버튼 활성화
  visualEduAnimTimers.push(setTimeout(() => {
    stage.setAttribute("data-stage", "done");
    if (stepPill) stepPill.textContent = "완료 (3/3)";
    if (btn) btn.textContent = "↻ 다시 재생";
  }, 3000));
}

// ---- 4. [1순위-B] '정상 vs 공격' 형광펜 X-Ray 비교 & 마스킹 전/후 스위치 ----
function buildMaskDemoHtml(isMasked) {
  const { prefix, fakePassword, middle, fakeToken } = VISUAL_EDU_MASK_DEMO;
  if (isMasked) {
    return `${escapeHtml(prefix)}<mark class="edu-mask-protected">[MASKED]</mark>${escapeHtml(middle)}<mark class="edu-mask-protected">[MASKED]</mark>`;
  }
  return `${escapeHtml(prefix)}<mark class="edu-mask-exposed">${escapeHtml(fakePassword)}</mark>${escapeHtml(middle)}<mark class="edu-mask-exposed">${escapeHtml(fakeToken)}</mark>`;
}

function buildXrayCardHtml(alert, meta, isExpanded) {
  const attackDisplay = buildAttackDisplayString(alert, meta);
  const isNormalFp = typeof isNormalSearchFalsePositive === "function" && isNormalSearchFalsePositive(alert);
  const markClass = isNormalFp ? "edu-xray-mark-warn" : "edu-xray-mark";
  const highlightedAttackHtml = highlightDangerText(attackDisplay, meta.dangerPatterns, markClass);

  const whyText = isNormalFp
    ? "참고: 영어 검색어('european union select committee')에 'union select'가 우연히 들어가 룰에 걸린 오탐(FP) 사례입니다. 따옴표(')·주석(--) 등 SQL 문법이 없는지 확인하세요."
    : meta.whyDangerous;

  const isAlertPiiMasked = Boolean(alert?.pii_masked);
  const piiStatusBadge = isAlertPiiMasked
    ? `<span id="eduCurrentPiiBadge" class="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 text-[10px] font-semibold">🔒 현재 경보 PII 마스킹 적용됨</span>`
    : `<span id="eduCurrentPiiBadge" class="px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 border border-slate-700 text-[10px]">현재 경보 민감값 없음 · 예시 체험</span>`;

  return `
    <div id="eduXrayCard" class="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
      <button type="button" id="btnToggleXray" aria-expanded="${isExpanded ? "true" : "false"}" aria-controls="eduXrayBody"
        class="w-full px-3 py-2.5 flex items-center justify-between gap-2 text-left hover:bg-slate-900/70 transition">
        <div class="flex flex-wrap items-center gap-1.5">
          <span class="text-xs font-bold text-amber-300">🔎 '정상 vs 공격' 형광펜 X-Ray &amp; 마스킹 체험</span>
          <span class="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-[10px] font-mono text-slate-300">${escapeHtml(meta.packetLabel)}</span>
        </div>
        <span id="eduXrayChevron" class="text-[11px] text-slate-400 shrink-0">${isExpanded ? "접기 ▾" : "펼치기 ▸"}</span>
      </button>

      <div id="eduXrayBody" class="${isExpanded ? "" : "hidden"} px-3 pb-3 pt-1 space-y-2.5 border-t border-slate-800/80 text-xs">
        <!-- 정상 요청 예시 -->
        <div class="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-2.5 space-y-1">
          <div class="flex items-center justify-between gap-2">
            <span class="text-[11px] font-bold text-emerald-300">✅ 정상 요청 예시</span>
            <span class="text-[10px] text-emerald-400/80">안전한 일반 트래픽</span>
          </div>
          <code class="block font-mono text-[11px] text-emerald-100 break-all bg-slate-950/70 px-2 py-1.5 rounded border border-emerald-500/20">${escapeHtml(meta.normalRequest)}</code>
          <p class="text-[11px] text-slate-400 leading-relaxed">${escapeHtml(meta.normalDesc)}</p>
        </div>

        <!-- 공격 요청 (X-Ray 형광펜) -->
        <div class="rounded-lg border ${isNormalFp ? "border-amber-500/40 bg-amber-950/20" : "border-rose-500/35 bg-rose-950/20"} p-2.5 space-y-1.5">
          <div class="flex items-center justify-between gap-2">
            <span class="text-[11px] font-bold ${isNormalFp ? "text-amber-300" : "text-rose-300"}">${isNormalFp ? "⚠️ 탐지된 요청 (오탐 주의 X-Ray)" : "🚨 공격 요청 (핵심 위험 구문 X-Ray)"}</span>
            <span class="text-[10px] text-slate-400">형광펜 = Suricata 탐지 근거</span>
          </div>
          <code id="eduXrayAttackCode" class="block font-mono text-[11px] text-slate-100 break-all bg-slate-950/80 px-2 py-1.5 rounded border border-slate-800 leading-relaxed">${highlightedAttackHtml}</code>
          <div class="rounded bg-slate-900/90 border border-slate-800 px-2.5 py-1.5 text-[11px] text-slate-200 leading-relaxed">
            <span class="font-bold text-amber-300">💡 왜 위험한가요?</span> ${escapeHtml(whyText)}
          </div>
        </div>

        <!-- 🔒 마스킹 전/후 체험 스위치 -->
        <div class="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5 space-y-2">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex flex-wrap items-center gap-1.5">
              <span class="text-[11px] font-bold text-sky-300">🔒 마스킹 전/후 체험</span>
              ${piiStatusBadge}
            </div>
            <button type="button" id="btnToggleMaskDemo" role="switch" aria-checked="false"
              class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-slate-800 hover:bg-slate-700 text-rose-200 border border-rose-500/40 transition">
              <span id="eduMaskSwitchDot" class="inline-block w-2 h-2 rounded-full bg-rose-400"></span>
              <span id="eduMaskSwitchLabel">마스킹 전/후 체험: OFF (원본 노출)</span>
            </button>
          </div>
          <code id="eduMaskDemoDisplay" class="block font-mono text-[11px] text-slate-200 break-all bg-slate-950 px-2 py-1.5 rounded border border-slate-800">${buildMaskDemoHtml(false)}</code>
          <p id="eduMaskDemoNote" class="text-[11px] text-rose-300/90 leading-relaxed">
            ⚠️ 마스킹 전: 로그에 가짜 예시 비밀번호(fake_demo_1234)·토큰(demo_tok_999)이 그대로 노출됩니다. 스위치를 켜 보세요!
          </p>
        </div>
      </div>
    </div>
  `;
}

// ---- 5. [2순위] '오탐(FP) vs 미탐(FN)' 임계치(Threshold) 체험 슬라이더 ----
function evaluateThresholdMetrics(threshold) {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;

  const rows = VISUAL_EDU_THRESHOLD_SAMPLES.map(sample => {
    const alerted = sample.count >= threshold;
    let outcome = "TN";
    if (sample.isAttacker && alerted) {
      tp += 1;
      outcome = "TP";
    } else if (sample.isAttacker && !alerted) {
      fn += 1;
      outcome = "FN";
    } else if (!sample.isAttacker && alerted) {
      fp += 1;
      outcome = "FP";
    } else {
      tn += 1;
      outcome = "TN";
    }
    return { ...sample, alerted, outcome };
  });

  let statusTone = "balanced";
  let statusText = `✅ 균형 잡힌 튜닝! 정상 사용자는 방해하지 않고 공격자 ${tp}명을 모두 정확히 탐지합니다.`;
  if (fp > 0) {
    statusTone = "fp_high";
    statusText = `🚨 기준이 너무 낮아 오탐 폭주! 정상 사용자 ${fp}명을 공격자로 오해하고 있습니다.`;
  } else if (fn > 0) {
    statusTone = "fn_high";
    statusText = `⚠️ 기준이 너무 높아 공격을 놓침! 공격자 ${fn}명이 탐지를 빠져나갔습니다(미탐 FN).`;
  }

  return { threshold, tp, fp, fn, tn, rows, statusTone, statusText };
}

function buildThresholdCardHtml(meta, isExpanded) {
  const defaultVal = meta.defaultThreshold || 4;
  return `
    <div id="eduThresholdCard" class="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
      <button type="button" id="btnToggleThreshold" aria-expanded="${isExpanded ? "true" : "false"}" aria-controls="eduThresholdBody"
        class="w-full px-3 py-2.5 flex items-center justify-between gap-2 text-left hover:bg-slate-900/70 transition">
        <div class="flex flex-wrap items-center gap-1.5">
          <span class="text-xs font-bold text-emerald-300">🚦 오탐(FP) vs 미탐(FN) 임계치 체험</span>
          <span class="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-[10px] font-mono text-slate-300">기본 ${escapeHtml(defaultVal)}회</span>
        </div>
        <span id="eduThresholdChevron" class="text-[11px] text-slate-400 shrink-0">${isExpanded ? "접기 ▾" : "펼치기 ▸"}</span>
      </button>

      <div id="eduThresholdBody" class="${isExpanded ? "" : "hidden"} px-3 pb-3 pt-1 space-y-3 border-t border-slate-800/80 text-xs">
        <div class="flex flex-wrap items-center justify-between gap-2 text-[11px]">
          <span class="text-slate-400">${escapeHtml(meta.thresholdRuleLabel)}</span>
          <button type="button" id="btnResetThreshold"
            class="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-[10px] transition">
            기본값(${escapeHtml(defaultVal)}회) 복원
          </button>
        </div>

        <!-- 슬라이더 컨트롤 -->
        <div class="bg-slate-900/70 border border-slate-800 rounded-lg p-2.5 space-y-1.5">
          <div class="flex items-center justify-between text-[11px]">
            <label for="eduThresholdSlider" class="font-semibold text-slate-200">감지 기준 횟수 (Threshold)</label>
            <span id="eduThresholdValueLabel" class="font-mono font-bold text-sky-300">${escapeHtml(defaultVal)}회 이상 시 경보</span>
          </div>
          <input type="range" id="eduThresholdSlider" min="1" max="20" step="1" value="${escapeHtml(defaultVal)}"
            aria-label="임계치 감지 기준 횟수"
            class="w-full accent-sky-500 cursor-pointer" />
          <div class="flex justify-between text-[10px] text-slate-500 font-mono">
            <span>1회 (민감·오탐↑)</span>
            <span>5회</span>
            <span>10회</span>
            <span>15회</span>
            <span>20회 (느슨·미탐↑)</span>
          </div>
        </div>

        <!-- 가상 트래픽 막대 시각화 + 이동 기준선 -->
        <div class="relative bg-slate-900/70 border border-slate-800 rounded-lg p-2.5 pt-6 space-y-1.5">
          <div class="flex items-center justify-between text-[10px] text-slate-400 absolute top-1.5 left-2.5 right-2.5">
            <span>🟢 정상 사용자 (1~3회) vs 🔴 공격자 (6~18회)</span>
            <span class="font-mono">기준선 오른쪽 = 경보 발생</span>
          </div>

          <div class="relative pt-3">
            <!-- 수직 기준선 (막대 영역 위에 실시간 이동) -->
            <div class="pointer-events-none absolute top-0 bottom-0 left-[84px] right-[52px]">
              <div id="eduThresholdLine" class="edu-threshold-line absolute top-0 bottom-0 border-l-2 border-dashed border-amber-400 z-10" style="left: 20%;">
                <span id="eduThresholdLineTag"
                  class="absolute -top-3.5 -translate-x-1/2 px-1.5 py-0.5 rounded bg-amber-500 text-slate-950 font-mono text-[9px] font-extrabold whitespace-nowrap shadow">
                  기준 ${escapeHtml(defaultVal)}회
                </span>
              </div>
            </div>

            <div id="eduThresholdBars" class="space-y-1.5"></div>
          </div>
        </div>

        <!-- 실시간 TP / FP / FN 카운터 -->
        <div class="grid grid-cols-3 gap-2 text-center">
          <div class="rounded-lg border border-sky-500/30 bg-sky-950/20 p-2">
            <div class="text-[10px] text-sky-300 font-semibold">정탐 (TP)</div>
            <div id="eduStatTp" class="text-base font-bold text-white font-mono">0</div>
            <div class="text-[9px] text-slate-400">공격자 탐지 성공</div>
          </div>
          <div class="rounded-lg border border-amber-500/30 bg-amber-950/20 p-2">
            <div class="text-[10px] text-amber-300 font-semibold">오탐 (FP)</div>
            <div id="eduStatFp" class="text-base font-bold text-amber-300 font-mono">0</div>
            <div class="text-[9px] text-slate-400">정상인을 공격자로 오해</div>
          </div>
          <div class="rounded-lg border border-rose-500/30 bg-rose-950/20 p-2">
            <div class="text-[10px] text-rose-300 font-semibold">미탐 (FN)</div>
            <div id="eduStatFn" class="text-base font-bold text-rose-300 font-mono">0</div>
            <div class="text-[9px] text-slate-400">공격자를 놓침</div>
          </div>
        </div>

        <!-- 상태 해설 배너 -->
        <div id="eduThresholdStatus" class="rounded-lg border px-2.5 py-2 text-[11px] font-semibold leading-relaxed"></div>
      </div>
    </div>
  `;
}

function updateThresholdSimulation(thresholdValue, meta) {
  const threshold = Math.min(20, Math.max(1, Number(thresholdValue) || 4));
  const result = evaluateThresholdMetrics(threshold);

  const valLabel = document.getElementById("eduThresholdValueLabel");
  const lineEl = document.getElementById("eduThresholdLine");
  const lineTag = document.getElementById("eduThresholdLineTag");
  const barsContainer = document.getElementById("eduThresholdBars");
  const tpEl = document.getElementById("eduStatTp");
  const fpEl = document.getElementById("eduStatFp");
  const fnEl = document.getElementById("eduStatFn");
  const statusEl = document.getElementById("eduThresholdStatus");

  if (valLabel) valLabel.textContent = `${threshold}회 이상 시 경보`;

  const pct = (threshold / 20) * 100;
  if (lineEl) lineEl.style.left = `${pct}%`;
  if (lineTag) {
    lineTag.textContent = `기준 ${threshold}회`;
    if (threshold <= 2) {
      lineTag.style.transform = "translateX(0%)";
    } else if (threshold >= 18) {
      lineTag.style.transform = "translateX(-100%)";
    } else {
      lineTag.style.transform = "translateX(-50%)";
    }
  }

  if (barsContainer) {
    barsContainer.innerHTML = result.rows.map(row => {
      const widthPct = (row.count / 20) * 100;
      let barClass = "bg-emerald-500/80";
      let tagClass = "bg-slate-800 text-slate-400 border-slate-700";
      let tagText = "정상통과";

      if (row.outcome === "FP") {
        barClass = "bg-amber-400 ring-1 ring-amber-300";
        tagClass = "bg-amber-500/20 text-amber-300 border-amber-500/40 font-bold";
        tagText = "오탐 FP";
      } else if (row.outcome === "TP") {
        barClass = "bg-rose-500";
        tagClass = "bg-sky-500/20 text-sky-300 border-sky-500/40 font-bold";
        tagText = "정탐 TP";
      } else if (row.outcome === "FN") {
        barClass = "bg-rose-500/35 border border-dashed border-rose-400/70";
        tagClass = "bg-rose-500/20 text-rose-300 border-rose-500/40 font-bold";
        tagText = "미탐 FN";
      }

      return `
        <div class="flex items-center gap-2 text-[10px]">
          <span class="w-[76px] shrink-0 truncate ${row.isAttacker ? "text-rose-300 font-semibold" : "text-emerald-300"}">${escapeHtml(row.label)}</span>
          <div class="flex-1 h-3.5 bg-slate-950 rounded overflow-hidden border border-slate-800/80 relative">
            <div class="h-full rounded-r ${barClass} transition-all duration-150" style="width: ${widthPct}%;"></div>
            <span class="absolute right-1 top-0 bottom-0 flex items-center font-mono text-[9px] text-slate-300">${escapeHtml(row.count)}회</span>
          </div>
          <span class="w-[46px] shrink-0 text-center px-1 py-0.5 rounded border text-[9px] ${tagClass}">${escapeHtml(tagText)}</span>
        </div>
      `;
    }).join("");
  }

  if (tpEl) tpEl.textContent = String(result.tp);
  if (fpEl) fpEl.textContent = String(result.fp);
  if (fnEl) fnEl.textContent = String(result.fn);

  if (statusEl) {
    let extraPortscanNote = "";
    if (meta && meta.key === "portscan" && threshold >= 19) {
      extraPortscanNote = " (포트스캔 룰은 10초 내 20회 대량 SYN 기준이라 느린 스캔은 임계치를 낮춰야 탐지됩니다.)";
    }
    statusEl.textContent = result.statusText + extraPortscanNote;
    if (result.statusTone === "fp_high") {
      statusEl.className = "rounded-lg border px-2.5 py-2 text-[11px] font-semibold leading-relaxed border-amber-500/40 bg-amber-950/30 text-amber-200";
    } else if (result.statusTone === "fn_high") {
      statusEl.className = "rounded-lg border px-2.5 py-2 text-[11px] font-semibold leading-relaxed border-rose-500/40 bg-rose-950/30 text-rose-200";
    } else {
      statusEl.className = "rounded-lg border px-2.5 py-2 text-[11px] font-semibold leading-relaxed border-emerald-500/40 bg-emerald-950/30 text-emerald-200";
    }
  }
}

// ---- 6. 메인 패널 렌더링 및 정리 (alert-detail.js 연동) ----
function clearVisualEduPanel() {
  clearVisualEduTimers();
  visualEduCurrentAlert = null;
  const panel = document.getElementById("visualEduPanel");
  if (panel) {
    panel.innerHTML = "";
    panel.classList.add("hidden");
  }
}

function renderVisualEduPanel(alert) {
  const panel = document.getElementById("visualEduPanel");
  if (!panel) return;

  clearVisualEduTimers();

  if (!alert) {
    clearVisualEduPanel();
    return;
  }

  visualEduCurrentAlert = alert;
  const meta = getVisualEduMeta(alert);
  const isThresholdRule = meta.key === "bruteforce" || meta.key === "portscan" || meta.key === "c2_beacon";

  // 웹 공격은 X-Ray 기본 펼침, 임계치 기반 공격(bruteforce/portscan/c2_beacon)은 임계치 슬라이더 기본 펼침
  const xrayExpanded = !isThresholdRule;
  const thresholdExpanded = isThresholdRule;

  panel.innerHTML = `
    <div class="flex items-center justify-between gap-2">
      <h4 class="text-xs font-bold uppercase tracking-wider text-sky-400">✨ 시각적 공격 이해 (초보자 인터랙션)</h4>
      <span class="text-[11px] text-slate-500">클릭 1번으로 패킷·패턴·임계치 체험</span>
    </div>
    ${buildPacketStageCardHtml(alert, meta)}
    ${buildXrayCardHtml(alert, meta, xrayExpanded)}
    ${buildThresholdCardHtml(meta, thresholdExpanded)}
  `;
  panel.classList.remove("hidden");

  // [1순위-A] 3초 패킷 공격 재현 버튼 바인딩
  const btnReplay = document.getElementById("btnReplayPacketAnim");
  if (btnReplay) {
    btnReplay.addEventListener("click", () => {
      playPacketAttackAnimation(alert, meta);
    });
  }

  // [1순위-B] X-Ray 아코디언 토글 바인딩
  const btnToggleXray = document.getElementById("btnToggleXray");
  const xrayBody = document.getElementById("eduXrayBody");
  const xrayChevron = document.getElementById("eduXrayChevron");
  if (btnToggleXray && xrayBody) {
    btnToggleXray.addEventListener("click", () => {
      const nextOpen = xrayBody.classList.contains("hidden");
      xrayBody.classList.toggle("hidden", !nextOpen);
      btnToggleXray.setAttribute("aria-expanded", String(nextOpen));
      if (xrayChevron) xrayChevron.textContent = nextOpen ? "접기 ▾" : "펼치기 ▸";
    });
  }

  // [1순위-B] 마스킹 전/후 체험 스위치 바인딩
  const btnMask = document.getElementById("btnToggleMaskDemo");
  const maskDisplay = document.getElementById("eduMaskDemoDisplay");
  const maskNote = document.getElementById("eduMaskDemoNote");
  const maskLabel = document.getElementById("eduMaskSwitchLabel");
  const maskDot = document.getElementById("eduMaskSwitchDot");
  if (btnMask && maskDisplay && maskNote) {
    let isMaskOn = false;
    btnMask.addEventListener("click", () => {
      isMaskOn = !isMaskOn;
      btnMask.setAttribute("aria-checked", String(isMaskOn));
      maskDisplay.innerHTML = buildMaskDemoHtml(isMaskOn);
      if (isMaskOn) {
        btnMask.className = "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-600/25 hover:bg-emerald-600/35 text-emerald-200 border border-emerald-400/50 transition";
        if (maskDot) maskDot.className = "inline-block w-2 h-2 rounded-full bg-emerald-400";
        if (maskLabel) maskLabel.textContent = "마스킹 전/후 체험: ON (마스킹 보호)";
        maskNote.className = "text-[11px] text-emerald-300/90 leading-relaxed";
        maskNote.textContent = "✅ 마스킹 후: password=fake_demo_1234 → password=[MASKED] 로 치환해 공격 흔적은 살리고 민감 정보는 보호합니다.";
      } else {
        btnMask.className = "inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold bg-slate-800 hover:bg-slate-700 text-rose-200 border border-rose-500/40 transition";
        if (maskDot) maskDot.className = "inline-block w-2 h-2 rounded-full bg-rose-400";
        if (maskLabel) maskLabel.textContent = "마스킹 전/후 체험: OFF (원본 노출)";
        maskNote.className = "text-[11px] text-rose-300/90 leading-relaxed";
        maskNote.textContent = "⚠️ 마스킹 전: 로그에 가짜 예시 비밀번호(fake_demo_1234)·토큰(demo_tok_999)이 그대로 노출됩니다. 스위치를 켜 보세요!";
      }
    });
  }

  // [2순위] 임계치 체험 아코디언 토글 + 슬라이더 바인딩
  const btnToggleThreshold = document.getElementById("btnToggleThreshold");
  const thresholdBody = document.getElementById("eduThresholdBody");
  const thresholdChevron = document.getElementById("eduThresholdChevron");
  if (btnToggleThreshold && thresholdBody) {
    btnToggleThreshold.addEventListener("click", () => {
      const nextOpen = thresholdBody.classList.contains("hidden");
      thresholdBody.classList.toggle("hidden", !nextOpen);
      btnToggleThreshold.setAttribute("aria-expanded", String(nextOpen));
      if (thresholdChevron) thresholdChevron.textContent = nextOpen ? "접기 ▾" : "펼치기 ▸";
    });
  }

  const slider = document.getElementById("eduThresholdSlider");
  const btnResetThreshold = document.getElementById("btnResetThreshold");
  if (slider) {
    updateThresholdSimulation(slider.value, meta);
    slider.addEventListener("input", () => {
      updateThresholdSimulation(slider.value, meta);
    });
    if (btnResetThreshold) {
      btnResetThreshold.addEventListener("click", () => {
        slider.value = String(meta.defaultThreshold || 4);
        updateThresholdSimulation(slider.value, meta);
      });
    }
  }
}
