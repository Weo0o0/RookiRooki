// ==========================================
// 초보 관제사 교육용 모듈 (education.js)
// 1. 트리아지 연습 채점 & 해설 모드 (Mock 모드 전용)
// 2. 매칭된 Suricata 6종 커스텀 룰 원문 + 구문별 1줄 한글 해설
// 3. 단일 경보 관제 보고서(Markdown) 원클릭 복사 및 .md 다운로드
// ==========================================

// ---- 1. Suricata 커스텀 룰 6종 원문 및 구문별 해설 (rules/custom.rules 기준) ----
const SURICATA_CUSTOM_RULES = {
  1000001: {
    sid: 1000001,
    rev: 2,
    category: "sqli",
    title: "SQL Injection (HTTP URI)",
    mitre_id: "T1190",
    raw: 'alert http any any -> $HOME_NET any (msg:"MINI-SIEM SQLi attempt in HTTP URI"; flow:established,to_server; http.uri; pcre:"/[\\x27\\x22][\\s+]*(?:or|and|\\|\\|)[\\s+(\\/\\x27\\x22]|[\\x27\\x22][\\s+]*(?:--|#|\\/\\*)|union(?:[\\s+]|\\/\\*.*?\\*\\/)+(?:all(?:[\\s+]|\\/\\*.*?\\*\\/)+)?select/i"; classtype:web-application-attack; sid:1000001; rev:2; metadata:mini_siem_category sqli, mitre_technique T1190;)',
    tokens: [
      { token: "alert http any any -> $HOME_NET any", desc: "임의 출발지에서 내부 보호망($HOME_NET)으로 들어오는 모든 HTTP 트래픽을 검사해 경보를 발생시킵니다." },
      { token: "flow:established,to_server;", desc: "TCP 3-way 핸드셰이크가 완료된 세션 중 클라이언트에서 서버로 향하는 요청만 검사합니다." },
      { token: "http.uri;", desc: "URL 디코딩이 적용된 HTTP 요청 경로와 쿼리 문자열 영역을 검사 대상으로 지정합니다." },
      { token: 'pcre:"/.../i";', desc: "따옴표 뒤 OR/AND/주석(--, #, /*) 또는 UNION SELECT 구문을 대소문자 구분 없이 정규표현식으로 탐지합니다." },
      { token: "classtype:web-application-attack;", desc: "탐지 이벤트를 웹 애플리케이션 공격 유형으로 분류합니다." },
      { token: "sid:1000001; rev:2;", desc: "커스텀 SQLi 룰의 고유 번호(1000001)와 공백 없는 OR 우회를 보강한 2차 개정판(rev 2)입니다." },
      { token: "metadata:mini_siem_category sqli, mitre_technique T1190;", desc: "백엔드 파서가 카테고리(sqli)와 MITRE 기법(T1190)을 자동 매핑하도록 메타데이터를 붙입니다." }
    ]
  },
  1000002: {
    sid: 1000002,
    rev: 1,
    category: "xss",
    title: "Cross-Site Scripting (HTTP URI)",
    mitre_id: "T1189",
    raw: 'alert http any any -> $HOME_NET any (msg:"MINI-SIEM XSS attempt in HTTP URI"; flow:established,to_server; http.uri; pcre:"/<[\\s\\/]*(?:script|iframe|svg|img|body|object|embed)\\b|[\\s\\x22\\x27\\/]on[a-z]{3,20}[\\s+]*=|javascript[\\s+]*:/i"; classtype:web-application-attack; sid:1000002; rev:1; metadata:mini_siem_category xss, mitre_technique T1189;)',
    tokens: [
      { token: "alert http any any -> $HOME_NET any", desc: "임의 출발지에서 내부망($HOME_NET) 웹 서버로 향하는 모든 HTTP 요청을 검사해 경보를 생성합니다." },
      { token: "flow:established,to_server;", desc: "정상 연결이 수립된 세션에서 서버 방향으로 전송되는 HTTP 요청만 대상으로 합니다." },
      { token: "http.uri;", desc: "HTTP 요청 URI(경로 및 쿼리 파라미터)에 스크립트 삽입 패턴이 있는지 검사합니다." },
      { token: 'pcre:"/.../i";', desc: "<script>·<img>·<svg> 등 위험 태그, on*= 이벤트 핸들러, javascript: 스킴을 대소문자 무시 정규식으로 탐지합니다." },
      { token: "classtype:web-application-attack;", desc: "웹 애플리케이션 공격 유형으로 분류합니다." },
      { token: "sid:1000002; rev:1;", desc: "커스텀 XSS 탐지 룰의 고유 식별자(1000002)와 리비전 1을 의미합니다." },
      { token: "metadata:mini_siem_category xss, mitre_technique T1189;", desc: "카테고리(xss)와 MITRE ATT&CK 기법(T1189)을 경보 메타데이터로 지정합니다." }
    ]
  },
  1000003: {
    sid: 1000003,
    rev: 2,
    category: "bruteforce",
    title: "SSH Brute Force (victim-pc:22)",
    mitre_id: "T1110.001",
    raw: 'alert tcp any any -> 172.28.0.11 22 (msg:"MINI-SIEM SSH brute force - repeated connections to victim-pc:22"; flow:to_server; flags:S,12; threshold:type both, track by_src, count 4, seconds 60; classtype:attempted-user; sid:1000003; rev:2; metadata:mini_siem_category bruteforce, mitre_technique T1110.001;)',
    tokens: [
      { token: "alert tcp any any -> 172.28.0.11 22", desc: "임의 출발지에서 victim-pc(172.28.0.11)의 SSH 22번 포트로 향하는 TCP 패킷을 감시합니다." },
      { token: "flow:to_server;", desc: "클라이언트에서 SSH 서버 방향으로 전달되는 패킷만 검사합니다." },
      { token: "flags:S,12;", desc: "TCP SYN 플래그만 설정된 신규 연결 시작 패킷을 포착합니다(암호화된 SSH 대신 연결 횟수로 탐지)." },
      { token: "threshold:type both, track by_src, count 4, seconds 60;", desc: "동일 출발지 IP가 60초 안에 새 연결을 4회 이상 시도하면 60초당 경보 1건을 발생시킵니다." },
      { token: "classtype:attempted-user;", desc: "사용자 계정 권한 탈취 시도 유형으로 분류합니다." },
      { token: "sid:1000003; rev:2;", desc: "SSH 무차별 대입 룰 ID(1000003)와 임계치를 조정한 2차 개정판(rev 2)입니다." },
      { token: "metadata:mini_siem_category bruteforce, mitre_technique T1110.001;", desc: "카테고리(bruteforce)와 MITRE 비밀번호 추측 기법(T1110.001)을 연결합니다." }
    ]
  },
  1000004: {
    sid: 1000004,
    rev: 2,
    category: "portscan",
    title: "SYN Port Scan (Non-Service Ports)",
    mitre_id: "T1046",
    raw: 'alert tcp any any -> $HOME_NET ![22,80] (msg:"MINI-SIEM Port scan - many SYNs to non-service ports"; flow:to_server; flags:S,12; threshold:type both, track by_src, count 20, seconds 10; classtype:network-scan; sid:1000004; rev:2; metadata:mini_siem_category portscan, mitre_technique T1046;)',
    tokens: [
      { token: "alert tcp any any -> $HOME_NET ![22,80]", desc: "내부 보호망의 정상 서비스 포트(22, 80)를 제외한(!) 모든 TCP 포트로 가는 패킷을 감시합니다." },
      { token: "flow:to_server;", desc: "출발지에서 내부 대상 호스트로 향하는 연결 요청 방향만 확인합니다." },
      { token: "flags:S,12;", desc: "포트 열림 여부를 탐색하는 TCP SYN 스캔 패킷을 식별합니다." },
      { token: "threshold:type both, track by_src, count 20, seconds 10;", desc: "같은 출발지 IP에서 10초 내 비서비스 포트로 SYN이 20회 이상 발생하면 10초당 경보 1건을 띄웁니다." },
      { token: "classtype:network-scan;", desc: "네트워크 스캔·정찰 행위로 분류합니다." },
      { token: "sid:1000004; rev:2;", desc: "포트 스캔 룰 ID(1000004)와 리비전 2를 나타냅니다." },
      { token: "metadata:mini_siem_category portscan, mitre_technique T1046;", desc: "카테고리(portscan)와 MITRE 네트워크 서비스 탐색 기법(T1046)을 지정합니다." }
    ]
  },
  1000005: {
    sid: 1000005,
    rev: 1,
    category: "c2_beacon",
    title: "C2 Beacon (Repeated 8443/tcp)",
    mitre_id: "T1071.001",
    raw: 'alert tcp any any -> $HOME_NET 8443 (msg:"MINI-SIEM C2 beacon - repeated connections to 8443"; flow:to_server; flags:S,12; threshold:type both, track by_src, count 5, seconds 30; classtype:trojan-activity; sid:1000005; rev:1; metadata:mini_siem_category c2_beacon, mitre_technique T1071.001;)',
    tokens: [
      { token: "alert tcp any any -> $HOME_NET 8443", desc: "임의 출발지에서 내부망 8443/tcp 포트로 향하는 TCP 연결을 감시합니다." },
      { token: "flow:to_server;", desc: "8443 리스너(서버) 방향으로 전송되는 연결 패킷을 검사합니다." },
      { token: "flags:S,12;", desc: "주기적인 비콘 체크인마다 새로 수립되는 TCP SYN 패킷을 포착합니다." },
      { token: "threshold:type both, track by_src, count 5, seconds 30;", desc: "동일 출발지 IP가 30초 안에 8443 포트로 5회 이상 연결을 반복하면 30초당 1건의 경보를 생성합니다." },
      { token: "classtype:trojan-activity;", desc: "트로이목마·원격 제어(C2) 의심 활동으로 분류합니다." },
      { token: "sid:1000005; rev:1;", desc: "C2 비콘 탐지 룰 고유 번호(1000005)와 리비전 1을 표시합니다." },
      { token: "metadata:mini_siem_category c2_beacon, mitre_technique T1071.001;", desc: "카테고리(c2_beacon)와 MITRE 웹 프로토콜 C2 기법(T1071.001)을 매핑합니다." }
    ]
  },
  1000006: {
    sid: 1000006,
    rev: 1,
    category: "ssrf",
    title: "SSRF Internal URL (/fetch?)",
    mitre_id: "T1190",
    raw: 'alert http any any -> $HOME_NET any (msg:"MINI-SIEM SSRF internal URL in fetch parameter"; flow:established,to_server; http.uri; content:"/fetch?"; startswith; nocase; pcre:"/[?&]url=(?:https?|file|gopher)(?::|%3a)(?:\\/|%2f){2}(?:[^\\/@?\\x23]*@)?(?:172\\.28\\.|127\\.|localhost|10\\.|192\\.168\\.|169\\.254\\.)/i"; classtype:web-application-attack; sid:1000006; rev:1; metadata:mini_siem_category ssrf, mitre_technique T1190;)',
    tokens: [
      { token: "alert http any any -> $HOME_NET any", desc: "임의 출발지에서 내부 보호망($HOME_NET)으로 들어오는 HTTP 요청을 검사합니다." },
      { token: "flow:established,to_server;", desc: "정상 수립된 TCP 세션의 클라이언트→서버 방향 요청만 대상으로 합니다." },
      { token: "http.uri;", desc: "HTTP 요청의 경로와 쿼리 문자열(디코딩된 URI) 전체를 검사합니다." },
      { token: 'content:"/fetch?"; startswith; nocase;', desc: "URI가 대소문자 구분 없이 /fetch?로 시작하는 요청만 1차로 빠르게 필터링합니다." },
      { token: 'pcre:"/.../i";', desc: "url= 파라미터에 http/https/file/gopher 스킴과 내부망 주소(172.28., 127., localhost, 10., 192.168., 169.254.)가 포함된 SSRF 요청을 탐지합니다." },
      { token: "classtype:web-application-attack;", desc: "웹 애플리케이션 공격 유형으로 분류합니다." },
      { token: "sid:1000006; rev:1;", desc: "SSRF 탐지 룰 고유 식별자(1000006)와 리비전 1을 뜻합니다." },
      { token: "metadata:mini_siem_category ssrf, mitre_technique T1190;", desc: "카테고리(ssrf)와 MITRE 공개 애플리케이션 악용 기법(T1190)을 연결합니다." }
    ]
  }
};

// ---- 2. 트리아지 연습 채점 모드 상태 ----
let isPracticeMode = false;
const practiceResults = new Map(); // alertId(string) -> { alertId, submitted, expected, isCorrect, explanation, signature, category }
let lastPracticeFeedback = null;   // 최근 채점 피드백 객체 (FP 숨김으로 상세 패널이 닫혀도 유지)

function safeDecodeUrl(rawUrl) {
  const str = String(rawUrl || "");
  try {
    return decodeURIComponent(str.replace(/\+/g, " "));
  } catch (_) {
    return str.replace(/\+/g, " ");
  }
}

function isNormalSearchFalsePositive(alert) {
  const cat = String(alert?.category || "").toLowerCase();
  const sid = Number(alert?.sid);
  const rawUrl = String(alert?.raw_url || "");
  const decoded = safeDecodeUrl(rawUrl).toLowerCase();

  // 실제 녹화(172.28.0.50) 및 합성 5일(172.28.0.51) 데이터셋의 알려진 오탐 패턴:
  // /search?q=european+union+select+committee (따옴표/주석/FROM 절 없는 일반 영어 문장 검색)
  if ((cat === "sqli" || sid === 1000001) && decoded.startsWith("/search?")) {
    if (decoded.includes("european union select committee")) {
      return true;
    }
    const hasSqlMeta = /['"]|--|#|\/\*|\bfrom\b|\bsleep\s*\(|\b1\s*=\s*1\b|\|\|/i.test(decoded);
    if (!hasSqlMeta && /\bunion\s+select\b/i.test(decoded)) {
      return true;
    }
  }
  return false;
}

function evaluatePracticeAlert(alert) {
  const cat = String(alert?.category || "").toLowerCase();
  const status = alert?.http_status;
  const isConfirmed = Boolean(alert?.is_confirmed_risk);

  if (isNormalSearchFalsePositive(alert)) {
    return {
      expectedVerdict: "FP",
      explanation:
        "요청 URL에 따옴표(')·주석(--) 등 SQL 인젝션 문법이 없는 일반 검색어('european union select committee')입니다. /search는 항상 HTTP 200을 반환하므로 SEV1 격상만으로 침투로 보지 않고 오탐(FP)으로 판정합니다."
    };
  }

  if (cat === "sqli") {
    if (status === 200 || isConfirmed) {
      return {
        expectedVerdict: "TP",
        explanation:
          "URL에 따옴표·OR·UNION 등 실제 SQL 인젝션 구문이 포함되었고 서버가 HTTP 200으로 응답했습니다. 인증 우회나 데이터 조회 성공이 의심되는 확정 위험 정탐(TP)입니다."
      };
    }
    if (status === 403 || status === 404) {
      return {
        expectedVerdict: "TP",
        explanation:
          `요청에 명확한 SQL 인젝션 공격 구문이 포함되어 있어 정탐(TP)입니다. HTTP ${status} 응답으로 실제 침투는 성립하지 않았으므로 오탐(FP)이 아닌 차단·미성립 정탐(SEV3)으로 분류합니다.`
      };
    }
    return {
      expectedVerdict: "TP",
      explanation:
        "SQL 인젝션 시그니처 구문이 확인된 공격 시도(TP)입니다. 웹 접근 로그와 DB 조회 이력을 추가로 확인하세요."
    };
  }

  if (cat === "xss") {
    if (status === 200 || isConfirmed) {
      return {
        expectedVerdict: "TP",
        explanation:
          "<script> 태그·이벤트 핸들러 등 XSS 페이로드가 포함되었고 HTTP 200으로 응답했습니다. 실제 공격 시도(TP)로 판정하고 응답 본문에 HTML 이스케이프가 적용됐는지 점검해야 합니다."
      };
    }
    if (status === 403 || status === 404) {
      return {
        expectedVerdict: "TP",
        explanation:
          `명확한 XSS 공격 페이로드가 담긴 요청이므로 정탐(TP)입니다. HTTP ${status} 응답으로 실행은 차단·미성립되어 피해는 없었으므로 SEV3 모니터링 수준으로 기록합니다.`
      };
    }
    return {
      expectedVerdict: "TP",
      explanation:
        "스크립트 삽입(XSS) 시그니처가 탐지된 공격 시도(TP)입니다. 응답 상태코드와 반사 여부를 함께 검토하세요."
    };
  }

  if (cat === "ssrf") {
    if (status === 200 || isConfirmed) {
      return {
        expectedVerdict: "TP",
        explanation:
          "/fetch?url= 파라미터로 내부망 주소(172.28.x.x 등)를 요청했고 서버가 HTTP 200으로 응답했습니다. 서버가 내부 리소스를 대신 조회한 확정 위험 정탐(TP)입니다."
      };
    }
    if (status === 403 || status === 404) {
      return {
        expectedVerdict: "TP",
        explanation:
          `/fetch?url= 파라미터로 내부망 주소를 노린 SSRF 공격 시도가 명확하므로 정탐(TP)입니다. HTTP ${status} 응답으로 내부 접속은 거절·미성립되었으나 출발지 IP 추적이 필요합니다.`
      };
    }
    return {
      expectedVerdict: "TP",
      explanation:
        "내부망 주소 조회를 시도한 SSRF 경보(TP)입니다. 허가된 내부 헬스체크가 아니라면 공격 시도로 기록하세요."
    };
  }

  if (cat === "bruteforce") {
    return {
      expectedVerdict: "TP",
      explanation:
        "동일 출발지가 victim-pc(22번 포트)로 60초 내 4회 이상 반복 접속해 SSH 무차별 대입 임계치를 초과했습니다. 허가된 관리자 작업이 아니라면 정탐(TP)이며 auth.log에서 로그인 성공 여부를 확인하세요."
    };
  }

  if (cat === "portscan") {
    return {
      expectedVerdict: "TP",
      explanation:
        "서비스 포트(22, 80) 외 다수 포트로 10초 내 20회 이상 SYN 패킷을 전송한 네트워크 정찰 활동(TP)입니다. 직접 피해 단계는 아니므로 격리 대신 후속 침투 시도를 모니터링합니다."
    };
  }

  if (cat === "c2_beacon") {
    return {
      expectedVerdict: "TP",
      explanation:
        "동일 출발지가 8443/tcp 포트로 30초 내 5회 이상 주기적 연결을 시도해 C2 비콘 임계치를 초과했습니다. 정상 모니터링 헬스체크가 아니라면 정탐(TP)으로 분류하고 세션을 점검하세요."
    };
  }

  return {
    expectedVerdict: "TP",
    explanation:
      "탐지 시그니처와 출발지·목적지 행위를 기준으로 정탐(TP) 여부를 판단하고, 정상 업무 트래픽 근거가 명확할 때만 오탐(FP)으로 분류하세요."
  };
}

function getPracticeStats() {
  const total = Array.isArray(MOCK_ALERTS) ? MOCK_ALERTS.length : 0;
  const completed = practiceResults.size;
  let correct = 0;
  practiceResults.forEach(item => {
    if (item.isCorrect) correct += 1;
  });
  const accuracy = completed > 0 ? Math.round((correct / completed) * 100) : null;
  return { total, completed, correct, wrong: completed - correct, accuracy };
}

function buildFeedbackCardHtml(feedback, options = {}) {
  const { showIncludeFpShortcut = false } = options;
  if (!feedback) return "";

  if (feedback.status === "UNREVIEWED") {
    return `
      <div class="rounded-lg border border-amber-500/40 bg-amber-950/30 p-3 text-xs space-y-1">
        <div class="font-bold text-amber-300">💡 아직 '보류(미확정)' 상태입니다</div>
        <p class="text-slate-200 leading-relaxed">${escapeHtml(feedback.explanation)}</p>
      </div>
    `;
  }

  const isCorrect = Boolean(feedback.isCorrect);
  const borderClass = isCorrect
    ? "border-emerald-500/40 bg-emerald-950/30"
    : "border-amber-500/40 bg-amber-950/30";
  const titleClass = isCorrect ? "text-emerald-300" : "text-amber-300";
  const titleText = isCorrect ? "✅ 정답!" : "💡 다시 확인해 보세요";
  const submittedLabel = getVerdictLabel(feedback.submitted);
  const expectedLabel = getVerdictLabel(feedback.expected);

  const fpShortcutHtml = showIncludeFpShortcut
    ? `<div class="pt-1 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/70">
         <span class="text-[11px] text-slate-400">오탐(FP)으로 저장되어 기본 목록에서 숨겨졌습니다.</span>
         <button type="button" data-action="enable-include-fp" class="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-sky-300 text-[11px] font-semibold transition">오탐 포함해서 보기 켜기</button>
       </div>`
    : "";

  return `
    <div class="rounded-lg border ${borderClass} p-3 text-xs space-y-1.5">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <span class="font-bold ${titleClass}">${escapeHtml(titleText)}</span>
        <span class="text-[11px] font-mono text-slate-300">
          경보 #${escapeHtml(feedback.alertId)} · 제출: ${escapeHtml(submittedLabel)}(${escapeHtml(feedback.submitted)}) / 권장: ${escapeHtml(expectedLabel)}(${escapeHtml(feedback.expected)})
        </span>
      </div>
      <p class="text-slate-200 leading-relaxed">${escapeHtml(feedback.explanation)}</p>
      ${fpShortcutHtml}
    </div>
  `;
}

function bindFeedbackShortcuts(container) {
  if (!container) return;
  const btn = container.querySelector('[data-action="enable-include-fp"]');
  if (!btn) return;
  btn.addEventListener("click", () => {
    const toggle = document.getElementById("includeFpToggle");
    if (toggle && !toggle.checked) {
      toggle.checked = true;
      refreshAlertListForFilterChange();
    }
  });
}

function clearDetailPracticeFeedback() {
  const banner = document.getElementById("practiceFeedbackBanner");
  if (banner) {
    banner.innerHTML = "";
    banner.classList.add("hidden");
  }
}

function clearPersistentPracticeFeedback() {
  const persistent = document.getElementById("practicePersistentBanner");
  if (persistent) {
    persistent.innerHTML = "";
    persistent.classList.add("hidden");
  }
}

function renderDetailPracticeFeedback(alert) {
  const banner = document.getElementById("practiceFeedbackBanner");
  if (!banner) return;

  if (isLiveMode || !isPracticeMode || !alert) {
    clearDetailPracticeFeedback();
    return;
  }

  clearPersistentPracticeFeedback();

  const alertKey = String(alert.id);
  const feedback =
    practiceResults.get(alertKey) ||
    (lastPracticeFeedback && String(lastPracticeFeedback.alertId) === alertKey ? lastPracticeFeedback : null);

  if (!feedback) {
    banner.innerHTML = `
      <div class="rounded-lg border border-indigo-500/30 bg-indigo-950/20 px-3 py-2 text-[11px] text-indigo-200">
        🎓 연습 채점 모드 활성화됨 · 판정(TP 또는 FP)을 선택하고 <strong>트리아지 결과 저장</strong>을 누르면 즉시 채점과 해설이 표시됩니다.
      </div>
    `;
    banner.classList.remove("hidden");
    return;
  }

  banner.innerHTML = buildFeedbackCardHtml(feedback);
  banner.classList.remove("hidden");
}

function updatePracticeUI() {
  const bar = document.getElementById("practiceControlBar");
  const toggleBtn = document.getElementById("btnTogglePracticeMode");
  const resetBtn = document.getElementById("btnResetPractice");
  const summaryEl = document.getElementById("practiceSummaryBadge");
  const hintEl = document.getElementById("practiceDatasetHint");
  if (!bar || !toggleBtn || !resetBtn || !summaryEl) return;

  if (isLiveMode) {
    bar.classList.add("hidden");
    clearDetailPracticeFeedback();
    clearPersistentPracticeFeedback();
    return;
  }

  bar.classList.remove("hidden");
  toggleBtn.setAttribute("aria-pressed", String(isPracticeMode));

  if (isPracticeMode) {
    toggleBtn.textContent = "🎓 연습 채점 모드: ON";
    toggleBtn.className = "px-3 py-1.5 rounded-lg text-xs font-bold bg-emerald-600 hover:bg-emerald-500 text-white border border-emerald-400/50 transition";
    resetBtn.classList.remove("hidden");
    summaryEl.classList.remove("hidden");

    const stats = getPracticeStats();
    const accText = stats.accuracy === null ? "-" : `${stats.accuracy}%`;
    summaryEl.textContent = `연습 진행률: ${stats.completed}/${stats.total} 완료 · 정확도 ${accText} (정답 ${stats.correct} / 오답 ${stats.wrong})`;

    if (hintEl) {
      const ds = document.getElementById("mockDataset")?.value || "sample";
      hintEl.textContent = ds === "sample"
        ? "팁: 오탐(FP) 사례까지 연습하려면 데이터셋을 '실제 녹화 181건' 또는 '합성 5일 197건'으로 전환해 보세요."
        : "팁: 정상 검색어 오탐(172.28.0.50/51 · european union select committee)과 실제 공격을 구분해 보세요.";
      hintEl.classList.remove("hidden");
    }
  } else {
    toggleBtn.textContent = "🎓 연습 채점 모드: OFF";
    toggleBtn.className = "px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition";
    resetBtn.classList.toggle("hidden", practiceResults.size === 0);
    summaryEl.classList.add("hidden");
    if (hintEl) hintEl.classList.add("hidden");
    clearDetailPracticeFeedback();
    clearPersistentPracticeFeedback();
  }
}

function gradePracticeSubmission(alert, submittedVerdict) {
  if (isLiveMode || !isPracticeMode || !alert) return;

  const alertKey = String(alert.id);
  const verdict = String(submittedVerdict || "UNREVIEWED").toUpperCase();

  if (verdict !== "TP" && verdict !== "FP") {
    lastPracticeFeedback = {
      alertId: alert.id,
      status: "UNREVIEWED",
      submitted: verdict,
      expected: null,
      isCorrect: false,
      explanation: "판정을 TP(정탐) 또는 FP(오탐)로 선택한 뒤 '트리아지 결과 저장'을 누르면 즉시 채점과 근거 해설이 표시됩니다."
    };
    const stillVisible = alertsData.some(a => String(a.id) === alertKey);
    if (stillVisible) {
      renderDetailPracticeFeedback(alert);
    }
    updatePracticeUI();
    return;
  }

  const evalInfo = evaluatePracticeAlert(alert);
  const isCorrect = verdict === evalInfo.expectedVerdict;
  const feedback = {
    alertId: alert.id,
    status: "GRADED",
    submitted: verdict,
    expected: evalInfo.expectedVerdict,
    isCorrect,
    explanation: evalInfo.explanation,
    signature: alert.signature || "",
    category: alert.category || ""
  };

  practiceResults.set(alertKey, feedback);
  lastPracticeFeedback = feedback;
  updatePracticeUI();

  const stillVisible = alertsData.some(a => String(a.id) === alertKey);
  if (stillVisible && String(selectedAlertId) === alertKey) {
    renderDetailPracticeFeedback(alert);
  } else {
    // 오탐(FP)으로 저장되어 기본 목록에서 숨겨진 경우에도 채점 결과와 해설을 즉시 표시
    const persistent = document.getElementById("practicePersistentBanner");
    if (persistent) {
      persistent.innerHTML = buildFeedbackCardHtml(feedback, {
        showIncludeFpShortcut: verdict === "FP" && !shouldIncludeFp()
      });
      persistent.classList.remove("hidden");
      bindFeedbackShortcuts(persistent);
    }
  }

  renderAlertTable();
  const toastPrefix = isCorrect ? "✅ 정답!" : "💡 다시 확인해 보세요";
  showTriageToast(`${toastPrefix} (경보 #${alert.id} · 권장: ${getVerdictLabel(evalInfo.expectedVerdict)})`, !isCorrect);
}

function getPracticeRowBadgeHtml(alertId) {
  if (isLiveMode || !isPracticeMode) return "";
  const rec = practiceResults.get(String(alertId));
  if (!rec) return "";
  if (rec.isCorrect) {
    return `<span class="inline-flex mt-1 ml-1 px-1.5 py-0.5 rounded border text-[10px] font-bold bg-emerald-500/20 text-emerald-300 border-emerald-500/40">✅ 정답</span>`;
  }
  return `<span class="inline-flex mt-1 ml-1 px-1.5 py-0.5 rounded border text-[10px] font-bold bg-amber-500/20 text-amber-300 border-amber-500/40">💡 재확인</span>`;
}

function togglePracticeMode() {
  if (isLiveMode) return;
  isPracticeMode = !isPracticeMode;
  updatePracticeUI();
  renderAlertTable();
  if (selectedAlertId !== null) {
    const current = alertsData.find(a => String(a.id) === String(selectedAlertId));
    if (current) renderDetailPracticeFeedback(current);
  }
  const msg = isPracticeMode
    ? "🎓 트리아지 연습 채점 모드가 켜졌습니다. 경보를 선택해 판정(TP/FP) 후 저장해 보세요."
    : "🎓 트리아지 연습 채점 모드를 종료했습니다.";
  setStatus(msg);
}

async function resetPracticeSession() {
  if (isLiveMode) return;
  practiceResults.clear();
  lastPracticeFeedback = null;
  clearDetailPracticeFeedback();
  clearPersistentPracticeFeedback();

  const currentDataset = document.getElementById("mockDataset")?.value || "sample";
  const prevSelectedId = selectedAlertId;
  setMockDataset(currentDataset);
  await fetchDashboardData();

  if (prevSelectedId !== null) {
    const restored = alertsData.find(a => String(a.id) === String(prevSelectedId));
    if (restored) {
      selectedAlertId = String(restored.id);
      renderAlertTable();
      renderDetailPanel(restored);
    }
  }

  updatePracticeUI();
  const msg = "🔄 연습 채점 기록과 현재 Mock 데이터셋의 트리아지 상태를 초기화했습니다.";
  setStatus(msg);
  showTriageToast(msg);
}

function onEducationDatasetChanged() {
  practiceResults.clear();
  lastPracticeFeedback = null;
  clearDetailPracticeFeedback();
  clearPersistentPracticeFeedback();
  updatePracticeUI();
}

function onEducationModeChanged() {
  if (isLiveMode) {
    clearDetailPracticeFeedback();
    clearPersistentPracticeFeedback();
  }
  updatePracticeUI();
}

// ---- 3. 매칭된 Suricata 룰 원문 + 구문별 1줄 한글 해설 렌더링 ----
function getMatchedSuricataRule(alert) {
  if (!alert) return null;
  const sidNum = Number(alert.sid);
  if (Number.isInteger(sidNum) && SURICATA_CUSTOM_RULES[sidNum]) {
    return SURICATA_CUSTOM_RULES[sidNum];
  }
  return null;
}

function clearSuricataRulePanel() {
  const panel = document.getElementById("suricataRulePanel");
  const container = document.getElementById("suricataRuleContainer");
  if (container) {
    while (container.firstChild) {
      container.removeChild(container.firstChild);
    }
  }
  if (panel) panel.classList.add("hidden");
}

function renderSuricataRulePanel(alert) {
  const panel = document.getElementById("suricataRulePanel");
  const container = document.getElementById("suricataRuleContainer");
  if (!panel || !container) return;

  while (container.firstChild) {
    container.removeChild(container.firstChild);
  }

  const rule = getMatchedSuricataRule(alert);
  if (!rule) {
    panel.classList.add("hidden");
    return;
  }

  panel.classList.remove("hidden");

  const card = document.createElement("div");
  card.className = "bg-slate-950 border border-slate-800 rounded-lg p-2.5 space-y-2";

  // 헤더: 룰 제목 + SID/rev 배지 + 원문 복사 버튼
  const header = document.createElement("div");
  header.className = "flex items-center justify-between gap-2";

  const titleWrap = document.createElement("div");
  titleWrap.className = "flex flex-wrap items-center gap-1.5";

  const titleSpan = document.createElement("span");
  titleSpan.className = "font-semibold text-violet-300 text-[11px]";
  titleSpan.textContent = rule.title;
  titleWrap.appendChild(titleSpan);

  const sidBadge = document.createElement("span");
  sidBadge.className = "px-1.5 py-0.2 rounded text-[10px] font-mono bg-slate-800 text-slate-300 border border-slate-700";
  sidBadge.textContent = `SID ${rule.sid} · rev ${rule.rev}`;
  titleWrap.appendChild(sidBadge);

  header.appendChild(titleWrap);

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "px-2 py-0.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded text-[11px] transition shrink-0";
  copyBtn.textContent = "룰 복사";
  copyBtn.addEventListener("click", async () => {
    const ok = await copyTextToClipboard(rule.raw);
    if (ok) {
      copyBtn.textContent = "복사됨!";
      setTimeout(() => { copyBtn.textContent = "룰 복사"; }, 1200);
    } else {
      setStatus("클립보드 복사 권한이 차단되어 있습니다.", true);
    }
  });
  header.appendChild(copyBtn);
  card.appendChild(header);

  // Suricata 룰 원문 코드 블록
  const codeBlock = document.createElement("code");
  codeBlock.className = "block font-mono text-[11px] text-violet-200/90 break-all bg-slate-900/70 p-2 rounded border border-slate-800/80 leading-relaxed";
  codeBlock.textContent = rule.raw;
  card.appendChild(codeBlock);

  // 구문별 1줄 한글 해설 테이블 (분석 명령어 토큰 해설 UI와 통일된 디자인)
  if (Array.isArray(rule.tokens) && rule.tokens.length > 0) {
    const table = document.createElement("table");
    table.className = "w-full text-[10px] border-collapse mt-1 border border-slate-800";

    const thead = document.createElement("thead");
    const trHead = document.createElement("tr");
    trHead.className = "bg-slate-900/80 text-slate-400 border-b border-slate-800";

    const thTok = document.createElement("th");
    thTok.className = "text-left py-1 px-2 font-medium w-2/5";
    thTok.textContent = "룰 구문";
    trHead.appendChild(thTok);

    const thDesc = document.createElement("th");
    thDesc.className = "text-left py-1 px-2 font-medium";
    thDesc.textContent = "한글 해설";
    trHead.appendChild(thDesc);

    thead.appendChild(trHead);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    rule.tokens.forEach(tok => {
      const tr = document.createElement("tr");
      tr.className = "border-b border-slate-800/50 hover:bg-slate-900/30";

      const tdTok = document.createElement("td");
      tdTok.className = "py-1 px-2 font-mono text-violet-300 break-all align-top";
      tdTok.textContent = tok.token || "";
      tr.appendChild(tdTok);

      const tdDesc = document.createElement("td");
      tdDesc.className = "py-1 px-2 text-slate-300 leading-relaxed align-top";
      tdDesc.textContent = tok.desc || "";
      tr.appendChild(tdDesc);

      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    card.appendChild(table);
  }

  container.appendChild(card);
}

// ---- 4. 단일 경보 원클릭 관제 보고서(Markdown) 복사 및 .md 다운로드 ----
function maskSensitiveUrlForReport(rawUrl) {
  if (!rawUrl || rawUrl === "-") return "-";
  return String(rawUrl).replace(
    /([?&](?:password|passwd|pwd|token|secret|api_key|apikey|access_token)=)([^&#\s]+)/gi,
    (_, prefix, val) => (val === "[MASKED]" ? `${prefix}[MASKED]` : `${prefix}[MASKED]`)
  );
}

async function copyTextToClipboard(text) {
  if (!text) return false;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (_) {
      // HTTP 환경이나 권한 제한 시 fallback 시도
    }
  }
  try {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.top = "-9999px";
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(textarea);
    return Boolean(ok);
  } catch (_) {
    return false;
  }
}

function getSelectedAlertSnapshotForReport() {
  if (selectedAlertId === null) return null;
  const alert = alertsData.find(a => String(a.id) === String(selectedAlertId));
  if (!alert) return null;

  // 현재 상세 패널 입력 폼에 작성 중인 최신 트리아지 값을 반영
  return {
    ...alert,
    verdict: document.getElementById("triageVerdict")?.value || alert.verdict || "UNREVIEWED",
    confidence: document.getElementById("triageConfidence")?.value || alert.confidence || "MEDIUM",
    analyst: document.getElementById("triageAnalyst")?.value.trim() ?? (alert.analyst || ""),
    action_status: document.getElementById("triageActionStatus")?.value || alert.action_status || "NONE",
    observation: document.getElementById("triageObservation")?.value.trim() ?? (alert.observation || ""),
    assessment: document.getElementById("triageAssessment")?.value.trim() ?? (alert.assessment || "")
  };
}

function buildSingleAlertMarkdownReport(alert) {
  const nowStr = new Date().toLocaleString("ko-KR");
  const groups = extractPlaybookGroups(alert);
  const pb = alert.playbook || {};
  const matchedRule = getMatchedSuricataRule(alert);
  const maskedUrl = maskSensitiveUrlForReport(alert.raw_url);
  const verdict = alert.verdict || "UNREVIEWED";
  const confidence = alert.confidence || "MEDIUM";
  const actionStatus = alert.action_status || "NONE";
  const analyst = alert.analyst || "미지정";

  let md = `# 침해사고 관제 보고서 (경보 #${alert.id ?? "-"})\n\n`;
  md += `- **작성 시각**: ${nowStr}\n`;
  md += `- **탐지 시그니처**: ${alert.signature || "-"}\n`;
  md += `- **실습망 대역**: 172.28.0.0/24\n\n`;

  md += `## 1. 경보 핵심 정보\n\n`;
  md += `| 항목 | 내용 |\n`;
  md += `|---|---|\n`;
  md += `| **경보 ID** | \`#${alert.id ?? "-"}\` |\n`;
  md += `| **발생 시각** | ${alert.timestamp || "-"} |\n`;
  md += `| **심각도** | **${alert.severity || "SEV4"}**${alert.is_confirmed_risk ? " (확정 위험 격상)" : ""} |\n`;
  md += `| **카테고리** | ${String(alert.category || "-").toUpperCase()} |\n`;
  md += `| **Suricata SID** | \`${alert.sid ?? "-"}\` |\n`;
  md += `| **MITRE ATT&CK** | ${alert.mitre_id || "-"} |\n`;
  md += `| **출발지 IP** | \`${alert.src_ip || "-"}\` |\n`;
  md += `| **도착지 IP·포트** | \`${alert.dest_ip || "-"}:${alert.dest_port ?? "-"}\` |\n`;
  md += `| **HTTP 상태코드** | ${alert.http_status ?? "-"} |\n`;
  md += `| **마스킹된 URL** | \`${maskedUrl}\` |\n\n`;

  md += `## 2. 분석가 트리아지 (Fact vs Assessment)\n\n`;
  md += `| 항목 | 내용 |\n`;
  md += `|---|---|\n`;
  md += `| **판정 (Verdict)** | **${getVerdictLabel(verdict)} (${verdict})** |\n`;
  md += `| **신뢰도 (Confidence)** | ${confidence} |\n`;
  md += `| **담당자 (Analyst)** | ${analyst} |\n`;
  md += `| **조치 상태 (Action)** | ${getActionStatusLabel(actionStatus)} (${actionStatus}) |\n\n`;
  md += `### 관찰된 사실 (Observation / Fact)\n`;
  md += `${alert.observation || "_작성된 관찰 사실 없음_"}\n\n`;
  md += `### 분석가 추정 (Assessment)\n`;
  md += `${alert.assessment || "_작성된 분석가 추정 없음_"}\n\n`;

  if (matchedRule) {
    md += `## 3. 매칭된 Suricata 탐지 룰\n\n`;
    md += `- **룰 정보**: ${matchedRule.title} (SID ${matchedRule.sid}, rev ${matchedRule.rev})\n\n`;
    md += `\`\`\`suricata\n${matchedRule.raw}\n\`\`\`\n\n`;
  }

  md += `## ${matchedRule ? "4" : "3"}. 대응 플레이북 요약 (수동 적용 안내)\n\n`;
  md += `- **플레이북**: ${pb.name || "기본 대응 안내"}\n`;
  if (pb.preserve_evidence_first) {
    md += `- **증거 보존 우선**: ${pb.preserve_evidence_first}\n`;
  }
  md += `\n`;

  if (groups.length === 0) {
    md += `_등록된 대응 명령어 없음_\n`;
  } else {
    groups.forEach(g => {
      md += `### ${g.env}\n`;
      md += `\`\`\`bash\n`;
      md += `# [검증]\n${g.verify || "명령어 없음"}\n\n`;
      md += `# [차단]\n${g.block || "명령어 없음"}\n\n`;
      md += `# [롤백]\n${g.rollback || "명령어 없음"}\n`;
      md += `\`\`\`\n\n`;
    });
  }

  return md.trimEnd() + "\n";
}

async function copySingleAlertReport() {
  const snapshot = getSelectedAlertSnapshotForReport();
  if (!snapshot) {
    setStatus("🔴 보고서를 복사할 경보를 먼저 선택하세요.", true);
    return;
  }

  const md = buildSingleAlertMarkdownReport(snapshot);
  const ok = await copyTextToClipboard(md);
  const btn = document.getElementById("btnCopySingleReport");

  if (ok) {
    if (btn) {
      btn.textContent = "✅ 복사됨!";
      setTimeout(() => { btn.textContent = "📄 보고서 복사(MD)"; }, 1500);
    }
    const msg = `경보 #${snapshot.id} 관제 보고서(Markdown)를 클립보드에 복사했습니다.`;
    setStatus(`✅ ${msg}`);
    showTriageToast(msg);
  } else {
    const msg = "클립보드 복사 권한이 차단되어 있습니다. '보고서 저장(.md)' 버튼을 이용해 주세요.";
    setStatus(`🔴 ${msg}`, true);
    showTriageToast(msg, true);
  }
}

function downloadSingleAlertReport() {
  const snapshot = getSelectedAlertSnapshotForReport();
  if (!snapshot) {
    setStatus("🔴 보고서를 저장할 경보를 먼저 선택하세요.", true);
    return;
  }

  const md = buildSingleAlertMarkdownReport(snapshot);
  const safeId = String(snapshot.id ?? "unknown").replace(/[^a-zA-Z0-9_-]/g, "_");
  const filename = `incident_report_alert_${safeId}.md`;

  const blob = new Blob([md], { type: "text/markdown;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);

  const msg = `관제 보고서(${filename})를 다운로드했습니다.`;
  setStatus(`✅ ${msg}`);
  showTriageToast(msg);
}

// ---- 5. 교육 모듈 이벤트 핸들러 초기화 ----
function initEducationHandlers() {
  document.getElementById("btnTogglePracticeMode")?.addEventListener("click", togglePracticeMode);
  document.getElementById("btnResetPractice")?.addEventListener("click", resetPracticeSession);
  document.getElementById("btnCopySingleReport")?.addEventListener("click", copySingleAlertReport);
  document.getElementById("btnDownloadSingleReport")?.addEventListener("click", downloadSingleAlertReport);
  updatePracticeUI();
}
