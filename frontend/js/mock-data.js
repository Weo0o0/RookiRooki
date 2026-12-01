// ==========================================
// Mock 샘플 경보 및 데모 데이터셋 관리 (mock-data.js)
// - 기본 샘플 12건(MOCK_ALERTS)과 카테고리별 대응 플레이북/분석 명령 정의
// - mock_demo_data.js(window.DEMO_REAL_ALERTS / window.DEMO_SYNTHETIC_ALERTS)와 결합하여
//   기본 샘플 / 실제 녹화 181건 / 합성 5일 197건 데이터셋 전환 지원
// ==========================================

function makeMockPlaybook(name, blockLinux, verifyLinux, rollbackLinux, blockUfw, verifyUfw, rollbackUfw, analysis) {
  return {
    name,
    preserve_evidence_first: "차단 전 관련 로그(eve.json, 웹/SSH 로그)와 패킷을 먼저 보존하세요.",
    actions: {
      linux: { verify: verifyLinux, block: blockLinux, rollback: rollbackLinux },
      ufw: { verify: verifyUfw, block: blockUfw, rollback: rollbackUfw }
    },
    analysis: Array.isArray(analysis) ? analysis : []
  };
}

const MOCK_ALERTS = [
  {
    id: 1,
    timestamp: "2026-11-24T13:01:12Z",
    sid: 1000001,
    category: "sqli",
    signature: "CUSTOM SQLi Union/Boolean Injection Detected",
    mitre_id: "T1190",
    src_ip: "172.28.0.100",
    dest_ip: "172.28.0.10",
    dest_port: 80,
    http_status: 200,
    severity: "SEV1",
    is_confirmed_risk: true,
    pii_masked: true,
    raw_url: "/api/user?id=1' OR '1'='1&token=[MASKED]",
    verdict: "UNREVIEWED",
    observation: "",
    assessment: "",
    confidence: "MEDIUM",
    playbook: makeMockPlaybook(
      "SQL Injection 대응",
      "sudo iptables -A INPUT -s {{SRC_IP}} -d {{DEST_IP}} -p tcp --dport {{DEST_PORT}} -j DROP",
      "sudo iptables -L INPUT -n -v | grep {{SRC_IP}}",
      "sudo iptables -D INPUT -s {{SRC_IP}} -d {{DEST_IP}} -p tcp --dport {{DEST_PORT}} -j DROP",
      "sudo ufw deny from {{SRC_IP}} to {{DEST_IP}} port {{DEST_PORT}}",
      "sudo ufw status numbered | grep {{SRC_IP}}",
      "sudo ufw delete deny from {{SRC_IP}} to {{DEST_IP}} port {{DEST_PORT}}"
    )
  },
  {
    id: 2,
    timestamp: "2026-11-24T13:03:45Z",
    sid: 1000002,
    category: "xss",
    signature: "CUSTOM Reflected XSS Script Tag Attempt",
    mitre_id: "T1189",
    src_ip: "172.28.0.100",
    dest_ip: "172.28.0.10",
    dest_port: 80,
    http_status: 403,
    severity: "SEV3",
    is_confirmed_risk: false,
    pii_masked: false,
    raw_url: "/search?q=<script>alert('XSS_TEST')</script>",
    verdict: "TP",
    observation: "검색 파라미터에 <script> 태그 삽입 시도, 서버에서 403 차단 확인",
    assessment: "단순 반사형 XSS 스캐닝 시도로 판단됨",
    confidence: "HIGH",
    playbook: makeMockPlaybook(
      "XSS 공격 대응",
      "sudo iptables -A INPUT -s {{SRC_IP}} -d {{DEST_IP}} -p tcp --dport {{DEST_PORT}} -j DROP",
      "sudo iptables -L INPUT -n -v | grep {{SRC_IP}}",
      "sudo iptables -D INPUT -s {{SRC_IP}} -d {{DEST_IP}} -p tcp --dport {{DEST_PORT}} -j DROP",
      "sudo ufw deny from {{SRC_IP}} to {{DEST_IP}} port {{DEST_PORT}}",
      "sudo ufw status numbered | grep {{SRC_IP}}",
      "sudo ufw delete deny from {{SRC_IP}} to {{DEST_IP}} port {{DEST_PORT}}"
    )
  },
  {
    id: 3,
    timestamp: "2026-11-24T13:05:10Z",
    sid: 1000003,
    category: "bruteforce",
    signature: "CUSTOM SSH Brute Force Threshold Exceeded",
    mitre_id: "T1110.001",
    src_ip: "172.28.0.100",
    dest_ip: "172.28.0.11",
    dest_port: 22,
    http_status: null,
    severity: "SEV2",
    is_confirmed_risk: false,
    pii_masked: false,
    raw_url: "-",
    verdict: "UNREVIEWED",
    observation: "",
    assessment: "",
    confidence: "MEDIUM",
    playbook: makeMockPlaybook(
      "SSH Brute Force 대응",
      "sudo iptables -A INPUT -s {{SRC_IP}} -d {{DEST_IP}} -p tcp --dport {{DEST_PORT}} -j DROP",
      "sudo iptables -L INPUT -n --line-numbers | grep {{SRC_IP}}",
      "sudo iptables -D INPUT -s {{SRC_IP}} -d {{DEST_IP}} -p tcp --dport {{DEST_PORT}} -j DROP",
      "sudo ufw deny from {{SRC_IP}} to {{DEST_IP}} port {{DEST_PORT}}",
      "sudo ufw status numbered | grep {{SRC_IP}}",
      "sudo ufw delete deny from {{SRC_IP}} to {{DEST_IP}} port {{DEST_PORT}}"
    )
  },
  {
    id: 4,
    timestamp: "2026-11-24T13:07:22Z",
    sid: 1000004,
    category: "portscan",
    signature: "CUSTOM Nmap SYN Port Scan Detected",
    mitre_id: "T1046",
    src_ip: "172.28.0.100",
    dest_ip: "172.28.0.11",
    dest_port: 445,
    http_status: null,
    severity: "SEV3",
    is_confirmed_risk: false,
    pii_masked: false,
    raw_url: "-",
    verdict: "UNREVIEWED",
    observation: "",
    assessment: "",
    confidence: "LOW",
    playbook: makeMockPlaybook(
      "Port Scan 대응",
      "sudo iptables -A INPUT -s {{SRC_IP}} -d {{DEST_IP}} -j DROP",
      "sudo iptables -S INPUT | grep {{SRC_IP}}",
      "sudo iptables -D INPUT -s {{SRC_IP}} -d {{DEST_IP}} -j DROP",
      "sudo ufw deny from {{SRC_IP}} to {{DEST_IP}}",
      "sudo ufw status numbered | grep {{SRC_IP}}",
      "sudo ufw delete deny from {{SRC_IP}} to {{DEST_IP}}"
    )
  },
  {
    id: 5,
    timestamp: "2026-11-24T13:09:05Z",
    sid: 1000005,
    category: "c2_beacon",
    signature: "CUSTOM C2 Beacon Periodic Connection (Mock)",
    mitre_id: "T1071.001",
    src_ip: "172.28.0.100",
    dest_ip: "172.28.0.10",
    dest_port: 8443,
    http_status: null,
    severity: "SEV2",
    is_confirmed_risk: false,
    pii_masked: false,
    raw_url: "-",
    verdict: "UNREVIEWED",
    observation: "",
    assessment: "",
    confidence: "MEDIUM",
    playbook: makeMockPlaybook(
      "C2 Beacon 대응",
      "sudo iptables -A INPUT -s {{SRC_IP}} -d {{DEST_IP}} -p tcp --dport {{DEST_PORT}} -j DROP",
      "sudo iptables -L INPUT -n -v | grep {{SRC_IP}}",
      "sudo iptables -D INPUT -s {{SRC_IP}} -d {{DEST_IP}} -p tcp --dport {{DEST_PORT}} -j DROP",
      "sudo ufw deny from {{SRC_IP}} to {{DEST_IP}} port {{DEST_PORT}}",
      "sudo ufw status numbered | grep {{SRC_IP}}",
      "sudo ufw delete deny from {{SRC_IP}} to {{DEST_IP}} port {{DEST_PORT}}"
    )
  },
  {
    id: 6,
    timestamp: "2026-11-24T13:11:30Z",
    sid: 1000006,
    category: "ssrf",
    signature: "CUSTOM SSRF Internal Target Request (Mock)",
    mitre_id: "T1190",
    src_ip: "172.28.0.100",
    dest_ip: "172.28.0.10",
    dest_port: 80,
    http_status: 200,
    severity: "SEV1",
    is_confirmed_risk: true,
    pii_masked: false,
    raw_url: "/fetch?url=http://172.28.0.11/",
    verdict: "UNREVIEWED",
    observation: "",
    assessment: "",
    confidence: "MEDIUM",
    playbook: makeMockPlaybook(
      "SSRF 대응",
      "sudo iptables -A INPUT -s {{SRC_IP}} -d {{DEST_IP}} -p tcp --dport {{DEST_PORT}} -j DROP",
      "sudo iptables -L INPUT -n -v | grep {{SRC_IP}}",
      "sudo iptables -D INPUT -s {{SRC_IP}} -d {{DEST_IP}} -p tcp --dport {{DEST_PORT}} -j DROP",
      "sudo ufw deny from {{SRC_IP}} to {{DEST_IP}} port {{DEST_PORT}}",
      "sudo ufw status numbered | grep {{SRC_IP}}",
      "sudo ufw delete deny from {{SRC_IP}} to {{DEST_IP}} port {{DEST_PORT}}"
    )
  }
];

MOCK_ALERTS.push(
  {
    ...MOCK_ALERTS[1],
    id: 7,
    timestamp: "2026-11-24T13:13:45Z",
    http_status: 200,
    severity: "SEV1",
    is_confirmed_risk: true,
    verdict: "UNREVIEWED",
    observation: "",
    assessment: ""
  },
  {
    ...MOCK_ALERTS[2],
    id: 8,
    timestamp: "2026-11-24T13:15:10Z"
  },
  {
    ...MOCK_ALERTS[4],
    id: 9,
    timestamp: "2026-11-24T13:17:05Z"
  },
  {
    ...MOCK_ALERTS[1],
    id: 10,
    timestamp: "2026-11-24T13:19:45Z"
  },
  {
    ...MOCK_ALERTS[3],
    id: 11,
    timestamp: "2026-11-24T13:21:22Z"
  },
  {
    ...MOCK_ALERTS[5],
    id: 12,
    timestamp: "2026-11-24T13:23:30Z",
    http_status: 403,
    severity: "SEV3",
    is_confirmed_risk: false
  }
);

const MOCK_ANALYSIS = {
  sqli: [{
    title: "웹 컨테이너 접속 로그 확인",
    where: "victim-web",
    command: "docker logs --since 5m victim-web | grep '{{SRC_IP}}'",
    tokens: [
      { token: "victim-web", desc: "실습용 웹 서버 컨테이너 이름입니다." },
      { token: "{{SRC_IP}}", desc: "경보에 나온 출발지(공격자로 의심되는) 주소입니다." }
    ]
  }],
  xss: [{
    title: "XSS 스크립트 요청 로그 확인",
    where: "victim-web",
    command: "docker logs --since 5m victim-web | grep '{{SRC_IP}}'",
    tokens: [
      { token: "victim-web", desc: "실습용 웹 서버 컨테이너 이름입니다." },
      { token: "{{SRC_IP}}", desc: "경보에 나온 출발지(공격자로 의심되는) 주소입니다." }
    ]
  }],
  bruteforce: [{
    title: "SSH 인증 실패 기록 확인",
    where: "victim-pc",
    command: "docker logs --since 5m victim-pc | grep '{{SRC_IP}}'",
    tokens: [
      { token: "victim-pc", desc: "SSH 서비스(22번 포트)가 동작 중인 PC 컨테이너입니다." },
      { token: "{{SRC_IP}}", desc: "접속을 시도한 출발지 주소입니다." }
    ]
  }],
  portscan: [{
    title: "출발지 접속 흔적 확인",
    where: "victim-web",
    command: "docker logs --since 5m victim-web | grep '{{SRC_IP}}'",
    tokens: [
      { token: "victim-web", desc: "실습용 웹 서버 컨테이너 이름입니다." },
      { token: "{{SRC_IP}}", desc: "스캔을 시도한 출발지 주소입니다." }
    ]
  }],
  c2_beacon: [{
    title: "C2로 의심되는 8443 접속 흔적 확인",
    where: "victim-web",
    command: "docker logs --since 5m victim-web | grep '{{SRC_IP}}'",
    tokens: [
      { token: "victim-web", desc: "목적지 웹 서버 컨테이너입니다. attacker(172.28.0.100)에서 victim-web(172.28.0.10)의 8443/tcp로 갑니다." },
      { token: "{{SRC_IP}}", desc: "경보에 나온 출발지 주소입니다. 확정 시나리오에서는 attacker 172.28.0.100입니다." },
      { token: "{{DEST_PORT}}", desc: "목적지 포트입니다. 확정 시나리오에서는 8443입니다." }
    ]
  }],
  ssrf: [
    {
      title: "SSRF fetch 요청 흔적 확인",
      where: "victim-web",
      command: "docker logs --since 5m victim-web | grep '{{SRC_IP}}'",
      tokens: [
        { token: "victim-web", desc: "실습용 웹 서버 컨테이너 이름입니다." },
        { token: "{{SRC_IP}}", desc: "요청을 보낸 출발지 주소입니다." }
      ]
    },
    {
      title: "SSRF fetch 경로 로그 확인",
      where: "victim-web",
      command: "docker logs --since 5m victim-web | grep '/fetch?url='",
      tokens: [
        { token: "victim-web", desc: "실습용 웹 서버 컨테이너 이름입니다." },
        { token: "/fetch?url=", desc: "확정된 SSRF 요청 경로입니다." }
      ]
    }
  ]
};

MOCK_ALERTS.forEach(alert => {
  if (alert.playbook) {
    alert.playbook.analysis = MOCK_ANALYSIS[alert.category] || [];
  }
});

// ---- Mock 데이터셋 선택 (기본 샘플 / 실제 녹화 / 합성 5일) ----
const MOCK_SAMPLE_ALERTS = JSON.parse(JSON.stringify(MOCK_ALERTS));
const MOCK_PLAYBOOK_BY_CATEGORY = {};
MOCK_SAMPLE_ALERTS.forEach(a => {
  if (a.playbook && !MOCK_PLAYBOOK_BY_CATEGORY[a.category]) {
    MOCK_PLAYBOOK_BY_CATEGORY[a.category] = a.playbook;
  }
});

function hydrateDemoAlerts(list) {
  return (list || []).map(a => {
    const copy = JSON.parse(JSON.stringify(a));
    const pb = MOCK_PLAYBOOK_BY_CATEGORY[copy.category];
    copy.playbook = pb ? JSON.parse(JSON.stringify(pb)) : null;
    return copy;
  });
}

function setMockDataset(name) {
  const source = name === "real"
    ? window.DEMO_REAL_ALERTS
    : name === "synthetic"
      ? window.DEMO_SYNTHETIC_ALERTS
      : MOCK_SAMPLE_ALERTS;
  const next = name === "sample" || !source
    ? JSON.parse(JSON.stringify(MOCK_SAMPLE_ALERTS))
    : hydrateDemoAlerts(source);
  MOCK_ALERTS.splice(0, MOCK_ALERTS.length, ...next);
}
