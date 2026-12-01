// ==========================================
// 전역 설정, 상수 및 공용 상태 관리 (config.js)
// - 백엔드 API 기본 주소 및 6종 공격 카테고리 메타데이터 정의
// - 대시보드 전체 모듈에서 공유하는 런타임 상태 변수 보관
// ==========================================

const API_BASE = "http://localhost:8000";

const BASE_CATEGORIES = [
  { key: "sqli", label: "SQLi", color: "#f43f5e" },
  { key: "xss", label: "XSS", color: "#f59e0b" },
  { key: "bruteforce", label: "BruteForce", color: "#38bdf8" },
  { key: "portscan", label: "PortScan", color: "#a855f7" },
  { key: "c2_beacon", label: "C2 Beacon", color: "#10b981" },
  { key: "ssrf", label: "SSRF", color: "#ec4899" }
];

// ---- 공용 런타임 상태 ----
let isLiveMode = false;
let alertsData = [];
let selectedAlertId = null;
let topologyFilter = null;

// 폴링 및 요청 경합 제어 상태
let pollingTimer = null;
let pollingGeneration = 0;
let dashboardRequestId = 0;
let suppressNextAlertNotifications = false;

// Live 폴링 신규 경보 감지 기준선 상태 (첫 응답은 기존 경보 기준선으로만 처리)
let seenAlertIds = null;
let sev1NotifiedIds = new Set();
let lastLiveIncludeFp = null;

// 현재 활성화된 뷰/탭 상태
let currentVizTab = "flow"; // "flow" | "topology" | "osi"
let currentMainView = "soc"; // "soc" | "analytics"
