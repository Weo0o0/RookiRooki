# Frontend (Mini-SIEM SOC 대시보드)

순수 HTML + Tailwind CSS CDN + Vanilla JS + Chart.js CDN으로 구성된 프론트엔드입니다.  
별도의 빌드 도구(Webpack, Vite, Node 패키지 등) 없이 정적 파일 서버만으로 즉시 실행됩니다.

## 실행 방법

```bash
cd frontend
python3 -m http.server 5500 --bind 127.0.0.1
```

브라우저에서 아래 주소로 접속합니다.

- 메인 대시보드: `http://127.0.0.1:5500/index.html` (또는 `http://localhost:5500/`)
  - 기본 Mock 샘플(12건)로 시작하며, `?mock=real`(실제 녹화 181건), `?mock=synthetic`(합성 5일 197건) 쿼리 파라미터 또는 우측 상단 드롭다운으로 데이터셋을 전환할 수 있습니다.
  - 우측 상단 **Live API** 버튼을 누르면 백엔드(`http://localhost:8000`)와 5초 주기로 실시간 연동됩니다.
- 승인 기반 격리 확인 페이지: `http://127.0.0.1:5500/isolate.html` (Discord SEV1 알림 링크로 진입)

## 디렉터리 및 파일 구조

```text
frontend/
├── index.html             # 메인 SOC/통계 대시보드 마크업 및 모듈 스크립트 로더
├── isolate.html           # 승인 기반 컨테이너 격리/해제 확인 페이지
├── mock_demo_data.js      # 실제 녹화(181건) · 합성 5일(197건) 데모 경보 데이터셋
├── css/
│   └── styles.css         # SVG 흐름·C2 점멸·OSI 7계층 펄스 애니메이션 및 접근성 스타일
├── js/
│   ├── config.js          # API 주소, 6종 카테고리 상수 및 공용 런타임 상태 관리
│   ├── utils.js           # XSS 이스케이프, CLI 토큰 검증·치환, 라벨/색상 및 상태 배너 유틸
│   ├── mock-data.js       # 기본 Mock 12건, 플레이북/분석명령 템플릿 및 데모 데이터셋 전환
│   ├── notifications.js   # SEV1 신규/격상 감지, 웹 토스트, 알림 이력(Audit Feed), Discord 웹훅, isolate.html 링크, 임시 차단 시뮬레이션
│   ├── education.js       # 초보 관제사 교육 모듈 (트리아지 연습 채점·해설, Suricata 6종 룰 구문 해설, 단일 경보 MD 보고서 복사/저장)
│   ├── alert-detail.js    # 경보 상세 메타데이터, 대응 플레이북(iptables/UFW), 분석 명령어 토큰 해설·복사 및 Suricata 룰 해설 연동
│   ├── alerts.js          # 실시간 경보 테이블 렌더링, 검색/심각도/카테고리/판정/토폴로지 필터, 오탐(FP) 숨김 토글
│   ├── triage.js          # 사실/추정 기반 트리아지 저장(Mock/Live PATCH) 및 침해사고 보고서(.md) 내보내기
│   ├── visualization.js   # 공격 경로 SVG, 공격 진행 타임라인, 실습망 네트워크 구성도 토폴로지, OSI 7계층 뷰 및 확대 모달
│   ├── analytics.js       # KPI 카드, 카테고리 차트, 종합 Executive Summary, 시간대별 타임라인, 룰별(SID) 정탐/오탐 차트, MITRE ATT&CK 커버리지
│   ├── api.js             # Mock/Live 데이터 로딩, 5초 폴링, 실시간 캡처 상태(/api/live/status), PCAP 업로드(/api/pcap/upload)
│   └── app.js             # 애플리케이션 진입점 (대시보드 렌더링 조정, URL 쿼리 초기화, 이벤트 바인딩 및 폴링 시작)
└── README.md              # 프론트엔드 구조 및 실행 안내
```

## 스크립트 로딩 순서

`index.html`은 `<script defer>`를 사용해 HTML 파싱 후 아래 순서대로 모듈을 로드합니다.

1. `mock_demo_data.js` (`window.DEMO_REAL_ALERTS`, `window.DEMO_SYNTHETIC_ALERTS` 제공)
2. `js/config.js` → `js/utils.js` → `js/mock-data.js`
3. `js/notifications.js` → `js/education.js` → `js/alert-detail.js` → `js/alerts.js` → `js/triage.js`
4. `js/visualization.js` → `js/analytics.js` → `js/api.js`
5. `js/app.js` (진입점: 모든 모듈 핸들러 등록 및 초기 폴링 실행)

## 초보 관제사 교육용 기능 (`js/education.js`)

1. **트리아지 연습 채점 & 해설 모드 (Mock 모드 전용)**
   - Mock 모드 상단 바의 **🎓 연습 채점 모드** 토글로 ON/OFF 전환할 수 있습니다.
   - 경보를 선택해 판정(TP/FP) 후 **트리아지 결과 저장**을 누르면 즉시 `✅ 정답!` / `💡 다시 확인해 보세요` 피드백 배너와 초보자용 1~2줄 한글 근거 해설을 표시합니다.
   - 상단 요약 배지에서 `연습 진행률(예: 3/12 완료) · 정확도(%)`를 실시간 확인할 수 있으며, **🔄 연습 초기화** 버튼으로 채점 기록과 Mock 트리아지 상태를 초기화합니다.
   - 기본 샘플(12건)뿐 아니라 실제 녹화(181건)·합성 5일(197건) 데이터셋의 정상 검색어 오탐(`172.28.0.50/51 · /search?q=european+union+select+committee`)까지 자동 판별합니다.
2. **매칭된 Suricata 탐지 룰 해설**
   - 경보 상세 패널에 `rules/custom.rules` 6종(SID `1000001`~`1000006`)의 실제 룰 원문 코드 블록(복사 지원)과 구문별(`alert`, `flow`/`flags`, `http.uri`, `content`, `pcre`, `threshold`, `sid`, `metadata` 등) 1줄 한글 해설 표를 제공합니다.
3. **단일 경보 원클릭 관제 보고서(Markdown) 복사 및 `.md` 다운로드**
   - 경보 상세 패널의 **📄 보고서 복사(MD)** / **⬇️ 보고서 저장(.md)** 버튼으로 선택 경보의 핵심 정보, 분석가 트리아지(Fact vs Assessment), 매칭된 Suricata 룰, 대응 플레이북 요약을 실무 보고서 형식의 Markdown으로 복사하거나 `incident_report_alert_<id>.md` 파일로 즉시 다운로드합니다.
