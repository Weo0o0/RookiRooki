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
│   └── styles.css         # SVG 흐름·C2 점멸·OSI 7계층 펄스·시각적 교육 애니메이션 및 접근성 스타일
├── js/
│   ├── config.js          # API 주소, 6종 카테고리 상수 및 공용 런타임 상태 관리
│   ├── utils.js           # XSS 이스케이프, CLI 토큰 검증·치환, 라벨/색상 및 상태 배너 유틸
│   ├── mock-data.js       # 기본 Mock 12건, 플레이북/분석명령 템플릿 및 데모 데이터셋 전환
│   ├── notifications.js   # SEV1 신규/격상 감지, 웹 토스트, 알림 이력(Audit Feed), Discord 웹훅, isolate.html 링크, 임시 차단 시뮬레이션
│   ├── education.js       # 초보 관제사 교육 모듈 (트리아지 연습 채점·해설, Suricata 6종 룰 구문 해설, 단일 경보 MD 보고서 복사/저장)
│   ├── visual-edu.js      # 시각적 교육 인터랙션 모듈 (3초 패킷 공격 재현, 정상 vs 공격 X-Ray & 마스킹 전/후 스위치, FP/FN 임계치 슬라이더)
│   ├── alert-detail.js    # 경보 상세 메타데이터, 시각적 교육 패널 연동, 대응 플레이북(iptables/UFW), 분석 명령어 토큰 해설·복사 및 Suricata 룰 해설 연동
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
3. `js/notifications.js` → `js/education.js` → `js/visual-edu.js` → `js/alert-detail.js` → `js/alerts.js` → `js/triage.js`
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

## 시각적 교육 인터랙션 기능 (`js/visual-edu.js`)

비전공자·초보 관제사도 경보 상세 패널에서 클릭 한 번으로 공격 원리와 탐지·튜닝 개념을 직관적으로 체험할 수 있는 인터랙션 3종을 제공합니다.

1. **🎬 3초 패킷 공격 재현 애니메이션**
   - 경보 상세 패널의 **▶ 이 공격 3초 재현 보기** 버튼을 누르면 `[공격자(src_ip)] → [Suricata 감지기] → [피해 서버(dest_ip:dest_port)]` 미니 SVG 스테이지에서 패킷 발사 → 🚨 Suricata 탐지 배지(SID) 번쩍임 → 피해 서버 도달 및 결과 분기를 약 3초 동안 1줄 한글 자막과 함께 재현합니다.
   - 웹 공격(`sqli`, `xss`, `ssrf`) + `HTTP 200` 응답은 `200 OK` 리턴 패킷과 함께 `SEV3 → 🔥 SEV1 (침투 의심)` 격상 연출을, `HTTP 403/404` 등 비-200 응답은 서버 방패(`🛡️`)와 `방어됨 (SEV3 유지)` 결과를, 비웹 공격(`bruteforce`, `portscan`, `c2_beacon`)은 반복 연결/다중 포트 스캔/주기적 비콘 패턴과 기본 심각도 유지를 시각화합니다. 완료 후 **↻ 다시 재생**으로 반복 시청할 수 있습니다.
2. **🔎 '정상 vs 공격' 형광펜 X-Ray 비교 & 🔒 마스킹 전/후 체험 스위치**
   - 6종 카테고리(`sqli`, `xss`, `bruteforce`, `portscan`, `c2_beacon`, `ssrf`)별로 **정상 요청 예시**와 **현재 경보의 공격 요청**을 위아래로 나란히 비교하며, Suricata가 탐지한 핵심 위험 구문만 형광펜으로 강조하고 바로 아래에 초보자용 1줄 한글 해설을 연결합니다.
   - **🔒 마스킹 전/후 체험** 토글 스위치로 교육용 가짜 예시(`/login?user=admin&password=fake_demo_1234&token=demo_tok_999`)가 `password=[MASKED]`·`token=[MASKED]`로 치환되는 과정을 체험할 수 있으며, 현재 경보에 `pii_masked`가 적용된 경우 배지로 안내합니다.
3. **🚦 '오탐(FP) vs 미탐(FN)' 임계치(Threshold) 체험 슬라이더**
   - 임계치 기반 공격(`bruteforce`, `portscan`, `c2_beacon`)에서는 기본 펼쳐지며, 모든 경보에서 아코디언으로 체험할 수 있습니다.
   - 감지 기준 횟수 슬라이더(`1회 ~ 20회`, 현재 룰 기본값 표시 및 복원 버튼 지원)를 드래그하면 정상 사용자(1~3회)와 공격자(6~18회) 막대 위 기준선이 실시간 이동하며, **정탐(TP)** · **오탐(FP)** · **미탐(FN)** 건수와 튜닝 상태 해설(`기준이 너무 낮아 오탐 폭주!` / `균형 잡힌 튜닝!` / `기준이 너무 높아 공격을 놓침!`)이 즉시 업데이트됩니다.
