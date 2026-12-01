#!/usr/bin/env bash
# ==============================================================================
# RookiRooki (Mini-SIEM) 통합 실행 스크립트 (WSL2 Ubuntu / Linux)
# - 기본 모드: 백엔드(:8000) + 프론트엔드(:5500)
# - 풀 모드  : Docker 실습망 + 백엔드(라이브·격리 ON) + 프론트 + Suricata
# - 공격 실행: 격리된 실습망(172.28.0.0/24) 내부 6종 공격 트래픽 발생
# - 전체 종료: 실행 중인 백엔드·프론트·Suricata·Docker 실습망 정리
# ==============================================================================

set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

BACKEND_PORT=8000
FRONTEND_PORT=5500
LAB_DIR="${SCRIPT_DIR}/scenarios/lab"
COMPOSE_FILE="${LAB_DIR}/docker-compose.yml"
DATA_DIR="${SCRIPT_DIR}/backend/data"
LIVE_DIR="${DATA_DIR}/live"
LOG_DIR="${DATA_DIR}/logs"
VENV_DIR="${SCRIPT_DIR}/.venv"
SURICATA_IFACE="br-minisiem"
SURICATA_RULES="rules/custom.rules"
SURICATA_BPF="net 172.28.0.0/24"

BACKEND_PID=""
FRONTEND_PID=""
SURICATA_PID=""
SURICATA_STARTED=0
ACTIVE_MODE=""
LAST_BACKUP_REL=""
CLEANUP_DONE=0
SIGNAL_ABORT=0

# ------------------------------------------------------------------------------
# 출력 유틸리티
# ------------------------------------------------------------------------------
print_line() {
  echo "============================================================"
}

print_subline() {
  echo "------------------------------------------------------------"
}

info() {
  echo "[안내] $*"
}

ok() {
  echo "[완료] $*"
}

warn() {
  echo "[주의] $*"
}

err() {
  echo "[오류] $*" >&2
}

# ------------------------------------------------------------------------------
# 종료 정리 (Ctrl+C 한 번으로 백엔드·프론트·Suricata 일괄 종료)
# ------------------------------------------------------------------------------
stop_pid() {
  local pid="$1"
  local label="$2"
  local i

  if [[ -z "$pid" ]]; then
    return 0
  fi

  if kill -0 "$pid" 2>/dev/null; then
    echo "  - ${label} 종료 중... (PID ${pid})"
    kill "$pid" 2>/dev/null || true
    for i in $(seq 1 30); do
      if ! kill -0 "$pid" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -9 "$pid" 2>/dev/null || true
    fi
  fi

  wait "$pid" 2>/dev/null || true
}

stop_suricata_process() {
  local i

  if pgrep -f '^suricata -i br-minisiem' >/dev/null 2>&1; then
    echo "  - Suricata 라이브 캡처 종료 중..."
    if ! sudo -n pkill -INT -f '^suricata -i br-minisiem' 2>/dev/null; then
      sudo pkill -INT -f '^suricata -i br-minisiem' 2>/dev/null || true
    fi
    for i in $(seq 1 30); do
      if ! pgrep -f '^suricata -i br-minisiem' >/dev/null 2>&1; then
        break
      fi
      sleep 0.1
    done
    if pgrep -f '^suricata -i br-minisiem' >/dev/null 2>&1; then
      sudo -n pkill -TERM -f '^suricata -i br-minisiem' 2>/dev/null \
        || sudo pkill -TERM -f '^suricata -i br-minisiem' 2>/dev/null || true
    fi
  fi

  if [[ -n "$SURICATA_PID" ]]; then
    wait "$SURICATA_PID" 2>/dev/null || true
  fi
}

cleanup() {
  local exit_code=$?
  if [[ "$CLEANUP_DONE" -eq 1 ]]; then
    return 0
  fi
  CLEANUP_DONE=1
  SIGNAL_ABORT=1

  if [[ -n "$BACKEND_PID" || -n "$FRONTEND_PID" || "$SURICATA_STARTED" -eq 1 || -n "$ACTIVE_MODE" ]]; then
    echo ""
    print_line
    echo "  🛑 실행 중인 RookiRooki 서비스를 정리합니다..."
    print_line
    if [[ "$SURICATA_STARTED" -eq 1 ]]; then
      stop_suricata_process
    fi
    stop_pid "$BACKEND_PID" "백엔드 (uvicorn :${BACKEND_PORT})"
    stop_pid "$FRONTEND_PID" "프론트엔드 (http.server :${FRONTEND_PORT})"

    if [[ "$SURICATA_STARTED" -eq 1 ]]; then
      echo "  ✅ 백엔드 · 프론트엔드 · Suricata 종료 완료!"
    else
      echo "  ✅ 백엔드 · 프론트엔드 종료 완료!"
    fi

    if [[ "$ACTIVE_MODE" == "full" ]]; then
      echo "  💡 참고: Docker 실습망 컨테이너는 유지됩니다."
      echo "          실습망까지 완전히 내리려면 './run.sh' 에서 [4] 전체 종료를 선택하세요."
    fi
    print_line
  fi

  return "$exit_code"
}

trap 'cleanup' INT TERM EXIT

# ------------------------------------------------------------------------------
# 사전 점검 및 유틸리티
# ------------------------------------------------------------------------------
is_port_in_use() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tln 2>/dev/null | grep -Eq "[:.]${port}[[:space:]]"
    return $?
  fi
  if command -v lsof >/dev/null 2>&1; then
    lsof -iTCP:"${port}" -sTCP:LISTEN >/dev/null 2>&1
    return $?
  fi
  return 1
}

wait_for_http() {
  local url="$1"
  local pid="$2"
  local label="$3"
  local log_file="$4"
  local max_tries="${5:-50}"
  local i

  for i in $(seq 1 "$max_tries"); do
    if [[ "$SIGNAL_ABORT" -eq 1 ]]; then
      return 1
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      err "${label} 프로세스가 예상치 못하게 종료되었습니다."
      if [[ -f "$log_file" ]]; then
        echo "--- 최근 로그 (${log_file}) ---" >&2
        tail -n 25 "$log_file" >&2 || true
      fi
      return 1
    fi
    if command -v curl >/dev/null 2>&1; then
      if curl -fsS --max-time 1 "$url" >/dev/null 2>&1; then
        return 0
      fi
    else
      if python3 -c "import urllib.request; urllib.request.urlopen('${url}', timeout=1)" >/dev/null 2>&1; then
        return 0
      fi
    fi
    sleep 0.3
  done

  err "${label} 서버가 제한 시간 안에 응답하지 않았습니다 (${url})."
  if [[ -f "$log_file" ]]; then
    echo "--- 최근 로그 (${log_file}) ---" >&2
    tail -n 25 "$log_file" >&2 || true
  fi
  return 1
}

ensure_python3() {
  if ! command -v python3 >/dev/null 2>&1; then
    err "python3가 설치되어 있지 않습니다. 'sudo apt update && sudo apt install -y python3 python3-venv' 를 먼저 실행해 주세요."
    return 1
  fi
}

ensure_venv() {
  ensure_python3

  if [[ ! -f "${VENV_DIR}/bin/activate" ]]; then
    info ".venv 가상환경이 없어 새로 생성하고 백엔드 패키지를 설치합니다..."
    if ! python3 -m venv "$VENV_DIR"; then
      err ".venv 생성에 실패했습니다. 'sudo apt update && sudo apt install -y python3-venv' 후 다시 시도해 주세요."
      return 1
    fi
    # shellcheck disable=SC1091
    source "${VENV_DIR}/bin/activate"
    pip install -r "${SCRIPT_DIR}/backend/requirements.txt"
    ok ".venv 생성 및 패키지 설치가 완료되었습니다."
    return 0
  fi

  # shellcheck disable=SC1091
  source "${VENV_DIR}/bin/activate"

  if ! command -v uvicorn >/dev/null 2>&1; then
    info ".venv 안에 uvicorn이 없어 backend/requirements.txt 패키지를 설치합니다..."
    pip install -r "${SCRIPT_DIR}/backend/requirements.txt"
  fi
}

stop_leftover_rooki_processes() {
  local include_suricata="${1:-0}"
  local stopped_any=0

  if pgrep -f "uvicorn backend.main:app" >/dev/null 2>&1; then
    info "이전에 실행 중이던 백엔드(uvicorn)를 정리합니다..."
    pkill -f "uvicorn backend.main:app" 2>/dev/null || true
    stopped_any=1
  fi

  if pgrep -f "http\.server ${FRONTEND_PORT}" >/dev/null 2>&1; then
    info "이전에 실행 중이던 프론트엔드(http.server :${FRONTEND_PORT})를 정리합니다..."
    pkill -f "http\.server ${FRONTEND_PORT}" 2>/dev/null || true
    stopped_any=1
  fi

  if [[ "$include_suricata" -eq 1 ]] && pgrep -f '^suricata -i br-minisiem' >/dev/null 2>&1; then
    info "이전에 실행 중이던 Suricata 라이브 캡처를 정리합니다..."
    stop_suricata_process
    stopped_any=1
  fi

  if [[ "$stopped_any" -eq 1 ]]; then
    sleep 1
  fi

  if is_port_in_use "$BACKEND_PORT"; then
    err "포트 ${BACKEND_PORT}이(가) 다른 프로그램에 의해 사용 중입니다. 'ss -tlnp | grep :${BACKEND_PORT}' 로 확인해 주세요."
    return 1
  fi

  if is_port_in_use "$FRONTEND_PORT"; then
    err "포트 ${FRONTEND_PORT}이(가) 다른 프로그램에 의해 사용 중입니다. 'ss -tlnp | grep :${FRONTEND_PORT}' 로 확인해 주세요."
    return 1
  fi
}

backup_and_reset_data() {
  local create_live="${1:-0}"
  local ts backup_dir

  if [[ -d "$DATA_DIR" ]] && [[ -n "$(ls -A "$DATA_DIR" 2>/dev/null || true)" ]]; then
    ts="$(date +%Y%m%d_%H%M%S)"
    backup_dir="${SCRIPT_DIR}/backend/data_backup_${ts}"
    if [[ -e "$backup_dir" ]]; then
      backup_dir="${backup_dir}_$$"
    fi

    if ! mv "$DATA_DIR" "$backup_dir" 2>/dev/null; then
      warn "backend/data/ 안에 권한이 다른 파일이 있어 소유자를 현재 사용자로 맞춘 뒤 백업합니다."
      sudo chown -R "$(id -un):$(id -gn)" "$DATA_DIR"
      mv "$DATA_DIR" "$backup_dir"
    fi

    LAST_BACKUP_REL="backend/$(basename "$backup_dir")"
    ok "기존 데이터를 백업했습니다: ${LAST_BACKUP_REL}/"
  else
    LAST_BACKUP_REL="(이전 데이터 없음 — 처음부터 깨끗한 상태)"
    info "기존 데이터가 없어 깨끗한 상태로 바로 시작합니다."
  fi

  mkdir -p "$DATA_DIR" "$LOG_DIR"
  if [[ "$create_live" -eq 1 ]]; then
    mkdir -p "$LIVE_DIR"
  fi
}

ensure_docker_ready() {
  if ! command -v docker >/dev/null 2>&1; then
    err "Docker가 설치되어 있지 않습니다. docs/설치_테스트_가이드.md 를 참고해 Docker를 먼저 설치해 주세요."
    return 1
  fi

  if ! docker compose version >/dev/null 2>&1; then
    err "'docker compose' 명령을 사용할 수 없습니다. Docker Compose 플러그인 설치를 확인해 주세요."
    return 1
  fi

  if ! docker info >/dev/null 2>&1; then
    err "Docker 데몬에 연결할 수 없거나 권한이 없습니다."
    echo "    - Docker 서비스 시작 : sudo systemctl start docker" >&2
    echo "    - docker 그룹 추가   : sudo usermod -aG docker \$USER (적용 후 WSL 창 다시 열기)" >&2
    return 1
  fi
}

ensure_suricata_ready() {
  if ! command -v suricata >/dev/null 2>&1; then
    err "Suricata가 설치되어 있지 않습니다. docs/설치_테스트_가이드.md 를 참고해 설치해 주세요."
    return 1
  fi

  if [[ ! -f "${SCRIPT_DIR}/${SURICATA_RULES}" ]]; then
    err "커스텀 룰 파일을 찾을 수 없습니다: ${SURICATA_RULES}"
    return 1
  fi

  if [[ -f /etc/suricata/suricata.yaml ]] && [[ ! -r /etc/suricata/suricata.yaml ]]; then
    warn "/etc/suricata/suricata.yaml 읽기 권한이 없어 권한을 조정합니다 (chmod 644)."
    sudo chmod 644 /etc/suricata/suricata.yaml || true
  fi
}

# ------------------------------------------------------------------------------
# 개별 서비스 시작 함수
# ------------------------------------------------------------------------------
start_backend() {
  local mode="$1"
  local log_file="${LOG_DIR}/backend.log"

  if [[ "$mode" == "full" ]]; then
    info "백엔드 시작 중... (포트 ${BACKEND_PORT}, LIVE_CAPTURE_ENABLED=1, ISOLATION_ENABLED=1, 단일 프로세스)"
    LIVE_CAPTURE_ENABLED=1 ISOLATION_ENABLED=1 \
      uvicorn backend.main:app --port "${BACKEND_PORT}" \
      >"$log_file" 2>&1 &
  else
    info "백엔드 시작 중... (포트 ${BACKEND_PORT}, 기본 모드)"
    uvicorn backend.main:app --port "${BACKEND_PORT}" \
      >"$log_file" 2>&1 &
  fi
  BACKEND_PID=$!

  wait_for_http "http://127.0.0.1:${BACKEND_PORT}/docs" "$BACKEND_PID" "백엔드" "$log_file" 50
  ok "백엔드 API 준비 완료 (http://localhost:${BACKEND_PORT}/docs)"
}

start_frontend() {
  local log_file="${LOG_DIR}/frontend.log"

  info "프론트엔드 대시보드 시작 중... (포트 ${FRONTEND_PORT}, 127.0.0.1)"
  (
    cd "${SCRIPT_DIR}/frontend"
    exec python3 -m http.server "${FRONTEND_PORT}" --bind 127.0.0.1
  ) >"$log_file" 2>&1 &
  FRONTEND_PID=$!

  wait_for_http "http://127.0.0.1:${FRONTEND_PORT}/" "$FRONTEND_PID" "프론트엔드" "$log_file" 30
  ok "프론트엔드 대시보드 준비 완료 (http://localhost:${FRONTEND_PORT})"
}

start_docker_lab() {
  local i

  ensure_docker_ready
  if [[ ! -f "$COMPOSE_FILE" ]]; then
    err "실습망 설정 파일을 찾을 수 없습니다: ${COMPOSE_FILE}"
    return 1
  fi

  info "Docker 격리 실습망을 시작합니다 (${COMPOSE_FILE})..."
  docker compose -f "$COMPOSE_FILE" up -d

  if command -v ip >/dev/null 2>&1; then
    for i in $(seq 1 15); do
      if ip link show "$SURICATA_IFACE" >/dev/null 2>&1; then
        break
      fi
      sleep 0.5
    done
    if ! ip link show "$SURICATA_IFACE" >/dev/null 2>&1; then
      err "브리지 인터페이스 '${SURICATA_IFACE}' 를 찾을 수 없습니다."
      echo "    WSL2 내부 Docker Engine에서 mini-siem-net 브리지가 생성되었는지 확인해 주세요." >&2
      return 1
    fi
  fi

  ok "Docker 격리 실습망 준비 완료 (172.28.0.0/24, 브리지: ${SURICATA_IFACE})"
  docker compose -f "$COMPOSE_FILE" ps
}

start_suricata_live() {
  local run_user run_group log_file i
  run_user="$(id -un)"
  run_group="$(id -gn)"
  log_file="${LOG_DIR}/suricata.log"

  ensure_suricata_ready

  echo ""
  info "Suricata 라이브 캡처 실행을 위해 관리자(sudo) 비밀번호가 필요할 수 있습니다."
  sudo -v

  info "Suricata 라이브 캡처 시작 중... (인터페이스: ${SURICATA_IFACE}, 사용자: ${run_user}:${run_group})"
  sudo suricata \
    -i "${SURICATA_IFACE}" \
    -S "${SURICATA_RULES}" \
    -l backend/data/live \
    -k none \
    --user "${run_user}" \
    --group "${run_group}" \
    "${SURICATA_BPF}" \
    >"$log_file" 2>&1 &
  SURICATA_PID=$!
  SURICATA_STARTED=1

  for i in $(seq 1 10); do
    if [[ "$SIGNAL_ABORT" -eq 1 ]]; then
      return 1
    fi
    if pgrep -f '^suricata -i br-minisiem' >/dev/null 2>&1; then
      sleep 1
      if pgrep -f '^suricata -i br-minisiem' >/dev/null 2>&1; then
        ok "Suricata 라이브 캡처 동작 중 (출력: backend/data/live/eve.json)"
        return 0
      fi
    fi
    sleep 0.3
  done

  err "Suricata가 정상적으로 시작되지 않았습니다."
  if [[ -f "$log_file" ]]; then
    echo "--- 최근 Suricata 로그 (${log_file}) ---" >&2
    tail -n 25 "$log_file" >&2 || true
  fi
  return 1
}

# ------------------------------------------------------------------------------
# 접속 안내 및 실행 유지 루프
# ------------------------------------------------------------------------------
print_startup_banner() {
  local mode="$1"

  echo ""
  print_line
  if [[ "$mode" == "full" ]]; then
    echo "  ✅ RookiRooki 풀 모드가 시작되었습니다! (실시간 탐지 + 격리 ON)"
  else
    echo "  ✅ RookiRooki 기본 모드가 시작되었습니다! (PCAP 업로드 / 샘플 데모)"
  fi
  print_subline
  echo "  🌐 웹 대시보드     : http://localhost:${FRONTEND_PORT}"
  echo "  📘 백엔드 API 문서 : http://localhost:${BACKEND_PORT}/docs"
  echo "  📂 이전 데이터 백업: ${LAST_BACKUP_REL}"
  echo "  📝 실행 로그 위치  : backend/data/logs/"
  print_subline
  echo "  👉 처음 사용하시는 분을 위한 안내:"
  echo "     1. 웹 브라우저에서 http://localhost:${FRONTEND_PORT} 에 접속하세요."
  echo "     2. 대시보드 오른쪽 위의 [Live API] 버튼을 눌러 백엔드와 연결하세요."
  if [[ "$mode" == "full" ]]; then
    echo "     3. Live API 전환 후 아래 단축키(a + Enter) 또는 새 창에서 [3] 공격 실행을 눌러"
    echo "        6종 공격 트래픽이 실시간으로 탐지되는 모습을 확인하세요."
    print_subline
    echo "  ⌨️  이 창에서 바로 사용할 수 있는 단축키:"
    echo "     [a] + Enter : 6종 공격 트래픽 즉시 실행 (약 35~45초 소요)"
    echo "     [Ctrl+C]    : 백엔드 · 프론트엔드 · Suricata 한꺼번에 종료"
  else
    echo "     3. 대시보드에서 [PCAP 업로드]로 scenarios/lab/pcaps/*.pcap 파일을 올리거나,"
    echo "        아래 단축키(s + Enter)로 데모 샘플 12건을 바로 불러오세요."
    print_subline
    echo "  ⌨️  이 창에서 바로 사용할 수 있는 단축키:"
    echo "     [s] + Enter : 데모용 샘플 경보 12건 즉시 적재"
    echo "     [Ctrl+C]    : 백엔드 · 프론트엔드 한꺼번에 종료"
  fi
  print_line
  echo ""
}

ingest_sample_alerts() {
  echo ""
  info "데모용 샘플 경보(scenarios/sample_eve.json)를 백엔드에 적재합니다..."
  if command -v curl >/dev/null 2>&1; then
    curl -sS -X POST "http://127.0.0.1:${BACKEND_PORT}/api/ingest/sample" | python3 -m json.tool || true
  else
    python3 -c "import urllib.request; req=urllib.request.Request('http://127.0.0.1:${BACKEND_PORT}/api/ingest/sample', method='POST'); print(urllib.request.urlopen(req).read().decode())" || true
  fi
  ok "샘플 적재 요청이 끝났습니다. 대시보드(http://localhost:${FRONTEND_PORT})에서 경보를 확인해 주세요."
  echo ""
}

monitor_running_services() {
  local mode="$1"
  local cmd=""
  local read_rc=0

  while [[ "$SIGNAL_ABORT" -eq 0 ]]; do
    if [[ -n "$BACKEND_PID" ]] && ! kill -0 "$BACKEND_PID" 2>/dev/null; then
      err "백엔드 프로세스가 중단되었습니다. 로그를 확인해 주세요: ${LOG_DIR}/backend.log"
      tail -n 20 "${LOG_DIR}/backend.log" >&2 || true
      return 1
    fi

    if [[ -n "$FRONTEND_PID" ]] && ! kill -0 "$FRONTEND_PID" 2>/dev/null; then
      err "프론트엔드 프로세스가 중단되었습니다. 로그를 확인해 주세요: ${LOG_DIR}/frontend.log"
      tail -n 20 "${LOG_DIR}/frontend.log" >&2 || true
      return 1
    fi

    if [[ -t 0 ]]; then
      read_rc=0
      read -r -t 2 cmd || read_rc=$?
      if [[ "$SIGNAL_ABORT" -eq 1 ]]; then
        break
      fi
      if [[ "$read_rc" -eq 0 ]]; then
        case "$cmd" in
          a|A)
            if [[ "$mode" == "full" ]]; then
              run_attack_traffic || true
              echo "  (종료하려면 Ctrl+C, 다시 공격하려면 a + Enter 를 누르세요)"
            fi
            ;;
          s|S)
            if [[ "$mode" == "basic" ]]; then
              ingest_sample_alerts || true
              echo "  (종료하려면 Ctrl+C 를 누르세요)"
            fi
            ;;
          "")
            ;;
          *)
            if [[ "$mode" == "full" ]]; then
              info "사용 가능한 입력: [a] 6종 공격 실행 / [Ctrl+C] 종료"
            else
              info "사용 가능한 입력: [s] 샘플 경보 적재 / [Ctrl+C] 종료"
            fi
            ;;
        esac
      fi
    else
      sleep 2
    fi
  done
}

# ------------------------------------------------------------------------------
# 메뉴별 실행 동작
# ------------------------------------------------------------------------------
start_mode_basic() {
  echo ""
  print_line
  echo "  🚀 [1] 기본 모드 시작 (PCAP 업로드 / 샘플 데모용)"
  print_line

  ensure_venv
  stop_leftover_rooki_processes 0
  backup_and_reset_data 0

  ACTIVE_MODE="basic"
  start_backend "basic"
  start_frontend

  print_startup_banner "basic"
  monitor_running_services "basic"
}

start_mode_full() {
  echo ""
  print_line
  echo "  🚀 [2] 풀 모드 시작 (Docker 실습망 + 라이브 캡처 + 격리 ON)"
  print_line

  ensure_venv
  ensure_docker_ready
  ensure_suricata_ready
  stop_leftover_rooki_processes 1
  backup_and_reset_data 1

  ACTIVE_MODE="full"
  start_docker_lab
  start_backend "full"
  start_frontend
  start_suricata_live

  print_startup_banner "full"
  monitor_running_services "full"
}

run_attack_traffic() {
  local net_count=""

  echo ""
  print_line
  echo "  ⚔️  [3] 6종 공격 트래픽 실행 (격리 실습망 172.28.0.0/24 전용)"
  print_line

  ensure_docker_ready

  if ! docker ps --format '{{.Names}}' | grep -qx "attacker"; then
    warn "Docker 실습망의 'attacker' 컨테이너가 실행 중이지 않습니다."
    echo "    먼저 [2] 풀 모드를 실행해 Docker 실습망을 켜 주세요."
    return 1
  fi

  net_count="$(docker inspect -f '{{len .NetworkSettings.Networks}}' attacker 2>/dev/null || echo "")"
  if [[ "$net_count" == "0" ]]; then
    warn "현재 'attacker' 컨테이너가 네트워크에서 격리된 상태입니다!"
    echo "    대시보드 격리 확인 페이지(isolate.html)에서 [격리 해제]를 누르거나,"
    echo "    [4] 전체 종료 후 [2] 풀 모드로 다시 시작해 주세요."
    return 1
  fi

  info "격리된 실습망(172.28.0.0/24) 안에서 6종 공격 트래픽을 실행합니다."
  echo "    (SQLi · XSS · SSH 무차별 대입 · 포트스캔 · C2 비콘 · SSRF / 약 35~45초 소요)"
  print_subline

  if docker compose -f "$COMPOSE_FILE" ps --status running --services 2>/dev/null | grep -qx "attacker"; then
    docker compose -f "$COMPOSE_FILE" exec -T attacker /lab/lab-traffic.sh
  else
    docker exec attacker /lab/lab-traffic.sh
  fi

  print_subline
  ok "6종 공격 트래픽 생성이 완료되었습니다!"
  echo "    👉 대시보드(http://localhost:${FRONTEND_PORT})에서 Live API 상태로 5~10초 내에 경보를 확인하세요."
  echo ""
}

stop_all_services() {
  echo ""
  print_line
  echo "  🧹 [4] 전체 종료 (백엔드 · 프론트 · Suricata · Docker 실습망 정리)"
  print_line

  if pgrep -f '^suricata -i br-minisiem' >/dev/null 2>&1; then
    stop_suricata_process
    ok "Suricata 라이브 캡처 종료 완료"
  else
    info "실행 중인 Suricata 라이브 캡처가 없습니다."
  fi

  if pgrep -f "uvicorn backend.main:app" >/dev/null 2>&1; then
    pkill -f "uvicorn backend.main:app" 2>/dev/null || true
    ok "백엔드(uvicorn :${BACKEND_PORT}) 종료 완료"
  else
    info "실행 중인 백엔드(uvicorn)가 없습니다."
  fi

  if pgrep -f "http\.server ${FRONTEND_PORT}" >/dev/null 2>&1; then
    pkill -f "http\.server ${FRONTEND_PORT}" 2>/dev/null || true
    ok "프론트엔드(http.server :${FRONTEND_PORT}) 종료 완료"
  else
    info "실행 중인 프론트엔드(http.server :${FRONTEND_PORT})가 없습니다."
  fi

  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    if [[ -f "$COMPOSE_FILE" ]]; then
      info "Docker 실습망을 내립니다 (docker compose down)..."
      docker compose -f "$COMPOSE_FILE" down
      ok "Docker 실습망 정리 완료"
    fi
  else
    info "Docker가 꺼져 있거나 설치되지 않아 실습망 정리를 건너뜁니다."
  fi

  sleep 0.5
  if ! is_port_in_use "$BACKEND_PORT" && ! is_port_in_use "$FRONTEND_PORT"; then
    ok "포트 ${BACKEND_PORT}, ${FRONTEND_PORT} 모두 정상 해제되었습니다."
  else
    warn "포트 ${BACKEND_PORT} 또는 ${FRONTEND_PORT}이(가) 여전히 열려 있습니다. 'ss -tlnp | grep -E \":8000|:5500\"' 로 확인해 주세요."
  fi
  print_line
  echo ""
}

# ------------------------------------------------------------------------------
# 메인 메뉴 및 인자 처리
# ------------------------------------------------------------------------------
show_help() {
  cat <<'EOF'
사용법: ./run.sh [모드]

인자 없이 실행하면 한글 대화형 메뉴가 열립니다.

모드(선택):
  1 | basic   기본 모드 (백엔드 :8000 + 프론트엔드 :5500)
  2 | full    풀 모드 (Docker 실습망 + 백엔드[라이브·격리] + 프론트 + Suricata)
  3 | attack  6종 공격 트래픽 실행 (Docker 실습망 실행 중일 때)
  4 | stop    전체 종료 (백엔드 · 프론트 · Suricata · Docker 실습망 정리)
  -h | --help 도움말 표시
EOF
}

show_menu() {
  echo ""
  print_line
  echo "  🛡️  RookiRooki (Mini-SIEM) 통합 실행 런처"
  echo "      초보 관제사·보안 입문자를 위한 원클릭 실행 도구"
  print_line
  echo "  1) 기본 모드       — 백엔드(:8000) + 프론트엔드(:5500)"
  echo "                       (PCAP 파일 업로드 · 샘플 경보 데모용)"
  echo ""
  echo "  2) 풀 모드         — Docker 실습망 + 백엔드(라이브·격리 ON)"
  echo "                       + 프론트엔드 + Suricata 실시간 캡처"
  echo ""
  echo "  3) 6종 공격 실행   — Docker 실습망이 켜져 있을 때 공격 트래픽 발생"
  echo "                       (SQLi · XSS · SSH · 포트스캔 · C2 · SSRF)"
  echo ""
  echo "  4) 전체 종료       — 실행 중인 백엔드 · 프론트 · Suricata"
  echo "                       및 Docker 실습망 모두 정리"
  echo ""
  echo "  0) 나가기"
  print_subline
  echo "  💡 참고: [1] 또는 [2] 시작 시 기존 backend/data/ 는 자동 백업 후"
  echo "           깨끗한 상태로 시작됩니다. 실행 중 Ctrl+C 로 일괄 종료합니다."
  print_line
}

dispatch_choice() {
  local choice="$1"
  case "$choice" in
    1|basic)
      start_mode_basic
      return 0
      ;;
    2|full)
      start_mode_full
      return 0
      ;;
    3|attack)
      run_attack_traffic
      return $?
      ;;
    4|stop|down)
      stop_all_services
      return 0
      ;;
    0|q|Q|exit)
      echo "종료합니다."
      return 0
      ;;
    -h|--help|help)
      show_help
      return 0
      ;;
    *)
      warn "올바른 번호를 입력해 주세요 (0~4)."
      return 2
      ;;
  esac
}

main() {
  if [[ $# -gt 0 ]]; then
    dispatch_choice "$1"
    return $?
  fi

  local choice rc
  while [[ "$SIGNAL_ABORT" -eq 0 ]]; do
    show_menu
    read -r -p "원하시는 작업 번호를 입력하세요 [1-4, 0=나가기]: " choice || break
    if [[ "$SIGNAL_ABORT" -eq 1 ]]; then
      break
    fi

    case "$choice" in
      1|2)
        dispatch_choice "$choice"
        break
        ;;
      3|4)
        rc=0
        dispatch_choice "$choice" || rc=$?
        if [[ "$SIGNAL_ABORT" -eq 1 ]]; then
          break
        fi
        read -r -p "메뉴로 돌아가려면 Enter 를 누르세요 (종료: Ctrl+C)... " _ || break
        ;;
      0|q|Q|exit)
        echo "종료합니다."
        break
        ;;
      *)
        warn "올바른 번호를 입력해 주세요 (0~4)."
        ;;
    esac
  done
}

main "$@"
