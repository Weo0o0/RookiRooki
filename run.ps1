<#
.SYNOPSIS
    RookiRooki (Mini-SIEM) Windows PowerShell 런처
.DESCRIPTION
    현재 프로젝트 폴더의 Windows 경로를 wslpath로 자동 변환한 뒤
    WSL2 Ubuntu 환경으로 진입해 ./run.sh 를 실행합니다.
.PARAMETER Distro
    사용할 WSL2 배포판 이름 (생략 시 Ubuntu 계열을 자동 탐지)
.PARAMETER Mode
    run.sh에 바로 전달할 모드 (예: 1, 2, 3, 4, basic, full, attack, stop)
.EXAMPLE
    .\run.ps1
    .\run.ps1 -Mode 1
    .\run.ps1 -Distro Ubuntu -Mode 2
#>

[CmdletBinding()]
param(
    [string]$Distro = "",
    [string]$Mode = "",
    [switch]$Help
)

$ErrorActionPreference = "Stop"

try {
    [Console]::InputEncoding  = [System.Text.UTF8Encoding]::new($false)
    [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
} catch {
    # 비대화형 호스트에서 콘솔 인코딩 변경이 불가한 경우 무시
}

function Write-Info([string]$Message) {
    Write-Host "[안내] $Message" -ForegroundColor Cyan
}

function Write-Err([string]$Message) {
    Write-Host "[오류] $Message" -ForegroundColor Red
}

function Show-Usage {
    Write-Host ""
    Write-Host "============================================================"
    Write-Host "  RookiRooki (Mini-SIEM) Windows 런처 사용법"
    Write-Host "============================================================"
    Write-Host "  .\run.ps1                  : WSL2 Ubuntu에서 대화형 메뉴 실행"
    Write-Host "  .\run.ps1 -Mode 1          : 기본 모드 바로 실행 (백엔드+프론트)"
    Write-Host "  .\run.ps1 -Mode 2          : 풀 모드 바로 실행 (실습망+라이브+격리)"
    Write-Host "  .\run.ps1 -Mode 3          : 6종 공격 트래픽 실행"
    Write-Host "  .\run.ps1 -Mode 4          : 전체 종료"
    Write-Host "  .\run.ps1 -Distro Ubuntu   : 특정 WSL 배포판 지정"
    Write-Host "============================================================"
    Write-Host ""
}

if ($Help) {
    Show-Usage
    exit 0
}

# 1. WSL 설치 여부 확인
$wslCmd = Get-Command "wsl.exe" -ErrorAction SilentlyContinue
if (-not $wslCmd) {
    Write-Err "wsl.exe 를 찾을 수 없습니다. Windows에서 WSL2 Ubuntu를 먼저 설치해 주세요."
    Write-Host "    설치 명령 (관리자 PowerShell): wsl --install -d Ubuntu"
    Write-Host "    참고 문서: docs\설치_테스트_가이드.md"
    exit 1
}

# 2. 설치된 WSL 배포판 목록 조회 (UTF-16 출력의 NULL 문자 제거)
$rawDistros = & wsl.exe -l -q 2>$null
$distros = @(
    $rawDistros |
        ForEach-Object { ($_ -replace "`0", "").Trim() } |
        Where-Object { $_ -ne "" }
)

if ($distros.Count -eq 0) {
    Write-Err "설치된 WSL2 Linux 배포판이 없습니다."
    Write-Host "    설치 명령 (관리자 PowerShell): wsl --install -d Ubuntu"
    exit 1
}

# 3. 대상 배포판 선택 (docker-desktop 기본 배포판 함정 회피)
$targetDistro = $Distro.Trim()
if ([string]::IsNullOrWhiteSpace($targetDistro)) {
    if ($distros -contains "Ubuntu") {
        $targetDistro = "Ubuntu"
    } else {
        $ubuntuMatch = $distros | Where-Object { $_ -match "^Ubuntu" } | Select-Object -First 1
        if ($ubuntuMatch) {
            $targetDistro = $ubuntuMatch
        } else {
            $linuxMatch = $distros | Where-Object { $_ -notmatch "^docker-desktop" } | Select-Object -First 1
            if ($linuxMatch) {
                $targetDistro = $linuxMatch
            }
        }
    }
}

if ([string]::IsNullOrWhiteSpace($targetDistro)) {
    Write-Err "실행할 Ubuntu WSL 배포판을 찾지 못했습니다."
    Write-Host "    감지된 배포판: $($distros -join ', ')"
    Write-Host "    Ubuntu 설치: wsl --install -d Ubuntu"
    exit 1
}

if (-not ($distros -contains $targetDistro)) {
    Write-Err "지정한 WSL 배포판 '$targetDistro' 을(를) 찾을 수 없습니다."
    Write-Host "    사용 가능한 배포판: $($distros -join ', ')"
    exit 1
}

# 4. 현재 프로젝트 폴더 경로 확인 및 run.sh 존재 점검
$projectWinPath = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    $PSScriptRoot
} else {
    (Get-Location).Path
}

$runShWinPath = Join-Path $projectWinPath "run.sh"
if (-not (Test-Path -LiteralPath $runShWinPath)) {
    Write-Err "run.sh 파일을 찾을 수 없습니다: $runShWinPath"
    exit 1
}

# 5. Windows 경로 -> WSL 경로 자동 변환 (wslpath 사용, --exec 로 백슬래시 보존)
$wslPathRaw = & wsl.exe -d $targetDistro --exec wslpath -a $projectWinPath 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Err "Windows 경로를 WSL 경로로 변환하지 못했습니다."
    Write-Host "    Windows 경로: $projectWinPath"
    Write-Host "    상세 출력  : $($wslPathRaw -join [Environment]::NewLine)"
    exit 1
}

$wslPath = (($wslPathRaw | Select-Object -First 1) -replace "`0", "").Trim()
if ([string]::IsNullOrWhiteSpace($wslPath)) {
    Write-Err "변환된 WSL 경로가 비어 있습니다."
    exit 1
}

Write-Info "WSL2 배포판: $targetDistro"
Write-Info "프로젝트 경로: $wslPath"
Write-Host ""

# 6. WSL2 Ubuntu 프로젝트 폴더로 이동 후 run.sh 실행 (--cd 로 공백/한글 경로 안전 지원)
if ([string]::IsNullOrWhiteSpace($Mode)) {
    & wsl.exe -d $targetDistro --cd $wslPath --exec bash -l ./run.sh
} else {
    & wsl.exe -d $targetDistro --cd $wslPath --exec bash -l ./run.sh $Mode
}

exit $LASTEXITCODE
