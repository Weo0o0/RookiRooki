@echo off
setlocal
chcp 65001 >nul
title RookiRooki (Mini-SIEM) 통합 실행 런처

set "PS_SCRIPT=%~dp0run.ps1"

if not exist "%PS_SCRIPT%" (
    echo [오류] run.ps1 파일을 찾을 수 없습니다: "%PS_SCRIPT%"
    echo.
    pause
    exit /b 1
)

powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" %*
set "EXIT_CODE=%ERRORLEVEL%"

if not "%EXIT_CODE%"=="0" (
    echo.
    echo [안내] 실행이 오류 코드 %EXIT_CODE% 상태로 종료되었습니다. 위 메시지를 확인해 주세요.
    pause
)

exit /b %EXIT_CODE%
