@echo off
chcp 65001 >nul
cd /d "%~dp0"
if exist "tools\sap-admin-console.exe" (
  tools\sap-admin-console.exe -config admin-config.json -web web\admin
) else (
  echo 未找到 tools\sap-admin-console.exe，请先执行 scripts\build.ps1 编译。
  exit /b 1
)
