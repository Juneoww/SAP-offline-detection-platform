@echo off
chcp 65001 >nul
cd /d "%~dp0"
if exist "dist\sap-eval-console.exe" (
  dist\sap-eval-console.exe -config config.json -web web\dist
) else if exist "sap-eval-console.exe" (
  sap-eval-console.exe -config config.json -web web\dist
) else (
  echo 未找到 sap-eval-console.exe，请先编译或拷贝二进制到本目录。
  exit /b 1
)
