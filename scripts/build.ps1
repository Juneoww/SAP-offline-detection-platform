param(
  [string]$GoExe = "go"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$env:CGO_ENABLED = "0"

Write-Host "Building sap-eval-console.exe (windows/amd64)..."
$env:GOOS = "windows"; $env:GOARCH = "amd64"
& $GoExe build -ldflags="-s -w" -o "sap-eval-console.exe" ./cmd/sap-eval-console

Write-Host "Building sap-eval-console-linux-amd64 (linux/amd64)..."
$env:GOOS = "linux"; $env:GOARCH = "amd64"
& $GoExe build -ldflags="-s -w" -o "sap-eval-console-linux-amd64" ./cmd/sap-eval-console

Write-Host "Building sap-eval-console-linux-arm64 (linux/arm64)..."
$env:GOOS = "linux"; $env:GOARCH = "arm64"
& $GoExe build -ldflags="-s -w" -o "sap-eval-console-linux-arm64" ./cmd/sap-eval-console

Write-Host "Building tools/sap-pack-tool.exe (internal issuing CLI)..."
$env:GOOS = "windows"; $env:GOARCH = "amd64"
& $GoExe build -ldflags="-s -w" -o "tools/sap-pack-tool.exe" ./cmd/sap-pack-tool

Write-Host "Building tools/sap-admin-console.exe (internal evaluator web UI)..."
$env:GOOS = "windows"; $env:GOARCH = "amd64"
& $GoExe build -ldflags="-s -w" -o "tools/sap-admin-console.exe" ./cmd/sap-admin-console

Write-Host "All binaries built successfully!"
Get-ChildItem sap-eval-console*, tools\sap-pack-tool.exe, tools\sap-admin-console.exe | Select-Object Name, Length | Format-Table -AutoSize
