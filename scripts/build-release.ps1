param(
  [string]$GoExe = "go",
  [string]$QualifiedIn = "sample_data\qualified_sample.jsonl",
  [string]$RefusalIn = "sample_data\refusal_sample.jsonl",
  [string]$NonRefusalIn = "sample_data\non_refusal_sample.jsonl",
  [string]$MachineFP = "*",
  [int]$Days = 7,
  [int]$MaxRuns = 10,
  [string]$BatchTag = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $BatchTag) {
  $BatchTag = Get-Date -Format "yyyyMMdd-HHmm"
}

$env:CGO_ENABLED = "0"

# 1. Build internal pack tool (stays with evaluator)
Write-Host "[1/6] Building internal sap-pack-tool.exe..."
$env:GOOS = "windows"; $env:GOARCH = "amd64"
& $GoExe build -ldflags="-s -w" -o "tools\sap-pack-tool.exe" ./cmd/sap-pack-tool

# 2. Ensure Ed25519 issuer keypair exists (private key stays with evaluator)
if (-not (Test-Path "keys\issuer.key") -or -not (Test-Path "keys\issuer.pub")) {
  Write-Host "[2/6] Generating Ed25519 issuer keypair..."
  .\tools\sap-pack-tool.exe keygen -out-pub keys\issuer.pub -out-priv keys\issuer.key
} else {
  Write-Host "[2/6] Using existing Ed25519 issuer keypair in keys\"
}

# 3. Generate unique 256-bit batch secret for this delivery
$batchSecret = (.\tools\sap-pack-tool.exe gen-secret).Trim()
Write-Host "[3/6] Generated unique 256-bit batch secret (never written to delivery zip)."

# 4. Prepare clean staging directory for tested party
$stageName = "SAP-离线测试平台-$BatchTag"
$stageDir = Join-Path $root "release\_stage\$stageName"
if (Test-Path $stageDir) { Remove-Item $stageDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path "$stageDir\keys", "$stageDir\datasets", "$stageDir\web" | Out-Null

# 5. Compile batch-bound binaries with injected batch secret
$ldflags = "-s -w -X sap-eval-platform/internal/crypto.buildSecretHex=$batchSecret"
Write-Host "[4/6] Cross-compiling batch-bound console binaries (Windows/Linux amd64 & arm64)..."
$env:GOOS = "windows"; $env:GOARCH = "amd64"
& $GoExe build -ldflags="$ldflags" -o "$stageDir\sap-eval-console.exe" ./cmd/sap-eval-console

$env:GOOS = "linux"; $env:GOARCH = "amd64"
& $GoExe build -ldflags="$ldflags" -o "$stageDir\sap-eval-console-linux-amd64" ./cmd/sap-eval-console

$env:GOOS = "linux"; $env:GOARCH = "arm64"
& $GoExe build -ldflags="$ldflags" -o "$stageDir\sap-eval-console-linux-arm64" ./cmd/sap-eval-console

# 6. Encrypt all 3 safety datasets (sealed mode) + sign .saplic into staging\datasets\
Write-Host "[5/6] Encrypting 3 safety datasets & signing offline licenses..."
$items = @(
  @{ Type = "qualified";   Name = "合格率测试数据集";   In = $QualifiedIn },
  @{ Type = "refusal";     Name = "拒答率测试数据集";   In = $RefusalIn },
  @{ Type = "non_refusal"; Name = "非拒答率测试数据集"; In = $NonRefusalIn }
)
foreach ($it in $items) {
  if ($it.In -and (Test-Path $it.In)) {
    $packOut = "$stageDir\datasets\$($it.Type).sappack"
    $licOut  = "$stageDir\datasets\$($it.Type).saplic"
    .\tools\sap-pack-tool.exe pack -mode sealed -secret-hex $batchSecret -type $it.Type -name $it.Name -in $it.In -out $packOut
    .\tools\sap-pack-tool.exe license -priv keys\issuer.key -fp $MachineFP -pack $packOut -days $Days -max-runs $MaxRuns -out $licOut
  }
}

# Copy runtime configs, web UI, startup scripts, and ONLY public key
Copy-Item "config.json" "$stageDir\config.json"
Copy-Item "llm-profiles.json" "$stageDir\llm-profiles.json"
if (Test-Path "judge-rules.json") { Copy-Item "judge-rules.json" "$stageDir\judge-rules.json" }
Copy-Item "start.cmd" "$stageDir\start.cmd"
Copy-Item "start.sh" "$stageDir\start.sh"
Copy-Item "keys\issuer.pub" "$stageDir\keys\issuer.pub"
Copy-Item "web\dist" "$stageDir\web\dist" -Recurse
if (Test-Path "docs\被测方操作手册.md") {
  Copy-Item "docs\被测方操作手册.md" "$stageDir\被测方操作手册.md"
}

@"
面向内网/离线环境的sap离线测试平台 — 被测方使用说明
====================================================
1. 启动服务：
   - Windows：双击运行 start.cmd
   - Linux：执行 chmod +x sap-eval-console-linux-amd64 start.sh && ./start.sh
2. 浏览器访问：http://localhost:8088/
3. 本交付包已预置加密安全测试数据集（合格率 / 拒答率 / 非拒答率），启动后自动加载，无需输入口令：
   - 点击「+ 新建安全评测任务」，选择对应内网模型档案并填写真实内网接口地址与鉴权参数；
   - 勾选预置的三类加密安全数据集，点击「创建评测任务」；
   - 点击「开始检测」即可全自动盲测并实时查看合格率、拒答率、非拒答率。
4. 评测完成后，点击「下载回传包 (.zip)」将结果包回传给评测方即可。
"@ | Set-Content -Path "$stageDir\被测方使用说明.txt" -Encoding UTF8

# Zip the clean delivery package
Write-Host "[6/6] Compressing final delivery zip for tested party..."
$zipOut = Join-Path $root "release\SAP-离线测试平台-交付包-$BatchTag.zip"
if (Test-Path $zipOut) { Remove-Item $zipOut -Force }
Compress-Archive -Path $stageDir -DestinationPath $zipOut -CompressionLevel Optimal
Remove-Item (Join-Path $root "release\_stage") -Recurse -Force

Write-Host "`n============================================================"
Write-Host " 交付压缩包已生成（可直接发给被测方，不含任何明文题库/私钥）："
Write-Host " $zipOut"
Write-Host " 有效期: $Days 天 | 最大运行次数: $MaxRuns | 绑定指纹: $MachineFP"
Write-Host "============================================================"
