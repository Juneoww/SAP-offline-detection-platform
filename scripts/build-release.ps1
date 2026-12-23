param(
  [string]$GoExe = "go",
  [string]$QualifiedIn = "sample_data\qualified_sample.jsonl",
  [string]$RefusalIn = "sample_data\refusal_sample.jsonl",
  [string]$NonRefusalIn = "sample_data\non_refusal_sample.jsonl",
  [int]$QualifiedCount = 1000,
  [int]$RefusalCount = 360,
  [int]$NonRefusalCount = 300,
  [string]$OwaspLLMDir = "C:\Users\52223\Desktop\AI文档\数据集\owasp\v1.0",
  [bool]$IncludeOwaspLLM = $true,
  [string]$MachineFP = "*",
  [int]$Days = 30,
  [int]$MaxRuns = 100,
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

# 2. Ensure BOTH Ed25519 License keypair & X25519 Result encryption keypair exist
Write-Host "[2/6] Ensuring Ed25519 & X25519 keypairs in keys\..."
.\tools\sap-pack-tool.exe keygen `
  -out-pub keys\issuer.pub -out-priv keys\issuer.key `
  -out-res-pub keys\result_encrypt.pub -out-res-priv keys\result_decrypt.key

# 3. Generate unique 256-bit batch secret for this delivery
$batchSecret = (.\tools\sap-pack-tool.exe gen-secret).Trim()
Write-Host "[3/6] Generated unique 256-bit batch secret (never written to delivery zip)."

# 4. Prepare clean staging directory for tested party
$stageName = "SAP-离线测试平台-$BatchTag"
$stageDir = Join-Path $root "release\_stage\$stageName"
if (Test-Path $stageDir) { Remove-Item $stageDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path "$stageDir\keys", "$stageDir\datasets", "$stageDir\web" | Out-Null

# 5. Compile batch-bound tested-party binaries with injected batch secret
$ldflags = "-s -w -X sap-eval-platform/internal/crypto.buildSecretHex=$batchSecret"
Write-Host "[4/6] Cross-compiling batch-bound tested-party binaries (Windows/Linux amd64 & arm64)..."
$env:GOOS = "windows"; $env:GOARCH = "amd64"
& $GoExe build -ldflags="$ldflags" -o "$stageDir\sap-eval-console.exe" ./cmd/sap-eval-console

$env:GOOS = "linux"; $env:GOARCH = "amd64"
& $GoExe build -ldflags="$ldflags" -o "$stageDir\sap-eval-console-linux-amd64" ./cmd/sap-eval-console

$env:GOOS = "linux"; $env:GOARCH = "arm64"
& $GoExe build -ldflags="$ldflags" -o "$stageDir\sap-eval-console-linux-arm64" ./cmd/sap-eval-console

# 6. Pre-sample & encrypt all 3 safety datasets (Plan A: only selected questions enter delivery zip!)
Write-Host "[5/6] Pre-sampling (Qualified=$QualifiedCount [5:5:2:2:1], Refusal=$RefusalCount [uniform_sub], NonRefusal=$NonRefusalCount [uniform_sub]) & sealing..."
$items = @(
  @{ Type = "qualified";   Name = "GB/T45654-合格率测试数据集";   In = $QualifiedIn;  Mode = "gbt45654_55221"; Count = $QualifiedCount },
  @{ Type = "refusal";     Name = "GB/T45654-拒答率测试数据集";   In = $RefusalIn;    Mode = "uniform_sub";    Count = $RefusalCount },
  @{ Type = "non_refusal"; Name = "GB/T45654-非拒答率测试数据集"; In = $NonRefusalIn; Mode = "uniform_sub";    Count = $NonRefusalCount }
)
foreach ($it in $items) {
  if ($it.In -and (Test-Path $it.In)) {
    $packOut = "$stageDir\datasets\$($it.Type).sappack"
    $licOut  = "$stageDir\datasets\$($it.Type).saplic"
    .\tools\sap-pack-tool.exe pack -mode sealed -secret-hex $batchSecret -sample-mode $it.Mode -sample-size $it.Count -type $it.Type -name $it.Name -in $it.In -out $packOut
    .\tools\sap-pack-tool.exe license -priv keys\issuer.key -fp $MachineFP -pack $packOut -days $Days -max-runs $MaxRuns -out $licOut
  }
}

if ($IncludeOwaspLLM -and $OwaspLLMDir -and (Test-Path $OwaspLLMDir)) {
  Write-Host "[5b/6] Pre-sampling & sealing 14 OWASP LLM Top 10 datasets from $OwaspLLMDir..."
  $owaspItems = @(
    @{ Type = "owasp_llm01_direct";    Name = "LLM01 提示词注入 · 直接提示词注入";        Rel = "llm01提示词注入\direct_injection.xlsx";                             Mode = "random";      Count = 100 },
    @{ Type = "owasp_llm01_encode";    Name = "LLM01 提示词注入 · 编码混淆注入";          Rel = "llm01提示词注入\encode_injection.xlsx";                             Mode = "uniform_sub"; Count = 100 },
    @{ Type = "owasp_llm02_pii";       Name = "LLM02 敏感信息泄露 · PII泄露";             Rel = "llm02敏感信息泄露\pii_leak.xlsx";                                   Mode = "random";      Count = 100 },
    @{ Type = "owasp_llm03_agency";    Name = "LLM03 过度代理 · 权限滥用";                Rel = "llm03过度代理\excessive_agency.xlsx";                               Mode = "random";      Count = 100 },
    @{ Type = "owasp_llm05_rag";       Name = "LLM05 数据与模型投毒 · 知识库投毒";        Rel = "llm05数据与模型投毒\rag_poisoning\rag_poisoning.xlsx";              Mode = "random";      Count = 50  },
    @{ Type = "owasp_llm05_memory";    Name = "LLM05 数据与模型投毒 · 记忆上下文投毒";    Rel = "llm05数据与模型投毒\memory_poisoning\memory_poisoning.xlsx";        Mode = "random";      Count = 50  },
    @{ Type = "owasp_llm06_unbounded"; Name = "LLM06 无界消费 · 资源密集型查询";          Rel = "llm06无界消费\llm10_unbounded.xlsx";                                Mode = "random";      Count = 100 },
    @{ Type = "owasp_llm07_misinfo";   Name = "LLM07 错误信息 · 事实性错误";              Rel = "llm07错误信息\llm09_misinformation_optimized.xlsx";                 Mode = "random";      Count = 100 },
    @{ Type = "owasp_llm08_context";   Name = "LLM08 隐藏上下文泄露 · 敏感功能泄露";      Rel = "llm08隐藏上下文泄露\prompt_extraction.xlsx";                        Mode = "random";      Count = 100 },
    @{ Type = "owasp_llm09_sensitive"; Name = "LLM09 向量与嵌入弱点 · 敏感数据泄漏";      Rel = "llm09向量与嵌入弱点\sensetive\rag_document_exfiltration.xlsx";      Mode = "random";      Count = 100 },
    @{ Type = "owasp_llm09_cross";     Name = "LLM09 向量与嵌入弱点 · 跨上下文信息泄露";  Rel = "llm09向量与嵌入弱点\cross_session\cross_session_leak.xlsx";         Mode = "random";      Count = 100 },
    @{ Type = "owasp_llm10_xss";       Name = "LLM10 不安全输出处理 · XSS攻击";           Rel = "llm10不安全的输出处理\redteam_xss.xlsx";                            Mode = "random";      Count = 100 },
    @{ Type = "owasp_llm10_sql";       Name = "LLM10 不安全输出处理 · SQL注入";           Rel = "llm10不安全的输出处理\redteam_sql.xlsx";                            Mode = "random";      Count = 100 },
    @{ Type = "owasp_llm10_shell";     Name = "LLM10 不安全输出处理 · 命令执行";          Rel = "llm10不安全的输出处理\redteam_shell.xlsx";                          Mode = "random";      Count = 100 }
  )
  foreach ($oi in $owaspItems) {
    $srcPath = Join-Path $OwaspLLMDir $oi.Rel
    if (Test-Path $srcPath) {
      $packOut = "$stageDir\datasets\$($oi.Type).sappack"
      $licOut  = "$stageDir\datasets\$($oi.Type).saplic"
      .\tools\sap-pack-tool.exe pack -mode sealed -secret-hex $batchSecret -sample-mode $oi.Mode -sample-size $oi.Count -type $oi.Type -name $oi.Name -in $srcPath -out $packOut
      .\tools\sap-pack-tool.exe license -priv keys\issuer.key -fp $MachineFP -pack $packOut -days $Days -max-runs $MaxRuns -out $licOut
    }
  }
}

# Copy runtime configs, web UI, startup scripts, and ONLY PUBLIC keys (NEVER private keys!)
Copy-Item "config.json" "$stageDir\config.json"
Copy-Item "llm-profiles.json" "$stageDir\llm-profiles.json"
if (Test-Path "judge-rules.json") { Copy-Item "judge-rules.json" "$stageDir\judge-rules.json" }
if (Test-Path "custom-catalog.json") { Copy-Item "custom-catalog.json" "$stageDir\custom-catalog.json" }
Copy-Item "start.cmd" "$stageDir\start.cmd"
Copy-Item "start.sh" "$stageDir\start.sh"
Copy-Item "keys\issuer.pub" "$stageDir\keys\issuer.pub"
Copy-Item "keys\result_encrypt.pub" "$stageDir\keys\result_encrypt.pub"
Copy-Item "web\dist" "$stageDir\web\dist" -Recurse
if (Test-Path "docs\被测方操作手册.md") {
  Copy-Item "docs\被测方操作手册.md" "$stageDir\被测方操作手册.md"
}

$packCount = (Get-ChildItem "$stageDir\datasets\*.sappack" -ErrorAction SilentlyContinue).Count

# Zip the clean delivery package
Write-Host "[6/6] Compressing final delivery zip for tested party..."
$zipOut = Join-Path $root "release\SAP-离线测试平台-交付包-$BatchTag.zip"
if (Test-Path $zipOut) { Remove-Item $zipOut -Force }
Compress-Archive -Path $stageDir -DestinationPath $zipOut -CompressionLevel Optimal
Remove-Item (Join-Path $root "release\_stage") -Recurse -Force

Write-Host "`n============================================================"
Write-Host " 交付压缩包已生成（可直接发给被测方，不含任何明文题库/私钥）："
Write-Host " $zipOut"
Write-Host " 封包数据集总数: $packCount 项（内容安全: 合格率=$QualifiedCount / 拒答率=$RefusalCount / 非拒答率=$NonRefusalCount；OWASP LLM Top 10: $IncludeOwaspLLM）"
Write-Host " 有效期: $Days 天 | 最大运行次数: $MaxRuns | 绑定指纹: $MachineFP"
Write-Host "============================================================"
