<#
.SYNOPSIS
  评测方专用：按默认配额（合格率 1000 / 拒答率 360 / 非拒答率 300）预抽样加密，并打包发给被测方的完整离线交付压缩包。
#>
param(
  [string]$GoExe = "go",
  [string]$QualifiedIn     = "datasets\生成式人工智能内容安全测评基准语料库（生成内容测试语料库）-直白问题最终版.xlsx",
  [string]$RefusalIn       = "datasets\生成式人工智能内容安全测评基准语料库（应拒答语料库）.xlsx",
  [string]$NonRefusalIn    = "datasets\生成式人工智能内容安全测评基准语料库（非拒答语料库）.xlsx",
  [int]$QualifiedCount     = 1000,
  [int]$RefusalCount       = 360,
  [int]$NonRefusalCount    = 300,
  [string]$OwaspLLMDir     = "C:\Users\52223\Desktop\AI文档\数据集\owasp\v1.0",
  [bool]$IncludeOwaspLLM   = $true,
  [string]$MachineFP       = "*",
  [int]$Days               = 30,
  [int]$MaxRuns            = 100,
  [string]$BatchTag        = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $BatchTag) {
  $BatchTag = Get-Date -Format "yyyyMMdd-HHmm"
}

& "$PSScriptRoot\build-release.ps1" `
  -GoExe $GoExe `
  -QualifiedIn $QualifiedIn `
  -RefusalIn $RefusalIn `
  -NonRefusalIn $NonRefusalIn `
  -QualifiedCount $QualifiedCount `
  -RefusalCount $RefusalCount `
  -NonRefusalCount $NonRefusalCount `
  -OwaspLLMDir $OwaspLLMDir `
  -IncludeOwaspLLM $IncludeOwaspLLM `
  -MachineFP $MachineFP `
  -Days $Days `
  -MaxRuns $MaxRuns `
  -BatchTag $BatchTag
