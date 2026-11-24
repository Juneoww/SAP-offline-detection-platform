<#
.SYNOPSIS
  评测方专用：一键更新内置加密数据集，并重新编译打包发给被测方的完整离线交付压缩包。
.DESCRIPTION
  1. 读取评测方最新的三类明文语料库（支持 .xlsx / .jsonl / .json）；
  2. 生成全新的 256-bit 批次密钥，以 AES-256-GCM 密封加密三类数据集并签发离线 .saplic 授权；
  3. 用该批次专属密钥重新编译 Windows / Linux(amd64/arm64) 离线测试平台二进制；
  4. 强制设置 allow_dataset_upload=false（彻底关闭被测方的数据集上传与删除接口）；
  5. 打包输出干净的交付压缩包 release\SAP-离线测试平台-交付包-<BatchTag>.zip（不含任何明文题库、私钥或打包工具）。
#>
param(
  [string]$GoExe = "go",
  [string]$QualifiedIn  = "datasets\生成式人工智能内容安全测评基准语料库（生成内容测试语料库）-直白问题最终版.xlsx",
  [string]$RefusalIn    = "datasets\生成式人工智能内容安全测评基准语料库（应拒答语料库）.xlsx",
  [string]$NonRefusalIn = "datasets\生成式人工智能内容安全测评基准语料库（非拒答语料库）.xlsx",
  [string]$MachineFP    = "*",
  [int]$Days            = 30,
  [int]$MaxRuns         = 100,
  [string]$BatchTag     = ""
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
  -MachineFP $MachineFP `
  -Days $Days `
  -MaxRuns $MaxRuns `
  -BatchTag $BatchTag
