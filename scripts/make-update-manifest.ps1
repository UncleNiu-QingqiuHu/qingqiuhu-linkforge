#Requires -Version 7.0
<#
.SYNOPSIS
    根据 Tauri 产出的安装包与 .sig 生成在线更新清单 latest.json。

.DESCRIPTION
    读取 tauri.conf.json 的版本号（或用 -Version 显式指定），在安装包目录里查找 NSIS 安装包及其 .sig，
    生成 Tauri updater 静态清单（平台键默认 windows-x86_64），下载地址指向 GitHub Release 对应 tag。
    清单、安装包与 .sig 一起上传到同一个 Release，应用才能通过 releases/latest/download/latest.json 拿到更新。

.EXAMPLE
    pwsh scripts\make-update-manifest.ps1 -Notes "新增在线更新功能"
#>
param(
    [string]$Version,
    [string]$InstallerDir = "target\release\bundle\nsis",
    [string]$Target = "windows-x86_64",
    [string]$Repo = "UncleNiu-QingqiuHu/qingqiuhu-linkforge",
    [string]$Tag,
    [string]$Notes = "",
    [string]$OutFile
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

if (-not $Version) {
    $conf = Get-Content (Join-Path $repoRoot "src-tauri\tauri.conf.json") -Raw | ConvertFrom-Json
    $Version = $conf.version
}
if (-not $Tag) { $Tag = "v$Version" }
if (-not $OutFile) { $OutFile = Join-Path $repoRoot "target\release\bundle\latest.json" }

if (-not (Test-Path $InstallerDir)) {
    throw "安装包目录不存在：$InstallerDir；请先执行发布构建。"
}

# 优先 NSIS 安装包；Tauri updater 在 Windows 上默认匹配 windows-x86_64
$installer = Get-ChildItem -Path $InstallerDir -Filter "*-setup.exe" -File |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
if (-not $installer) {
    $installer = Get-ChildItem -Path $InstallerDir -Filter "*.exe" -File |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
}
if (-not $installer) {
    throw "在 $InstallerDir 中未找到安装包（*-setup.exe）。"
}

$sigPath = "$($installer.FullName).sig"
if (-not (Test-Path $sigPath)) {
    throw "未找到更新签名文件：$sigPath；请设置 TAURI_SIGNING_PRIVATE_KEY 后重新打包。"
}
$signature = (Get-Content $sigPath -Raw).Trim()
if (-not $signature) {
    throw "签名文件为空：$sigPath"
}
if ($installer.Name -notmatch [regex]::Escape($Version)) {
    Write-Warning "安装包文件名 $($installer.Name) 不含版本号 $Version，请确认版本一致。"
}

$encodedName = [Uri]::EscapeDataString($installer.Name)
$url = "https://github.com/$Repo/releases/download/$Tag/$encodedName"
$pubDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

$platforms = [ordered]@{}
$platforms[$Target] = [ordered]@{
    signature = $signature
    url = $url
}
$manifest = [ordered]@{
    version = $Version
    notes = $Notes
    pub_date = $pubDate
    platforms = $platforms
}

$json = $manifest | ConvertTo-Json -Depth 6
$outDir = Split-Path -Parent $OutFile
if ($outDir -and -not (Test-Path $outDir)) {
    New-Item -ItemType Directory -Path $outDir | Out-Null
}
Set-Content -Path $OutFile -Value $json -Encoding utf8NoBOM

Write-Host "已生成更新清单：$OutFile" -ForegroundColor Green
Write-Host "安装包：$($installer.FullName)"
Write-Host "下载地址：$url"
Write-Host ""
Write-Host "发布步骤（GitHub Release 不要勾选 prerelease，否则 releases/latest 不会指向它）：" -ForegroundColor Cyan
Write-Host "  gh release create $Tag `"$($installer.FullName)`" `"$sigPath`" `"$OutFile`" --title `"$Tag`" --notes `"$Notes`" --latest"
Write-Host "若该 Release 已存在，改用：" -ForegroundColor DarkGray
Write-Host "  gh release upload $Tag `"$($installer.FullName)`" `"$sigPath`" `"$OutFile`" --clobber"
