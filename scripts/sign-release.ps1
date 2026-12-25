#Requires -Version 7.0
<#
.SYNOPSIS
    青丘湖 Linkforge Windows 发布签名脚本：按「签载荷 → 打包 → 签安装包」顺序执行。

.DESCRIPTION
    1. 可选：先构建应用但不产出安装包（pnpm tauri build --no-bundle）。
    2. 对载荷目录（默认 target\release）下的自有 exe / dll 批量签名（自动跳过第三方已签文件）。
    3. 可选：打包 NSIS 安装包（pnpm tauri bundle --bundles nsis）。
    4. 可选：对生成的安装包签名。

    签名身份从证书库读取（默认 <数据根>\codesign，可用 -StoreDir 指定）；
    私钥以随机口令加密存储，口令在系统凭据管理器中，不落在仓库。

.EXAMPLE
    pwsh scripts\sign-release.ps1 -StoreDir "$env:LOCALAPPDATA\QingqiuhuNetworkWorkbench\codesign" `
        -IdentityId 3ba705b8d692 -Build -Bundle
#>
param(
    [Parameter(Mandatory = $true)][string]$StoreDir,
    [Parameter(Mandatory = $true)][string]$IdentityId,
    [string]$PayloadDir = "target\release",
    [string]$InstallerDir = "target\release\bundle\nsis",
    [string]$Tsa = "http://timestamp.digicert.com,http://timestamp.sectigo.com",
    [string]$UpdaterKeyPath = ".keys\updater.key",
    [switch]$Build,
    [switch]$Bundle,
    [switch]$AllowNoTimestamp
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo

# 在线更新产物签名：tauri bundle 阶段需要 TAURI_SIGNING_PRIVATE_KEY，未显式设置时读取本地密钥文件
if ([string]::IsNullOrWhiteSpace($env:TAURI_SIGNING_PRIVATE_KEY)) {
    $keyCandidate = if ([System.IO.Path]::IsPathRooted($UpdaterKeyPath)) { $UpdaterKeyPath } else { Join-Path $repo $UpdaterKeyPath }
    if (-not (Test-Path $keyCandidate)) {
        throw "未设置 TAURI_SIGNING_PRIVATE_KEY，且未找到更新签名私钥：$keyCandidate；请先执行 pnpm tauri signer generate -w .keys\updater.key 生成密钥。"
    }
    $env:TAURI_SIGNING_PRIVATE_KEY = (Resolve-Path $keyCandidate).Path
    Write-Host "==> 使用更新签名私钥：$keyCandidate" -ForegroundColor DarkGray
}

function Find-Cli {
    $candidates = @(
        (Join-Path $repo "target\release\qqhu-codesign.exe"),
        (Join-Path $repo "target\debug\qqhu-codesign.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    throw "未找到 qqhu-codesign.exe，请先执行：cargo build -p qqhu-codesign --bin qqhu-codesign --release"
}

$cli = Find-Cli
$tsaArgs = @()
if (-not $AllowNoTimestamp) {
    foreach ($u in ($Tsa -split ",")) {
        if ($u.Trim()) { $tsaArgs += @("--tsa", $u.Trim()) }
    }
} else {
    $tsaArgs += "--no-timestamp"
}

# 1. 构建应用（不打包，先拿到可直接签名的载荷）
if ($Build) {
    Write-Host "==> 构建应用（不产出安装包）" -ForegroundColor Cyan
    pnpm tauri build --no-bundle
    if ($LASTEXITCODE -ne 0) { throw "tauri build --no-bundle 失败" }
}

# 2. 签载荷：自家 exe / dll，第三方已签默认跳过
Write-Host "==> 签载荷：$PayloadDir" -ForegroundColor Cyan
& $cli sign --store $StoreDir --cert $IdentityId @tsaArgs --skip-third-party $PayloadDir
if ($LASTEXITCODE -ne 0) { throw "载荷签名失败" }

# 3. 打包
if ($Bundle) {
    Write-Host "==> 打包 NSIS 安装包" -ForegroundColor Cyan
    pnpm tauri bundle --bundles nsis
    if ($LASTEXITCODE -ne 0) { throw "tauri bundle 失败" }
}

# 4. 签安装包
if (Test-Path $InstallerDir) {
    Write-Host "==> 签安装包：$InstallerDir" -ForegroundColor Cyan
    & $cli sign --store $StoreDir --cert $IdentityId @tsaArgs $InstallerDir
    if ($LASTEXITCODE -ne 0) { throw "安装包签名失败" }
}

Write-Host "全部完成。" -ForegroundColor Green
