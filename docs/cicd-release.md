# CI/CD 自动发版说明（GitHub Actions）

> 状态：流水线与发布脚本已落地（2026-12-30），首次真实运行待推送 `v4.4.9` 标签验证
> 关联文件：`.github/workflows/ci.yml`、`.github/workflows/release.yml`、`scripts/ci/release.mjs`、`scripts/sign-release.ps1`

## 1. 流水线结构

`ci.yml` 在拉取请求、`main` 分支推送与手工触发时运行，其中前端任务在 Ubuntu 上执行 `pnpm install --frozen-lockfile` 与 `pnpm build`（含 TypeScript 类型检查），Rust 任务在 `windows-latest`、`ubuntu-24.04`、`macos-latest` 三平台矩阵上执行 `cargo test --workspace --locked`，Linux 任务会先安装 `libwebkit2gtk-4.1-dev` 等系统依赖，所有第三方 Action 均按提交 SHA 锁定并对 Cargo 构建产物做缓存。

`release.yml` 由推送 `v*` 语义化标签触发，先由 `verify` 任务调用 `scripts/ci/release.mjs check` 校验标签版本与 `Cargo.toml`、`package.json`、`src-tauri/tauri.conf.json` 三处版本号以及 `CHANGELOG.md` 条目完全一致，任何一处不一致立即失败且不进入构建；随后 `build` 任务在四个平台上并行构建，其中 `windows-latest` 产出 `windows-x86_64`，`ubuntu-24.04` 产出 `linux-x86_64`，`macos-latest`（Apple Silicon）产出 `darwin-aarch64`，`macos-15-intel` 产出 `darwin-x86_64`，每个平台构建完成后由 `release.mjs stage` 把中文产物名规范化为 ASCII 资产名并写出清单片段；四个平台全部成功后 `publish` 任务合并清单片段生成 `latest.json`、从 `CHANGELOG.md` 抽取本版本发布说明并创建或更新 GitHub Release，最后调用 `release.mjs verify` 在线校验 `releases/latest/download/latest.json` 版本、四个平台键与各资产下载地址均可达。

## 2. 各平台构建与签名边界

Windows 任务先用 `cargo build -p qqhu-codesign --bin qqhu-codesign --release --locked` 构建签名 CLI，再从 Secret 解码代码签名 PFX 并导入临时证书库，随后调用 `scripts/sign-release.ps1 -Build -Bundle` 按「构建 `--no-bundle` → 写 bundle 标记 → 签载荷 → 打包 NSIS → 签安装包 → 重签更新器 `.sig`」顺序完成构建与 Authenticode 签名，构建结束后用 `qqhu-codesign verify` 校验主程序与安装包均通过验签。

macOS 任务在 `TAURI_SIGNING_PRIVATE_KEY` 与 `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` 注入下执行 `pnpm tauri build --ci --config '{"bundle":{"macOS":{"signingIdentity":"-"}}}'`，以 ad-hoc 签名产出 `.app`、`.dmg`、`.app.tar.gz` 与 `.sig`，因当前继续使用自签根 CA 且没有 Apple Developer ID 与公证凭据，macOS 产物未做 Apple 公证、首次打开需用户在 Finder 中右键打开，macOS 的 Authenticode 等价签名不在现版本签名引擎覆盖范围内。

Linux 任务安装 Tauri 打包依赖后执行 `pnpm tauri build --ci --bundles appimage deb`，产出 `.AppImage`、`.AppImage.sig` 与 `.deb`，Linux 侧没有 Authenticode 等价代码签名，更新完整性由 minisign 更新签名覆盖；四个平台的更新签名都使用同一把 minisign 密钥，`latest.json` 的 `signature` 字段嵌入对应平台 `.sig` 文件内容，下载地址指向该平台规范化后的 ASCII 资产名。

## 3. GitHub Secrets 清单

以下四项仓库 Secret 需要配置在 `UncleNiu-QingqiuHu/qingqiuhu-linkforge` 的 `Settings → Secrets and variables → Actions` 中（也可用 `gh secret set` 设置）：

| Secret 名称 | 内容 | 本机来源 |
|---|---|---|
| `TAURI_SIGNING_PRIVATE_KEY` | minisign 更新私钥的完整文本（含注释行），用于签名更新产物 | `.keys/updater-v2.key` |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | 对应私钥口令 | `.keys/updater-v2.key.pass` |
| `QQHU_CODESIGN_PFX_BASE64` | 代码签名身份 PFX 的 Base64 单行文本 | `.keys/codesign-ci.pfx` 做 Base64 编码 |
| `QQHU_CODESIGN_PFX_PASSWORD` | 上述 PFX 的导出密码 | `.keys/codesign-ci.pfx.pass` |

本机 `.keys/` 目录已被 `.gitignore` 排除，`updater-v2.key.pass` 与 `codesign-ci.pfx.pass` 只作一次性转移载体，牛叔把私钥、口令与 PFX 写入密码管理器并配置到 GitHub Secrets 后应当删除这两个明文口令文件；`QQHU_CODESIGN_PFX_BASE64` 可在 PowerShell 中用 `[Convert]::ToBase64String([IO.File]::ReadAllBytes(".keys\codesign-ci.pfx"))` 生成并直接写入 Secret，避免在终端回显内容。

## 4. 更新密钥轮换

本轮已用带口令的新密钥替换 `src-tauri/tauri.conf.json` 中的 `plugins.updater.pubkey`，新私钥位于 `.keys/updater-v2.key`、口令位于 `.keys/updater-v2.key.pass`，旧的无口令联调密钥 `.keys/updater.key` 停止使用并仅作历史归档；牛叔已确认无需兼容 `v4.4.8` 及更早的存量客户端，因此 `v4.4.9` 起直接使用新密钥签名，不做桥接版本，已安装旧版本的用户需要手工安装一次 `v4.4.9` 才能接入后续在线更新链路。

## 5. 发版操作步骤

1. 修改代码并同步提升 `Cargo.toml` 的 `[workspace.package].version`、`package.json`、`src-tauri/tauri.conf.json` 版本号，在 `CHANGELOG.md` 添加 `## [版本号] — 日期` 条目，提交到 `main` 分支。
2. 打标签并推送：`git tag v4.4.9 && git push origin main v4.4.9`；推送标签即触发 `release.yml`，无需人工审批，`verify` 会先拦截版本不一致或缺失变更日志的情况。
3. 观察 Actions 运行：四个平台构建全部成功后才进入 `publish`，发布完成后 `verify` 任务会拉取线上 `latest.json` 并逐一校验四平台资产地址返回 HTTP 200。
4. 需要重跑时先确认 `verify` 一致，再在 Actions 页面选择 `Re-run all jobs`，`publish` 对已存在的 Release 使用 `gh release upload --clobber` 覆盖上传并刷新 `latest` 标记。

## 6. 回滚与应急

发布后发现严重缺陷时，执行 `gh release edit vX.Y.Z --prerelease` 把该版本移出 `latest`，GitHub 的 `releases/latest` 会回退到上一个正式版本，已安装客户端的版本号高于旧版本不会触发降级，因此需要通知用户手工重装上一版本；如需完全撤下资产，执行 `gh release delete vX.Y.Z --yes --cleanup-tag` 并删除远端标签，但已经下载或安装该版本的用户不受影响。若仅为流水线构建失败尚无产物，可直接删除本次标签后修复重推。

## 7. 首次运行待验证项

由于本机无法执行 GitHub Actions，以下环节需由首次 `v4.4.9` 标签运行给出硬证据：Windows 托管运行器上 `qqhu-codesign cert import` 写入系统凭据管理器是否成功、`qqhu-codesign verify` 对主程序与 NSIS 安装包是否均返回成功；macOS 上 `pnpm tauri build` 是否产出预期的 `.dmg`、`.app.tar.gz` 与 `.sig` 文件名；Linux 上 `pnpm tauri build --bundles appimage deb` 是否产出 `.AppImage.sig` 与 `.deb`；`publish` 阶段合并后的 `latest.json` 是否可被线上 `verify` 校验通过。任何一步失败都会让工作流停在构建或发布前，不会产生半成品 Release。
