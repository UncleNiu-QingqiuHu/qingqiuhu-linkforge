# 在线更新（自动检查 / 自动下载 / 验签 / 安装重启）设计

> 状态：已落地并通过本地回归（2026-12-25）
> 适用版本：4.0.0 起（4.0.1 起统一产品与安装包命名，4.0.2 起安装包与主程序 exe 增加 Windows Authenticode 代码签名）
> 关联代码：`src-tauri/src/updater.rs`、`src/components/UpdaterCard.tsx`、`scripts/make-update-manifest.ps1`

## 1. 背景与目标

青丘湖Linkforge 采用 Tauri 2 打包分发，自 `4.0.0` 起按正式语义化版本发布，需要一条不依赖用户手工下载安装包的更新链路。方案基于官方 `tauri-plugin-updater 2.14.1` 实现，版本清单、安装包下载、minisign 签名校验与安装调度全部放在 Rust 侧，前端只在「关于」页展示状态并提供确认入口，避免把签名校验或安装器调用逻辑暴露到 WebView 层。目标拆分为四件事：启动后自动检查并可定时复查、发现新版本后默认后台自动下载并验签、安装前必须由用户确认以避免打断正在进行的操作、发布侧有可复现的签名与清单生成脚本。

边界明确如下：本功能不实现增量更新与灰度分流服务端，安装包与主程序 exe 的 Windows Authenticode 签名由 `docs/code-signing.md` 与 `scripts/sign-release.ps1` 负责（与 updater 的 minisign 签名相互独立），也不在应用运行期间做静默强制重启；macOS 与 Linux 的自动更新代码路径已实现，但当前清单生成脚本只产出 `windows-x86_64` 平台项，跨平台产物与平台键需要后续按 `.app.tar.gz` / `.AppImage` 补齐。

## 2. 总体结构

| 层 | 文件 | 职责 |
|---|---|---|
| 更新核心 | `src-tauri/src/updater.rs` | 状态机、后台调度、配置读写、检查 / 下载 / 安装、事件广播 |
| Tauri 接入 | `src-tauri/src/lib.rs`、`src-tauri/Cargo.toml`、`src-tauri/tauri.conf.json` | 注册插件与状态、暴露 IPC 命令、写入公钥 / 清单地址 / 签名校验开关 / 更新产物配置 |
| 前端数据层 | `src/lib/updater.ts`、`src/lib/api.ts`、`src/lib/types.ts` | 封装 IPC 调用、订阅 `update-status` 事件、提供下载进度计算与状态 Hook |
| 前端界面 | `src/components/UpdaterCard.tsx`、`src/App.tsx`、`src/styles.css`、`src/lib/translations.ts` | 「关于」页在线更新卡片、顶栏更新提示胶囊、中英文词条与主题样式 |
| 发布脚本 | `scripts/sign-release.ps1`、`scripts/make-update-manifest.ps1` | 读取更新私钥完成更新产物签名、根据安装包与 `.sig` 生成 `latest.json` |
| 回归测试 | `src-tauri/tests/updater_e2e.rs`、`src-tauri/src/updater.rs` 内单测 | 配置解析、序列化、状态机与 mock 运行时下的检查 / 下载 / 验签 / 篡改拒绝 |

Tauri 配置的核心项为：`plugins.updater.pubkey` 写入 minisign 公钥，`plugins.updater.endpoints` 指向 `https://github.com/UncleNiu-QingqiuHu/qingqiuhu-linkforge/releases/latest/download/latest.json`，`plugins.updater.requireSignedVersion` 设为 `true` 以要求清单版本号与签名中的可信注释版本一致，`plugins.updater.windows.installMode` 设为 `passive` 使 NSIS 安装器以进度条方式覆盖安装，`bundle.createUpdaterArtifacts` 设为 `true` 让打包阶段为安装包产出 `.sig` 签名文件。

## 3. 状态机与交互流程

`UpdateState` 由 Tauri `manage` 持有，内部维护状态快照、待安装更新、偏好配置与三把原子互斥标志。状态枚举与前端展示对应如下：

| 阶段 | 含义 | 进入条件 | 前端表现 |
|---|---|---|---|
| `idle` | 尚未开始检查 | 应用刚启动，尚未到首轮检查时间 | 徽标显示「等待检查」 |
| `checking` | 正在请求更新清单 | 手动检查、定时检查或重新开启自动检查 | 徽标「检查中」、按钮禁用、显示检查中提示 |
| `upToDate` | 当前已是最新版本 | 清单版本不高于当前版本 | 「已是最新版本」提示 |
| `available` | 发现新版本，尚未下载 | 清单返回更高版本且自动下载关闭 | 显示新版本提示与「下载更新」按钮 |
| `downloading` | 下载安装包并等待验签 | `autoDownload` 开启或用户点击下载 | 进度条、百分比、已下载 / 总字节 |
| `ready` | 安装包已下载并通过验签 | 下载与验签成功，或安装失败后回退 | 提示新版本已校验，提供「立即安装并重启」 |
| `installing` | 正在调用安装器 | 用户确认安装 | 显示安装中提示并禁用操作 |
| `error` | 检查、下载或安装失败 | 网络错误、清单无效、签名不匹配、超时或安装器失败 | 错误条；若已有待更新上下文则保留「重试下载」或重试安装能力 |

核心流转为「检查 → 发现新版本 → 自动或手动下载 → 验签成功进入 `ready` → 用户确认后进入 `installing` → 安装器接管或应用重启」，其中下载完成时 `tauri-plugin-updater` 已在内存中完成签名校验，验签失败不会产生可安装的 `pending.bytes`，状态会落到 `error` 并把下载进度清零；安装失败时会保留已下载字节并回退到 `ready` 同时携带错误信息，用户可以直接重试安装；如果应用在 `ready` 状态被关闭，内存中的安装包不会落盘，下次启动会重新检查并在需要时重新下载。同一时刻只允许一轮检查、下载或安装：检查、下载与安装分别由 `AtomicBool` 互斥，重复触发直接返回当前状态快照，不会覆盖已有进度或待安装上下文。

## 4. 后台调度与超时策略

后台任务在应用启动初始化数据目录之后创建，通过 `updater::spawn` 进入异步循环：启动后延迟 8 秒执行首轮检查，避开窗口初始化与首屏渲染；此后每 6 小时执行一轮，并在每轮开始前重新读取 `autoCheck`，关闭后不再发起请求。用户打开「自动检查更新」时会把 `next_check` 重新计算为 6 小时后并立即补查一轮，关闭时则清空 `next_check`；若在 `available` 阶段打开「自动下载新版本」，也会立即触发下载而无需再次检查。

检查请求单独套 20 秒超时，避免慢网或失效镜像让状态长时间停在 `checking`；下载请求不设总超时，防止大安装包在慢网下被截断重来，下载进度最多每 150 毫秒广播一次 `update-status` 事件，完成时强制补发一次最终快照。所有状态修改都遵循「锁内更新、释放锁后广播」的顺序，避免持锁调用前端回调造成死锁；锁中毒时取回内部数据继续工作，单次 panic 不会让更新模块整体瘫痪。

## 5. 配置与本地状态

更新偏好保存在数据根目录下的 `config/update.json`，字段为 camelCase，缺字段时按默认值补齐，文件损坏或读取失败会记录警告并回退默认值：

```json
{
  "autoCheck": true,
  "autoDownload": true
}
```

两份偏好默认均为开启，用户可在「关于 → 在线更新」卡片操作行右侧直接切换；下载源默认读取 GitHub Release 最新版的 `latest.json`，也可通过环境变量 `QQHU_UPDATE_ENDPOINT` 覆盖为内网镜像或灰度地址，覆盖值在每次构建 updater 时读取并解析为 URL，正式环境应使用 HTTPS 地址。需要说明的是，`QQHU_UPDATE_ENDPOINT` 只改变清单入口地址，安装包地址仍以清单中 `platforms.<target>.url` 为准，因此内部镜像需要同时提供清单与对应的安装包。

## 6. 前端展示与操作入口

「关于」页新增「在线更新」卡片，卡片头部显示当前阶段徽标，信息区第一行左右并排展示「当前版本」与「最新版本」，不再展示上次检查和下次检查时间；状态变化时按阶段展示检查中、已是最新、发现新版本、下载进度、待安装、安装中或错误提示，并在存在新版本说明时展示更新说明与发布时间。操作行包含「检查更新」按钮，发现新版本可下载时追加「下载更新」或「重试下载」，待安装时追加「立即安装并重启」；操作行右端固定放置「自动检查更新」与「自动下载新版本」两个勾选项。

顶栏新增更新提示胶囊，在发现新版本、下载中、待安装等阶段出现，点击可直接跳转到「关于」页；浏览器预览模式下 `aboutInfo` 与 `src/lib/updater.ts` 返回同形占位数据，便于核对卡片样式但不会执行真实更新。界面新增文案均补齐中英文词条。

## 7. 安全模型与密钥管理

更新清单与安装包必须由同一把 minisign 密钥配对，公钥已写入 `src-tauri/tauri.conf.json` 的 `plugins.updater.pubkey`，私钥与口令存放于本机 `.keys/`（已被 `.gitignore` 排除）与 GitHub Actions Secrets，发布环境通过 `TAURI_SIGNING_PRIVATE_KEY` 与 `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` 注入，`scripts/sign-release.ps1` 在未显式设置 `TAURI_SIGNING_PRIVATE_KEY` 时仍会自动读取本地密钥文件以兼容手工兜底；2026-12-30 已完成密钥轮换，新密钥为带口令的 `.keys/updater-v2.key`（口令在 `.keys/updater-v2.key.pass`），旧的无口令联调密钥 `.keys/updater.key` 停止使用并仅作历史归档，`v4.4.9` 起全部使用新密钥且不再兼容旧版本自动升级，私钥与口令必须同时备份到密码管理器与 CI Secret，丢失后已安装用户将无法再收到在线更新，详细接入步骤见 [cicd-release.md](cicd-release.md)。

`requireSignedVersion` 开启后清单中的版本号必须与安装包签名里记录的受信任版本注释一致，防止攻击者用旧版本安装包配合篡改后的版本号回放更新；清单中的 `signature` 由客户端内置公钥校验，来源不可信、下载不完整或签名被篡改时都不会进入可安装状态。应用侧还应保持 GitHub Release 的发布权限最小化，避免清单与签名文件被非发布人员改写。

## 8. 发布流程与清单格式

发布带在线更新的版本以 GitHub Actions 自动发版为主：推送 `v<版本>` 标签后 `release.yml` 先校验 `Cargo.toml`、`package.json`、`src-tauri/tauri.conf.json` 三处版本号与 `CHANGELOG.md` 条目一致，再在 `windows-x86_64`（`windows-latest`）、`darwin-aarch64`（`macos-latest`）、`darwin-x86_64`（`macos-15-intel`）与 `linux-x86_64`（`ubuntu-24.04`）四个平台并行构建，Windows 在构建链路中完成 Authenticode 签名与更新器 `.sig` 重签，四平台产物由 `scripts/ci/release.mjs stage` 统一规范化为 ASCII 资产名并写出清单片段，全部成功后 `publish` 任务合并片段生成包含四个平台键的 `latest.json`、抽取 `CHANGELOG.md` 发布说明并创建或更新 GitHub Release，最后对线上 `releases/latest/download/latest.json` 与四个资产地址做可达性校验；完整的 Secrets 配置、密钥轮换桥接与回滚步骤见 [cicd-release.md](cicd-release.md)。

本机手工兜底路径仍然保留，仅覆盖 Windows 单平台：同步提升三处版本号与 `CHANGELOG.md` 后执行 `pwsh scripts/sign-release.ps1 -StoreDir <证书库目录> -IdentityId <签名身份> -Build -Bundle` 完成构建、打标记、签载荷、打包、签安装包与重签 `.sig`，再执行 `pwsh scripts/make-update-manifest.ps1 -Notes "<更新说明>"` 生成单平台清单，最后用 `gh release create v<版本> ... --latest` 发布，**不要勾选「Set as a pre-release」**，否则 GitHub 的 `releases/latest` 不会指向该版本，客户端将检查不到更新；多平台清单不由该 PowerShell 脚本生成，须以 CI 的 `scripts/ci/release.mjs` 结果为准。

GitHub Release 的资产名仅支持 ASCII 字符，上传中文文件名时会被服务端静默清洗（实测 `青丘湖Linkforge_4.4.6_x64-setup.exe` 被截为 `Linkforge_4.4.6_x64-setup.exe`，纯中文名直接变成 `default.cer`），导致清单 `url` 下载 404；因此 `productName` 为「青丘湖Linkforge」时，本机构建产物仍是中文文件名，但上传资产与清单 `url` 必须使用规范化英文资产名 `qingqiuhu-linkforge_<版本>_x64-setup.exe`。`make-update-manifest.ps1` 检测到安装包文件名含非 ASCII 字符时会自动按仓库名与版本生成该资产名，并打印「上传资产名」与提醒，也可用 `-AssetName` 显式指定；发布时须把安装包按该资产名上传（复制改名为资产名后上传，或 REST API 上传时用 `name=` 参数指定），`.sig` 资产名与安装包资产名同名并追加 `.sig` 后缀，`latest.json` 中的 `url` 与 `signature` 必须与实际上传的资产名、`.sig` 内容一致。

生成的清单结构如下，`version` 取自 `tauri.conf.json`，`notes` 为更新说明，`pub_date` 为生成时刻的 UTC 时间，安装包下载地址指向 `v<版本>` 标签下经 URL 编码后的资产名（默认与安装包文件名一致，文件名含非 ASCII 字符时为规范化英文资产名）：

```json
{
  "version": "4.0.1",
  "notes": "新增在线更新功能",
  "pub_date": "2026-12-25T12:00:00Z",
  "platforms": {
    "windows-x86_64": {
      "signature": "<安装包 .sig 文件内容>",
      "url": "https://github.com/UncleNiu-QingqiuHu/qingqiuhu-linkforge/releases/download/v4.0.1/qingqiuhu-linkforge_4.0.1_x64-setup.exe"
    }
  }
}
```

## 9. 验证证据与已知限制

已完成的自动化验证包括：`cargo test` 工作区 **333 通过 / 0 失败 / 3 忽略**，其中 `updater` 模块单测 5 项覆盖默认配置、camelCase 序列化与状态序列化等；`cargo test -p qqhu-app --test updater_e2e` **1 通过 / 0 失败**，该测试使用项目真实 `tauri.conf.json` 的更新配置、固定测试公钥与本地 HTTP 更新源，覆盖「检查清单 → 自动下载 → 验签成功进入待安装」以及「篡改签名后进入错误状态且下载进度清零」两条路径；`pnpm build` 类型检查与前端构建通过；`scripts/make-update-manifest.ps1` 已对 `pnpm tauri signer sign --app-version 4.0.1` 签出的测试安装包实际运行，逐项校验了 `version`、`platforms.windows-x86_64.signature`、`url` 与 `pub_date` 字段。

尚未完成实机验证的部分需要发布后补证：真实 GitHub Release 的在线检查与安装包覆盖重启链路需在发布后实机验证；`4.0.0-alpha.20` 及更早版本没有更新模块，存量用户需要手工安装一次 `4.0.1` 后才能进入在线更新链路；多平台清单已由 CI 产出四个平台键（`windows-x86_64`、`darwin-aarch64`、`darwin-x86_64`、`linux-x86_64`），但 macOS 产物为 ad-hoc 签名且未 Apple 公证、Linux 无 Authenticode 等价签名，两者仅有 minisign 更新签名保护；首次 `v4.4.9` 自动发版路径尚待推送标签后实机验证。
