# 青丘湖Linkforge

**简体中文** | [English](README.en.md)

Windows / macOS / Linux 桌面网络工作台，Rust + Tauri 2 + React 实现。

集成网络连通性诊断、子网计算、IP/MAC 扫描、SSL 证书管理等能力，
右侧常驻 AI Agent 侧栏可基于当前模块上下文发起操作。

> **仓库分支说明**
> - `main` —— 当前 Rust 实现（主产品线）
> - `legacy/python-v3` —— 上一代 Python + tkinter 实现（v3.4.2，已归档，仅保留查阅）
>
> 迁移前的完整快照见 tag `pre-migration-backup`。

## 当前状态

| 项 | 状态 |
|---|---|
| 三栏骨架（导航 / 模块 / AI Agent 右栏） | 已完成 |
| 平台抽象层 + 能力矩阵 | 已完成 |
| 子网计算 | 已完成（IPv4 / IPv6） |
| 网络诊断（ICMP / TCP / DNS / 质量评判 / 本机系统状态） | 已完成 |
| 路径与 DNS 诊断（逐跳路径追踪与路径 MTU / DNS 多记录类型、多解析器对比、SPF / DMARC） | 已完成 |
| 本机连接（监听端口 / 活动连接 / 服务名与进程详情） | 已完成 |
| 诊断报告（Markdown 归档 + 历史对比） | 已完成 |
| IP 与 MAC 扫描（网段并发探活、TCP 兜底 / ARP 邻居表、OUI 厂商、CSV 导出） | 已完成 |
| 端口扫描（RustScan / Nmap / fscan 多维度组合、详细说明报告） | 已完成 |
| 端口扫描复测对比（历史报告端口级差异） | 已完成 |
| 证书管理（SSL 证书链检查 / 私有 CA 与证书签发 / ACME 证书） | 已完成 |
| Web 暴露面（安全响应头 / Cookie / 指纹 / 敏感路径 / 子域名枚举） | 已完成 |
| 基线核查（等保 2.0 三级 / ISO 27001 清单、本机自动检查与报告导出） | 已完成 |
| 数字签名（自签证书 / 导入 PFX / RFC 3161 时间戳 / 批量签名 / 验签） | 已完成 |
| 证书自动续期（到期前 30 天，凭据存系统凭据管理器） | 已完成 |
| AI Agent（模型接入 / 技能导入 / 角色边界 / 工具调用） | 已完成 |
| 对话历史落盘与多会话管理 | 已完成 |
| 会话导出为 Markdown 报告 | 已完成 |
| 数据目录（跨平台可写 / 便携模式 / 旧数据迁移） | 已完成 |
| 明 / 暗 / 青三主题 | 已完成 |
| 中英双语界面 | 已完成 |
| 系统托盘常驻（关闭隐藏 / 托盘唤回） | 已完成 |
| 在线更新（检查 / 自动下载 / 验签 / 安装并重启） | 已完成 |
| 关于 / 许可 | 已完成 |
| 带宽测试 | 待定（需对端配合，暂不纳入） |

## 环境要求

- Rust 1.82+
- Node.js 20.19+ / 22.12+，pnpm 10+
- Windows 需 WebView2（Win11 自带；Win10 一般已随 Edge 安装）
- macOS 需 Xcode Command Line Tools
- Linux 需 `libwebkit2gtk-4.1-dev`、`libssl-dev`、`libayatana-appindicator3-dev`

## 开发

```bash
pnpm install
pnpm app:dev      # 启动桌面应用（自动拉起 vite dev server）
pnpm app:build    # 打包
pnpm build        # 仅校验前端
cargo test        # 跑 Rust 单测
```

只调界面时可 `pnpm dev` 用浏览器打开 `http://localhost:1420`，
此时后端未连接，界面显示「浏览器预览」角标。

## 数据目录

报告、证书库（含私钥）、Agent 配置与会话都存在**同一个数据根目录**下，
备份时整个目录拷走即可。它落在哪里取决于程序怎么装的：

| 场景 | 落点 |
|---|---|
| 开发态（`cargo tauri dev`） | 仓库根 |
| 便携版 / 绿色版 | 可执行文件同级（`portable.flag`，或同级已有 `pki/` `reports/` `agent/` `config/`） |
| 安装版（NSIS / MSI / .app / AppImage） | 用户数据目录：`%LOCALAPPDATA%\QingqiuhuLinkforge`、`~/Library/Application Support/…`、`$XDG_DATA_HOME/…` |

「关于」页会显示实际路径并提供「打开目录」。

- **想固定数据在程序旁边**：在可执行文件同级放一个空的 `portable.flag`。
- **便携版被装进受保护目录**（如 `Program Files`）：首次启动会把原有数据复制到用户数据目录，
  并在目标目录留下 `MIGRATED.txt` 说明来源。原目录不删除，确认无误后可自行清理。
- `QQHU_DATA_DIR` 环境变量可强制指定数据根目录（测试与特殊部署用）。

## 端口扫描

`端口扫描` 模块通过 RustScan（端口发现）、Nmap（服务与版本识别，`-sV -sC`）与 fscan（服务插件与 POC 验证，`-nobr` 禁用爆破）三段式外部工具链执行扫描，支持单个 IPv4 / CIDR / IP 区间 / 域名目标、常用端口（Top 1000）/ 全端口 / 自定义端口以及端口发现 / 服务识别 / 深度验证三种深度组合。

- **用户授权协议**：进入页面后若尚未同意当前版本（v1.0）的《端口扫描用户授权协议》，会弹出阻塞式协议弹窗，必须滚动阅读至协议底部并勾选同意后才能执行任何深度的扫描，点击「不同意」则页面保持锁定；同意后记录协议版本、同意时间、主机名与用户名到数据目录 `config/portscan.json`，并在每次扫描报告中写入协议版本与同意时间留痕，后端扫描入口同样校验协议版本与本机同意记录，无法通过直接调用命令绕过；协议正文更新时版本号升级，旧同意记录自动失效并要求重新同意，页面也支持查看协议与撤回同意。
- **外部工具**：自动探测随包 `ThirdParty/` 目录、`PATH`、常见安装路径（含 `D://DevEnv//cybersecurity`）与环境变量 `QQHU_RUSTSCAN` / `QQHU_NMAP` / `QQHU_FSCAN`；也可在页面「配置路径」中填写可执行文件绝对路径，保存在数据目录 `config/portscan.json`。未检测到工具时，工具卡片会给出该工具官方下载页链接（RustScan Releases、nmap.org 下载页、fscan Releases）以及对应的下载安装与路径配置指引，点击链接通过系统默认浏览器打开，打开失败时自动把地址复制到剪贴板，页面不会自动下载或执行任何安装程序。
- **报告**：每次扫描在 `reports/portscan/<任务编号>/` 下落盘 `report.md`（结论摘要、方法说明、风险等级定义、逐主机逐端口服务说明/风险分析/加固建议、风险发现、附录）与 `report.json`，并在 `raw/` 保留三类工具的原始输出与 `commands.txt` 命令执行记录。**深度验证会执行主动 POC 探测，仅在同意《端口扫描用户授权协议》后才允许执行。**
- **进阶模式**：页面顶部可在「标准扫描」与「进阶：自定义命令」之间切换，进阶模式允许勾选 RustScan / Nmap / fscan 中的任意 1 个、2 个或 3 个并自由填写命令，命令按参数直接传给对应工具（不经过 shell，不会执行任意程序），执行顺序固定为 RustScan → Nmap → fscan；应用自动补充 `-g --no-banner`、`-oX` 与 `-f json -o` 等输出参数以生成结构化报告，单工具超时可在 10–7200 秒间设置，授权协议校验与取消机制与标准模式一致。

完整使用说明（工具安装与探测顺序、参数含义、工具链细节、授权协议、报告解读、配置位置与常见问题排查）见 [docs/port-scan.md](docs/port-scan.md)。

## 在线更新

应用内置基于 Tauri 官方 updater 插件的在线更新能力，由 Rust 侧统一完成版本检查、安装包下载、minisign 签名校验与安装调度，前端只在「关于」页展示状态并提供确认入口；完整方案、状态机、配置与发布清单见 [docs/online-update.md](docs/online-update.md)。

- **检查**：桌面端启动后延迟 8 秒自动检查一次，此后每 6 小时检查一轮；也可在「关于 → 在线更新」手动触发，单次检查 20 秒超时。
- **自动下载**：默认在发现新版本后后台下载并验签，进度通过 `update-status` 事件同步到「关于」页与顶栏提示；下载完成后停在「待安装」，不会在用户操作中强行重启。
- **安装**：用户点击「立即安装并重启」后才调用安装器，Windows 上以 NSIS passive 模式覆盖安装并在完成后自动拉起应用，macOS / Linux 安装后由应用自行重启。
- **偏好**：`autoCheck` 与 `autoDownload` 默认均为 `true`，保存在数据根目录的 `config/update.json`，可在「关于 → 在线更新」直接切换。
- **下载源**：默认读取 GitHub Release 最新版的 `latest.json`，可用环境变量 `QQHU_UPDATE_ENDPOINT` 临时覆盖为内网镜像或灰度地址（仅接受 HTTPS）。

### 发布带更新的版本（CI 自动发版）

仓库已接入 GitHub Actions 自动发版：`.github/workflows/ci.yml` 在拉取请求与 `main` 推送时执行前端构建与三平台 Rust 测试，`.github/workflows/release.yml` 由推送 `v*` 标签触发，先校验标签、三处版本号与 `CHANGELOG.md` 一致，再并行构建 `windows-x86_64`、`darwin-aarch64`、`darwin-x86_64`、`linux-x86_64` 四个平台产物，其中 Windows 由 `scripts/sign-release.ps1` 完成 Authenticode 与更新签名，四平台产物统一由 `scripts/ci/release.mjs` 规范化为 ASCII 资产名并合并生成多平台 `latest.json`，全部成功后自动创建 GitHub Release 并在线校验四个平台资产可达；完整的 Secrets 清单、密钥轮换桥接方案、回滚步骤与首次运行待验证项见 [docs/cicd-release.md](docs/cicd-release.md)。

更新清单与安装包必须由同一把 minisign 密钥配对，公钥已写入 `src-tauri/tauri.conf.json` 的 `plugins.updater.pubkey`；当前公钥已轮换为带口令的新密钥 `.keys/updater-v2.key`（口令存 `.keys/updater-v2.key.pass`，两者都位于已被 `.gitignore` 排除的 `.keys/` 目录），旧的无口令联调密钥 `.keys/updater.key` 已停用并仅作历史归档，`v4.4.9` 起直接使用新密钥签名且不再兼容旧版本自动升级，私钥与口令必须转入密码管理器并配置为 GitHub Secrets，**丢失私钥或口令后将无法给已安装用户推送更新**。

自动发版流程为：同步提升 `Cargo.toml`、`package.json`、`src-tauri/tauri.conf.json` 版本号并在 `CHANGELOG.md` 写入对应版本条目后提交到 `main`，再推送标签 `git tag v<版本> && git push origin main v<版本>` 触发 `release.yml`（无需人工审批），最后等待 Actions 完成并确认末尾线上校验步骤通过；本机仍保留 `scripts/sign-release.ps1` 与 `scripts/make-update-manifest.ps1` 作为 Windows 单平台手工兜底，多平台清单一律以 `scripts/ci/release.mjs` 为准。

Windows 发布产物使用原证书库中 `Qingqiuhu Linkforge` 代码签名身份签出的 Authenticode 签名，CI 通过 Secret 注入导出的 PFX 在临时证书库中完成签名；`assets/QingqiuhuCodeSignRootCA.cer` 是配套根证书（与历史 Release 资产 SHA-256 一致），域内机器需通过 GPO 把它部署到「受信任的根证书颁发机构」后，UAC 与资源管理器才会显示发布者 `Qingqiuhu Linkforge`，未部署时 Windows 报告根证书不受信任（`CERT_E_UNTRUSTEDROOT`）。

已知限制：macOS 产物为 ad-hoc 签名且未做 Apple 公证，首次打开需用户在 Finder 中右键打开；Linux 产物没有 Authenticode 等价代码签名，更新完整性由 minisign 更新签名覆盖；首个带更新功能的版本需要用户手工安装一次，之后才能走在线更新；自动发版的首次真实运行（`v4.4.9` 标签）尚需按 `docs/cicd-release.md` 第 7 节逐项验证。

## 目录结构

```text
.
├── .github/workflows/      # CI 校验（ci.yml）与标签触发的自动发版（release.yml）
├── Cargo.toml              # workspace 根
├── crates/
│   ├── qqhu-core/          # 领域模型 / 子网计算 / 质量评分 / 扫描范围解析（零平台依赖）
│   ├── qqhu-sys/           # 平台抽象层：HostPlatform trait + 能力矩阵 + ARP 采集
│   ├── qqhu-probe/         # 原生探针：ICMP / TCP / DNS / IP 扫描 / 诊断编排
│   ├── qqhu-portscan/      # 端口扫描编排：RustScan / Nmap / fscan 解析与详细报告
│   ├── qqhu-report/        # Markdown 报告渲染 / 历史索引与对比
│   ├── qqhu-pki/           # 私有 CA 与证书签发（PEM / PFX）
│   ├── qqhu-codesign/      # Windows 数字签名（Authenticode / RFC 3161，纯 Rust）
│   ├── qqhu-acme/          # ACME DNS-01 签发与自动续期
│   ├── qqhu-secret/        # 凭据存储（系统凭据管理器）
│   └── qqhu-agent/         # AI Agent：模型接入、流式对话、工具调用、技能与身份
├── src-tauri/              # Tauri 应用层：IPC 命令、系统托盘、续期调度
├── src/                    # 前端 React + TS
│   ├── components/         # Sidebar / AiPanel / AiChat / AiSettings / AiSkills
│   ├── modules/            # 各功能页面
│   └── lib/                # 类型契约与 IPC 封装、i18n、主题
├── assets/                 # 发布用根证书 QingqiuhuCodeSignRootCA.cer
├── docs/                   # 设计文档（code-signing.md、cicd-release.md 等）
├── scripts/                # 发布辅助脚本（sign-release.ps1、ci/release.mjs）
├── ThirdParty/             # 随包分发的第三方工具（iperf3 等）
└── skills/                 # AI Agent 可加载的技能定义
```

## 版本约定

`4.0.0` 起结束 `4.0.0-alpha.x` 预发布阶段，转为正式语义化版本维护：修复递增修订号（如 `4.0.1`）、兼容性新功能递增次版本号（如 `4.1.0`）、不兼容变更递增主版本号（如 `5.0.0`）；历史 alpha 标签与变更记录保留，仅作追溯不再新增维护。

版本号唯一来源是 `Cargo.toml` 的 `[workspace.package].version`；
`src-tauri/tauri.conf.json` 与 `package.json` 的 version 必须同步，打包元信息读取这两处。

## 关键设计决策

**1. 导航清单由 Rust 返回，前端不硬编码**

`app_info` 命令返回当前构建可用的模块列表。Windows 专有模块用 `cfg(target_os = "windows")`
编译，mac/Linux 构建里根本不存在这些入口——不需要运行期判断平台。

每个模块同时返回 `icon` 语义名（`wave` / `split` / `radar` / `chip` / `shield` / `info` / `doc`），
前端 `src/components/icons.tsx` 按名查表渲染 SVG。新增模块只需后端加一行，图标位不会空白；
未登记的名称回退默认图标，并有单测拦截空图标名。

**2. 能力矩阵而非散落的 cfg**

`CapabilitySet` 一次性给出各模块的 `full / partial / unavailable`，前端据此决定
显示、标注限制或灰化。新增平台差异时只改一处。

**3. 前后端契约以 serde camelCase 为准**

`crates/qqhu-core/src/model.rs` 与 `src/lib/types.ts` 必须同步修改。
后续引入 `ts-rs` 自动生成，消除手工漂移。

**4. AI Agent 为常驻右栏，不是导航页**

右侧栏保留在任意模块之上，并把当前模块名作为上下文传入（`contextLabel`），
随请求一并送入模型。已支持 OpenAI 兼容流式对话、工具调用、技能导入与三种执业身份
（网络工程师 / 运维工程师 / 白帽子安全工程师），身份边界由工具面约束而非仅靠提示词。

**5. 探针不依赖外部可执行文件**

ICMP 走原生 socket、TCP 探测直接建连、DNS 用 `hickory-resolver`，
三平台统一实现，不再需要 `tcping.exe` 与系统 `ping` 的文本解析。

**6. IP 扫描共享一个 ICMP Client，并提供 TCP 兜底**

`surge-ping` 的回包按 `(host, ident, seq)` 路由，因此多个 Pinger 可以共用同一 socket。
逐个地址新建 Client 会为每个 IP 创建一次 raw socket，扫 /24 就是 254 次创建。

另外不少企业网络出口禁 ICMP，"ping 不通" 不等于 "主机不在"。
扫描可配 TCP 兜底端口：ICMP 无响应的地址会再试一次建连，命中即判存活并标注判定方式。
这是 `probe_method` 字段存在的原因——结论要能说清是"怎么判出来的"。

**7. MAC 扫描以 ARP 表为准，不做主动 ARP 扫描**

主动发 ARP 请求需要 raw socket 或 `CAP_NET_RAW`，也就是要管理员权限，
这与"装完就能用"的定位冲突。替代方案是同网段 ICMP 探活：
ICMP 走二层，内核必须先解析 MAC 才能发包，探活完成后邻居表自然是满的。

因此结果以邻居表为准，探活只用来给条目补在线状态。跨网段探活不会增加邻居表
（不经过 ARP），界面会明确提示这一点，避免把"在线条目 0"误读成扫描失败。

**8. 厂商库宁可留空也不猜**

内置 OUI 表很短（22 条），只收录确信无疑的前缀。错误的厂商归属会让排障走错方向，
比显示"未知"有害得多。未命中时展示 6 位前缀原值便于自行核实；
需要全量数据时把 IEEE 的 `oui.csv` 放进 `config/` 即可，下次扫描生效。

## 待办

- [x] `AppPaths`：跨平台可写目录解析（mac/Linux 不能写 app 包内部）
- [x] CI 三平台矩阵（windows / macos / ubuntu 跑 `cargo check` + `cargo test`）
- [ ] 首次自动发版（推送 `v4.4.9` 标签）跑通并留存 Actions 运行证据
- [x] 数字签名（证书身份 / 时间戳 / 批量签名 / 验签，见 [docs/code-signing.md](docs/code-signing.md)）
- [x] 自动更新链路（见「在线更新」）
- [ ] `qqhu-cli`：报告对拍与批量诊断入口

## 许可证

MIT，见 [LICENSE](LICENSE)。
