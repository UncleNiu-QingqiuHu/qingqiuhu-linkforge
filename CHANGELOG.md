# 变更日志

> **版本分线说明**
> 从 4.0.0 起，本项目改用 Rust + Tauri 重写。下方 `3.x` 记录属于 Python + tkinter 实现，
> 该实现已归档到 `legacy/python-v3` 分支，仅保留查阅。

## [4.4.9] — 2026-12-30

### 新增
- **MCP 服务开关**：`AgentConfig` 新增 `mcp.enabled`（默认关闭），设置页「MCP 服务」区块新增「开启 MCP 服务」勾选框，未开启时隐藏客户端配置与工具清单；stdio 子进程在开关关闭时对带 `id` 的请求统一返回 JSON-RPC `-32000`「MCP 服务未开启」且不执行任何工具，`execute_tool` 二次校验开关；开关按每条消息实时读取，桌面端切换后无需重启客户端，新增 Tauri 命令 `agent_mcp_set_enabled`。

### 变更
- **AI Agent 面板默认宽度增至 560px**：避免切换到「白帽子安全工程师」等较长身份名称时顶部徽标与工具条放不下，本地存储键升至 `qqhu.aiWidth.v3` 使旧宽度不再覆盖新默认值，顶部 `.badge` 禁止换行。
- **设置页分类标题加粗**：AI 面板设置/技能页的 `.section-title` 字号提升至 13px、字重 600 并改为正文色，使「模型 / 执业身份 / 能力边界 / 本机命令权限 / MCP 服务」等分类更醒目。

### 修复
- **MCP 配置片段被压扁不可见**：`.ai-body` 为纵向 flex 滚动容器，`.mcp-snippet`（`overflow: auto`）作为 flex 子项会被压缩到接近零高度；补充 `flex: 0 0 auto` 后配置 JSON 完整显示，超出 168px 时在块内滚动。

## [4.4.8] — 2026-12-30

### 新增
- **MCP 服务（stdio 传输）**：新增 `--mcp-stdio` 子模式，由外部 Agent（Claude Code、Cursor、Cline 等）按客户端配置以子进程方式拉起，通过标准输入输出逐行 JSON-RPC 开放本工具内置的只读诊断能力，不监听端口也不需要令牌；`initialize` 支持 2025-06-18 / 2025-03-26 / 2024-11-05 协议版本协商，`tools/list` 与 `tools/call` 按当前执业身份实时过滤，工具执行复用对话里的 `run_tool`（白名单与参数校验一处真值），每次调用实时读取配置，桌面端切换身份或权限后无需重启客户端即可生效；「询问」档不对外暴露 `run_command`（stdio 子进程没有界面可逐条确认），「自动」档才在对外清单中包含该工具。AI Agent 设置页新增「MCP 服务」区块，展示客户端配置 JSON（command + args）、复制按钮、当前对外工具清单及权限说明。

### 修复
- **对话气泡未渲染 Markdown**：新增 `src/components/Markdown.tsx` 轻量渲染器（不引入第三方依赖、直接生成 React 节点不拼接 HTML），支持标题、段落、有序/无序列表及缩进嵌套、GFM 表格、引用块、分隔线、围栏代码块（流式未闭合也能正常显示）、行内代码、粗体、斜体、粗斜体、删除线与 http(s)/mailto 链接，下划线不参与斜体解析以免误伤 `ping_host` 一类标识符；仅 `agent` 角色消息走 Markdown 渲染，用户与系统消息保持纯文本，并补充 `.md` 系列样式。

## [4.4.7] — 2026-12-30

### 新增
- **模型配置与对话选择增强**：模型配置支持在填写 API Key 后点击「刷新列表」调用服务商 `GET {base}/models` 拉取最新模型 ID（兼容 OpenAI `data`、部分服务 `models` 与裸数组返回，编辑已有模型可复用已保存的 Key 与 BaseURL），新增上下文窗口设置（跟随模型 / 300k / 600k / 900k，默认 600k，并按所选窗口换算历史对话裁剪预算），输出上限支持勾选「跟随模型」不再发送 `max_tokens`，原先的温度设置替换为思考强度四档（低 / 中 / 高 / 极致，默认中），请求按模型配置下发 `reasoning_effort`；对话输入区新增模型、思考强度、权限三个胶囊菜单，思考强度可选择跟随模型配置或临时覆盖并记在本地。
- **三栏布局与输入框自由调整**：左侧导航栏与右侧 AI Agent 面板新增拖动分隔条可调宽度并本地记忆（双击复位），AI Agent 面板默认宽度由 392px 提高到 480px；对话输入框默认高度加大并新增顶部拖动把手可上下自由拉伸（88–480px，双击复位），底部工具条允许换行以容纳新增的权限胶囊。
- **本机命令权限档位**：新增「询问 / 自动」两档权限设定，设置页「能力边界」与对话输入区底部均可直接切换，询问档允许执行白名单内只读命令但每条命令执行前都要确认，自动档允许执行且不再逐条询问；旧版未开启命令的配置在加载时自动迁移为询问档。

### 修复
- **在线更新清单脚本兼容中文安装包名**：GitHub Release 资产名仅支持 ASCII，中文文件名上传会被服务端静默清洗（`青丘湖Linkforge_4.4.6_x64-setup.exe` 被截为 `Linkforge_4.4.6_x64-setup.exe`）导致清单下载地址 404；`scripts/make-update-manifest.ps1` 新增 `-AssetName` 参数，并在安装包文件名含非 ASCII 字符时自动改用规范化英文资产名 `qingqiuhu-linkforge_<版本>_x64-setup.exe` 写入清单 `url`，同时输出上传资产名与上传提醒，`docs/online-update.md` 补充发布时按资产名上传的说明。
- **发布签名脚本避免自签占用**：`scripts/sign-release.ps1` 的 `Find-Cli` 改为把 `qqhu-codesign.exe` 复制到临时目录运行，避免 CLI 直接运行占用 `target\release\qqhu-codesign.exe` 镜像导致签载荷阶段替换自身失败（`os error 5` 拒绝访问），4.4.6 发布时已按该思路手工绕过并验证。

## [4.4.6] — 2026-12-30

### 变更
- **用户数据目录更名并自动迁移**：安装版用户数据目录由旧名 `QingqiuhuNetworkWorkbench` 统一改为 `QingqiuhuLinkforge`，升级后首次启动自动把旧目录中的 `pki`、`reports`、`agent`、`config`、`codesign` 复制到新目录并保留旧目录不删除；`scripts/sign-release.ps1`、`docs/code-signing.md`、`docs/port-scan.md` 与中英文 README 中的默认证书库路径同步更新。
- **桌面快捷方式显示名改为「青丘湖Linkforge」**：`src-tauri/tauri.conf.json` 的 `productName` 改为「青丘湖Linkforge」，`mainBinaryName` 保持 `qingqiuhu-linkforge` 使可执行文件名、程序数据目录与更新校验逻辑不受影响；安装后桌面与开始菜单快捷方式名称、默认安装目录及卸载注册表项随产品名变为中文，安装包文件名变为 `青丘湖Linkforge_<版本>_x64-setup.exe`（发布脚本按通配符匹配版本，更新清单对下载地址做 URL 编码）。从 4.4.5 升级的机器需要先手动卸载一次旧版，避免旧目录与旧快捷方式残留。

## [4.4.5] — 2026-12-29

### 变更
- **侧栏品牌区去掉系统平台胶囊**：移除品牌区标题下方与仓库名并排或换行的平台胶囊，避免与侧栏样式不协调；系统信息统一放在侧栏底部「平台」一行，并改为展示更完整的系统摘要（如 Windows X86）。
- **关于页版权年份自动顺延**：版权声明由写死的 `Copyright © 2025-2026 Mr. Z` 改为按运行时当前年份动态生成，起始年固定 2025，跨年后无需发版自动更新为 `2025-2027` 等区间；浏览器预览分支同步同样逻辑。
- **批量签名支持浏览选择文件与目录**：接入 `tauri-plugin-dialog`，在「文件或目录路径」旁新增「选择目录」「选择文件」按钮，可多选并把结果按行去重追加到已有路径中而不覆盖手动输入；「输出目录」新增「选择目录」按钮直接回填路径，浏览器预览下提示需在桌面应用中使用。
- **数字签名页签发证书默认身份**：签发数字签名证书的「名称 (CN)」与「组织 (O)」由占位提示改为预填默认值 `Qingqiuhu Digital Signature` 与 `Qingqiuhu Technology Co., Ltd.`，签发完成后回落为同样的默认值，打开页面即可直接签发，无需先手动输入。
- **导航模块按排查链路合并为单页**：路径追踪与 DNS 诊断合并为「路径与 DNS 诊断」页（页签切换路径追踪 / DNS 诊断），IP 扫描与 MAC 扫描合并为「IP 与 MAC 扫描」页（页签切换 IP 扫描 / MAC 扫描），SSL 证书、证书签发与 ACME 证书合并为「证书管理」页（页签切换 SSL 证书 / 证书签发 / ACME 证书）；页签采用隐藏而不卸载的方式保留各自输入与结果，切换页签不丢失当前排查上下文；模块 key 相应改为 `pathDns`、`ipMacScan`、`certCenter`，各功能对应的后端命令、能力矩阵与 AI 工具均未改动。

### 修复
- **界面内品牌 Logo 与桌面图标不一致**：`public/logo.svg` 仍为旧的透明底青色盾牌，改为与 4.4.3 应用图标同一套几何的圆角渐变底板 + 白色盾牌 + 深青拓扑，侧栏标题旁（30 px）、关于页（44 px）与页面 favicon 同步生效；CSS 已有圆角裁切与新底板圆角一致，无需改动样式。

## [4.4.3] — 2026-12-29

### 修复
- **桌面快捷方式与系统托盘图标视觉仍偏小**：4.4.2 仅裁掉透明留白，盾牌轮廓窄底尖角在小尺寸下仍比常见全铺满图标显得小；本次重做图标设计为品牌青色渐变圆角方形底板铺满画布（可见不透明像素约 96%），中央白色盾牌与深青网络拓扑，16 / 24 px 省略拓扑线条保持清晰，并新增 `scripts/gen-icons.py` 从矢量几何重新生成各档 PNG 与七档 BMP 内嵌 ICO。

## [4.4.2] — 2026-12-29

### 修复
- **桌面快捷方式与系统托盘图标偏小**：原图标画布 512×512 中盾牌主体仅占宽 64.1%、高 75.8%，在 16 / 32 px 等小尺寸下四周留白导致视觉偏小；本次按内容边界外扩约 3% 重新裁剪母版并重生成 `icon.png`、`128x128.png`、`128x128@2x.png`、`32x32.png` 与 `icon.ico`，新增 `16x16.png`、`24x24.png`、`64x64.png` 并加入打包图标列表，`icon.ico` 重写为 16 / 24 / 32 / 48 / 64 / 128 / 256 七档 32 位 BMP 内嵌，盾牌占宽提升至 83.2%、占高提升至 98%。

## [4.4.1] — 2026-12-29

### 新增
- **基线核查本机自动检查**：基线核查页新增「本机自动检查」按钮与 Tauri 命令 `baseline_auto_check`，采集层 `qqhu-sys::baseline_check` 在 Windows 读取 `net accounts` 与本机注册表（RDP / NLA、Telnet 服务、UEFI Secure Boot、EventLog、锁屏超时）以及 Defender 与 SecurityCenter2 防恶意代码产品注册信息，管理员权限下再用 `secedit` 导出补全密码复杂度策略；对可客观判定的条款给出「符合 / 不符合」建议结论与写入证据，日志留存、第三方杀软防护状态等无法本机证明的项只补证据并标「未判定」，组织与流程类条款保持人工填写；`BaselineItem` 新增 `autoResult` / `autoEvidence` / `autoCheckedAt` 字段，随保存持久化并写入 Markdown 报告，人工核查记录不被覆盖。

## [4.4.0] — 2026-12-29

### 新增
- **本机连接模块**：新增「本机连接」导航页与 Tauri 命令 `local_connections`，一次采集本机全部 TCP / UDP 监听端口与活动连接，展示协议、本地/远端地址与端口、连接状态、服务名称（按端口知识库补齐，监听按本地端口、活动连接按远端端口）、PID、进程名、进程路径与用户，支持「监听端口 / 活动连接」切换、关键字筛选与每 5 秒自动刷新；采集层 `qqhu-sys::conn` 在 Windows 使用 `GetExtendedTcpTable` / `GetExtendedUdpTable`（含 IPv4 / IPv6），Linux 解析 `/proc/net/{tcp,tcp6,udp,udp6}` 并通过 socket inode 映射 PID，macOS 解析 `netstat -anv`，进程详情由 `sysinfo` 补齐；同步暴露为 Agent 工具 `local_connections`（三种身份通用，支持 scope 与 limit）。
### 验证
- 实测：本机采集 1082 条连接（监听 207 条），进程名、路径与用户解析正常，135 / 139 / 445 / 993 / 443 等端口命中内置端口知识库服务名；`cargo test --workspace` 417 通过 / 0 失败 / 12 忽略，`pnpm build` 通过。

## [4.3.0] — 2026-12-29

### 新增
- **角色定位差距分析与落地清单**：新增 `docs/persona-gap-analysis.md`，对照网络工程师 / 运维工程师 / 白帽子安全工程师三种定位盘点现状能力与缺口，并逐项记录落地状态。
- **AI Agent 工具面扩展与身份差异化**：工具面从 4 个内置工具扩展到 13 个，新增 `dns_lookup`、`mtu_probe`、`host_network_info`、`host_system_info`、`ip_scan`、`mac_scan`、`web_exposure`、`subdomain_enum`、`baseline_checklist`，按身份分配（网络工程师：规划与探测类；运维工程师：本机与基线类；白帽子：Web 暴露面、子域名枚举与基线清单），端口扫描不进入任何身份工具面；`allowed_tool_names()` 作为工具定义与运行时白名单的单一真值，系统提示词同步列出当前身份可用工具。
- **IPv6 子网计算**：新增 `qqhu-core::subnet_v6` 与 Tauri 命令 `subnet_calc_v6`，子网计算页新增 IPv4 / IPv6 切换，支持地址或 CIDR 输入、作用域分类（全局单播 / ULA / 链路本地 / 环回 / 组播 / 文档地址）与 2^128 地址总数输出。
- **DNS 诊断模块**：新增 `qqhu-probe::dns_tool` 与 `src/modules/DnsTool.tsx`，手写 DNS 报文编解码（无新增依赖），支持 A/AAAA/CNAME/MX/TXT/NS/SOA 记录查询、系统 DNS 与公共解析器并发对比（响应码、记录值、TTL、耗时、DNSSEC AD 位）、TXT 查询附带 SPF / DMARC 检查与结果不一致告警。
- **Web 暴露面模块**：新增 `qqhu-probe::webcheck` 与 `src/modules/WebExposure.tsx`，只读 GET 探测安全响应头、Cookie 属性、技术栈指纹、16 条固定敏感路径与 TLS 摘要，按严重级别汇总发现项与加固建议；同页提供子域名枚举（证书透明日志 crt.sh + 44 个常见前缀 DNS 解析探测）。
- **基线核查模块**：新增 `qqhu-core::baseline` 与 `src/modules/BaselineCheck.tsx`，内置等保 2.0 三级 20 项与 ISO 27001:2022 附录 A 14 项核查清单，支持逐项结论与核查记录、结论持久化到 `config/baseline-<framework>.json` 与 Markdown 报告导出到 `reports/baseline/`。
- **端口扫描复测对比**：新增 `qqhu-core::portscan_diff`、Tauri 命令 `portscan_history` / `portscan_compare` 与端口扫描页「复测对比」卡片，支持选择基线与复测两份历史报告对比新增 / 消失 / 服务指纹变化端口与主机增减。
- **本机系统状态**：新增 `qqhu-sys::system_status`（基于 `sysinfo`）、Tauri 命令 `host_system_status` 与网络诊断页「本机系统状态」卡片，展示 CPU、内存、交换区、磁盘、运行时间与进程数。

### 实测
- `cargo test --workspace`：**412 通过 / 0 失败 / 12 忽略**；真实网络用例 `dns_tool::tests::real_query_example_com`、`webcheck::tests::real_check_example_com`、`subdomain::tests::real_enum_example_com` 通过。
- `pnpm build` 通过；`cargo check --workspace` 无告警。

## [4.2.1] — 2026-12-29

### 新增
- **网络诊断：本机网络配置信息**：网络诊断页底部新增「本机网络配置」卡片，展示主机名、本机 IPv4 接口列表（网卡名、MAC、IPv4/掩码、所属网段、默认网关、DNS 服务器）、公网 IPv4 多源并发查询（3322.net、ifconfig.me、icanhazip.com、ip.sb、Cloudflare trace、ipip.net，逐源展示地址、归属地与耗时，多个不同出口地址时给出提示）以及代理摘要（代理环境变量与 Windows 用户级 WinHTTP / IE 系统代理），支持刷新与一键复制全部文本，并支持收起与展开（收起后仅保留标题栏及主机名、默认网关、公网地址摘要，刷新与复制全部仍可用）；`qqhu-sys::NetInterface` 新增 `gateways` 与 `dnsServers` 字段（Windows 取自 `GetAdaptersAddresses` 的适配器网关与 DNS 链表，Unix 取自默认网关与 `/etc/resolv.conf`），新增 `qqhu_sys::proxy_summary`、`qqhu-probe/src/netinfo.rs` 与 Tauri 命令 `host_network_info`、`public_ip_probe`。

### 实测
- `cargo test`：工作区 **376 通过 / 0 失败 / 9 忽略**（新增接口网关与 DNS 采集、`/etc/resolv.conf` 解析、代理环境变量收集、公网 IP 提取与解析单测）；真实查询用例 `real_public_ip_probe` 实测 5/6 个源成功，本机检测到 `120.234.219.251` 与 `183.58.8.154` 两个出口地址；本机接口实测 `192.168.60.58/27` 网关 `192.168.60.62`、DNS `192.168.61.10` / `202.96.134.133`。
- `pnpm build` 通过；浏览器预览确认卡片布局、字段展示、示例数据提示与收起/展开态正常。

## [4.2.0] — 2026-12-29

### 新增
- **端口扫描进阶模式（自定义命令）**：在「端口扫描」页新增「标准扫描 / 进阶：自定义命令」模式切换，进阶模式可勾选 RustScan、Nmap、fscan 中的任意 1 个、2 个或 3 个并自由填写命令，按固定顺序 RustScan → Nmap → fscan 执行。命令经独立分词器按参数传递给所选工具的可执行文件，不经过 shell，也不会执行用户输入中的其他程序；应用自动补充 RustScan `-g --no-banner`、Nmap `-oX raw/custom_nmap.xml` 与 fscan `-f json -o raw/custom_fscan.json` 输出参数，并对可解析输出做结构化融合生成同结构的 `report.md`/`report.json`，报告新增「二、自定义命令与执行记录」章节；新增 `qqhu-core` 的 `ScanMode`/`CustomToolCommand`/`CustomScanRequest`、`qqhu-portscan/src/custom.rs`、`scan_custom` 与 Tauri 命令 `portscan_custom_start`，授权协议门禁与取消机制与标准模式一致，单工具超时可配置 10–7200 秒。

### 实测
- `cargo test`：工作区 **367 通过 / 0 失败 / 7 忽略**，其中 `qqhu-portscan` 27 通过 / 4 忽略（新增命令分词、工具选择归一化、输出参数规范化、自定义模式报告渲染与协议门禁单测）；四条真实工具回环用例手动执行通过，其中三工具自定义命令回环 20.4 秒解析出 1 台主机、2 个开放端口并生成「二、自定义命令与执行记录」，单工具回环 1.4 秒正常生成报告，标准模式两条回环用例回归通过。
- `pnpm build` 通过；浏览器预览确认模式切换与进阶面板布局。

## [4.1.0] — 2026-12-29

### 新增
- **端口扫描模块**：左侧导航在「MAC 扫描」之后新增「端口扫描」，以 RustScan 端口发现、Nmap 服务与版本识别（`-sV -sC`）和 fscan 深度验证（`-nobr` 禁用爆破、`-np` 关闭 ping）组成三阶段工具链，支持 IPv4 / CIDR / IP 区间 / 域名目标与常用端口、全端口、自定义端口范围，并可选择端口发现、服务识别、深度验证三种深度组合；新增 `qqhu-core::portscan` 模型与输入解析、`qqhu-portscan` 编排与解析 crate、`src-tauri/src/portscan.rs` 命令模块以及前端 `src/modules/PortScan.tsx` 页面，能力矩阵新增 `portScan` 字段。
- **详细扫描报告**：每次扫描在数据目录 `reports/portscan/<任务编号>/` 下落盘 `report.md`、`report.json` 与 `raw/` 原始输出（RustScan 文本、Nmap XML、fscan JSON 与日志、`commands.txt` 命令留痕），报告包含结论摘要、风险分布、三阶段执行记录与命令、方法说明、风险等级定义、逐主机逐端口的服务说明/风险分析/加固建议、结构化风险发现清单与声明。
- **工具探测与路径配置**：按配置覆盖、环境变量 `QQHU_RUSTSCAN` / `QQHU_NMAP` / `QQHU_FSCAN`、随包 `ThirdParty`、`PATH` 与常见安装路径的顺序探测 RustScan、Nmap、fscan，页面「配置路径」可填写可执行文件绝对路径并保存到 `config/portscan.json`，缺失工具时对应扫描深度自动禁用并给出提示。
- **端口扫描用户授权协议**：新增《端口扫描用户授权协议》v1.0（`src/lib/portscanAgreement.ts` 与 `src/modules/PortScanAgreement.tsx`），未同意当前版本时进入页面即弹出阻塞弹窗，须滚动阅读至底部并勾选后才能同意，支持查看协议、撤回同意与版本升级后重新同意；后端 `scan()` 对所有深度校验协议版本一致且本机存在同意记录（`config/portscan.json` 的 `agreement` 字段记录版本、同意时间、主机名与用户名），同意留痕写入扫描报告并新增 `portscan_agreement`、`portscan_accept_agreement`、`portscan_revoke_agreement` 三个 Tauri 命令。
- **外部工具下载指引**：`ToolStatus` 新增 `downloadUrl` 与 `installGuide` 字段，工具卡片展示 RustScan Releases、nmap.org 下载页与 fscan Releases 三个官方链接及对应的下载安装、路径配置与环境变量步骤，经 `openUrl` 调用系统浏览器打开，失败时复制链接并在卡片内提示。

### 实测
- `cargo test`：工作区 359 通过 / 0 失败 / 5 忽略，其中 `qqhu-portscan` 20 项单测通过（含目标与端口解析、RustScan/Nmap XML/fscan JSON 解析、知识库风险分级、报告渲染、工具配置、授权协议门禁与下载指引），两条真实工具回环用例（`127.0.0.1` 深度验证与无开放端口分支）手动执行通过，前者报告含「已同意《端口扫描用户授权协议》v1.0（同意时间 …）」留痕。
- `pnpm build`：TypeScript 类型检查与 Vite 构建通过；浏览器预览确认端口扫描菜单、授权协议弹窗滚动解锁与持久化、工具卡片下载链接与安装指引展示正常。

## [4.0.2] — 2026-12-25

### 新增
- **Windows Authenticode 代码签名**：使用本机证书库中的根 CA「Qingqiuhu Digital Signature Root CA」签发代码签名身份「Qingqiuhu Linkforge」（RSA-2048，Code Signing EKU），对安装包 `qingqiuhu-linkforge_4.0.2_x64-setup.exe` 及安装后的主程序 `qingqiuhu-linkforge.exe` 签名并附加 RFC 3161 时间戳；同时导出配套根证书 `QingqiuhuCodeSignRootCA.cer` 随 Release 分发，域内通过 GPO 部署到受信任根后显示发布者。

### 修复
- **修正签名顺序**：Tauri 打包阶段会就地改写主程序的 bundle 类型标记（`__TAURI_BUNDLE_TYPE_VAR_UNK` → `__TAURI_BUNDLE_TYPE_VAR_NSS`），先签名再打包会让安装包内 exe 的 Authenticode 摘要立即失配。`scripts/sign-release.ps1` 调整为「构建 `--no-bundle` → 写入 bundle 标记 → 签载荷 → `tauri bundle --bundles nsis --no-binary-patching` → 签安装包 → `pnpm tauri signer sign` 刷新 `.sig`」，并同步修正 README 中英文版、`docs/code-signing.md` 与 `docs/online-update.md` 的发布步骤说明。

### 实测
- 从安装包中解出 `qingqiuhu-linkforge.exe` 与 `target/release/qingqiuhu-linkforge.exe` 逐字节一致（SHA-256 `a152c53a907a624ed637d333c06d755032d457efe33f0b24c9e6eaa186123c27`），安装包 SHA-256 `eee00ab5009e486e660556aead538389a9fc4385554589b49d78df972da9e65c`；`qqhu-codesign verify` 与 `Get-AuthenticodeSignature` 均识别到签名者 `CN=Qingqiuhu Linkforge`、指纹及 DigiCert 时间戳，当前仅因根证书未在系统信任库中而报 `CERT_E_UNTRUSTEDROOT`。
- 重签后的安装包已重新生成 Tauri updater `.sig`（452 字节）与 `latest.json`，清单签名与 `.sig` 内容一致。
- `cargo test`：工作区 333 通过 / 0 失败 / 3 忽略；`pnpm build` 通过。

## [4.0.1] — 2026-12-25

### 修复
- **统一产品命名**：中文名称统一为「青丘湖Linkforge」，英文名称与包名统一为 `qingqiuhu-linkforge`；Tauri `productName` 与 `mainBinaryName`、窗口标题、托盘提示、侧栏标题与副标题、关于页、Agent 提示词、报告页脚、安装包与主程序文件名、README 及文档同步更新，侧栏副标题文字改为 `qingqiuhu-linkforge` 并去掉强制大写。内部 crate 名（`qqhu-*`）、数据目录（后续统一更名为 `QingqiuhuLinkforge`）与 Tauri identifier `net.qingqiuhu.workbench` 保持原值，避免既有用户数据、凭据与升级路径失效。
- **修复安装包图标**：在 `src-tauri/tauri.conf.json` 的 `bundle.windows.nsis` 中显式配置 `installerIcon` 与 `uninstallerIcon` 指向 `icons/icon.ico`，修复 NSIS 安装包与卸载程序沿用默认蓝色下载箭头图标的问题，使安装包、主程序、窗口、托盘与关于页统一使用盾牌网络拓扑图标。

### 实测
- `cargo test`：工作区 333 通过 / 0 失败 / 3 忽略，其中 `updater` 单测 5 项与 `updater_e2e` 1 项均通过，`generate_context!` 校验更新后的 `tauri.conf.json` 配置合法。
- `pnpm build`：类型检查与 Vite 构建通过。

## [4.0.0] — 2026-12-25

> 从本版起结束 `4.0.0-alpha.x` 预发布阶段，转为正式语义化版本维护；历史 alpha 标签与变更记录保留，仅作追溯不再新增维护。

### 新增
- **在线更新**：接入 `tauri-plugin-updater` 并新增 `src-tauri/src/updater.rs`，由 Rust 侧统一完成版本检查、自动下载、minisign 验签、安装调度与重启确认；桌面端启动 8 秒后自动检查一次、此后每 6 小时一轮，发现新版本且开启自动下载时在后台下载并停在待安装状态，不会在用户操作中强行重启。
- **更新界面**：「关于」页新增在线更新卡片，展示当前版本与最新版本（同一行两栏）、阶段徽标、下载进度、更新说明与错误信息，并提供检查、重试下载、立即安装并重启以及位于操作行右端的自动检查 / 自动下载开关；顶栏新增更新提示胶囊，发现新版本、下载中、待安装与安装中时出现并可点击跳到「关于」页；偏好持久化到数据根目录 `config/update.json`（`autoCheck` / `autoDownload` 默认开启），支持用环境变量 `QQHU_UPDATE_ENDPOINT` 覆盖下载源。
- **发布链路**：`tauri.conf.json` 启用 `createUpdaterArtifacts` 并配置更新公钥、GitHub Release `latest.json` 地址、`requireSignedVersion` 与 Windows NSIS `passive` 安装模式；`scripts/sign-release.ps1` 在打包阶段自动读取 `.keys\updater.key` 注入 `TAURI_SIGNING_PRIVATE_KEY`，新增 `scripts/make-update-manifest.ps1` 生成 `latest.json`，`.keys/` 加入 `.gitignore`，README 中英两版补充「在线更新」与发布步骤。
- **设计文档**：新增 `docs/online-update.md`，完整记录状态机、后台调度与超时、配置与事件、安全模型、发布清单格式、验证证据与已知限制。
- **测试支撑**：新增 `src-tauri/tests/updater_e2e.rs`（mock 运行时 + 本地 HTTP 更新源）覆盖检查清单、自动下载、验签成功、篡改签名拒绝四条路径，并为 Windows 测试二进制嵌入 Common Controls v6 清单；版本号同步提升到 `4.0.0`。

### 变更
- **关于页信息精简**：作者与邮箱、QQ 与 QQ 群改为同行两栏展示，官方网站统一为 `https://www.qingqiuhu.com`，移除运行环境展示区以及更新卡片中的检查时间与说明文案。
- **顶栏语言切换**：移除地球图标与右下角角标，改为在按钮内直接显示「中」/ `EN` 文字图标。
- **青色主题定稿**：多轮比选后确定主背景、侧栏、顶栏与卡片统一为 `#c5f6fa`，正文用深墨青 `#062e33`、次要文字 `#16525a`、强调色 `#0b6b70`，控件以深青叠加层、深色描边与白色悬停叠加区分层级。

### 实测
- `cargo test`：工作区 333 通过 / 0 失败 / 3 忽略，其中 `cargo test -p qqhu-app --lib updater::` 5 通过 / 0 失败，`cargo test -p qqhu-app --test updater_e2e` 1 通过 / 0 失败；端到端用例使用项目真实 `tauri.conf.json` 的 updater 配置与测试公钥、本地 HTTP 更新源，覆盖「检查清单 → 自动下载 → 验签成功进入待安装」以及「篡改签名后落入错误态且下载进度清零」两条路径。
- `pnpm build`：类型检查与 Vite 构建通过；`scripts/make-update-manifest.ps1` 对 `pnpm tauri signer sign --app-version 4.0.0` 签出的测试安装包生成了字段、平台键、下载地址与签名完整的 `latest.json`；浏览器预览下「关于 → 在线更新」卡片与主题配色检查通过。
- 已知限制：真实 GitHub Release 检查与安装器覆盖重启链路需在 `v4.0.0` 发布后实机验证；当前清单脚本只生成 `windows-x86_64` 平台项，macOS / Linux 自动更新待补充对应产物与平台键；`4.0.0-alpha.20` 及更早版本因旧版没有更新模块，需要手工安装一次 `4.0.0` 后才能走在线更新。

## [4.0.0-alpha.20] — 2026-12-25

### 新增
- **数字签名模块（Windows Authenticode，纯 Rust）**：新增独立 crate `qqhu-codesign`，不依赖 signtool 等外部工具，三平台可编译，
  包含 DER 编解码、RSA-2048/3072 密钥与 X.509 证书、自签根 CA 与数字签名叶证书（EKU Code Signing）、PFX 导入 / 导出、
  PE32 / PE32+ 解析与 Authenticode 摘要、PKCS#7 SignedData 组装与解析、RFC 3161 时间戳客户端与 token 校验、
  批量签名（目录递归、扩展名过滤、并发、跳过第三方已签、临时文件原子替换、manifest 输出）以及验签（Windows 下由 WinVerifyTrust 终判）。
- **证书库与私钥保护**：证书存放在数据目录 `codesign/` 下，私钥统一以随机口令加密的 PKCS#12 保存，口令进系统凭据管理器，不再明文落盘；
  根证书可导出 `.cer` 供域内 GPO 部署到「受信任的根证书颁发机构」。
- **界面与命令行**：新增 Windows 专属导航模块「数字签名」，页内分证书身份、批量签名、验签三块，签名过程通过 `codesign-progress` 事件实时回报；
  新增 `qqhu-codesign` 命令行（ca / cert / sign / verify 子命令）并支持 Tauri `signCommand` 快捷模式，附 `scripts/sign-release.ps1` 固定「签载荷 → 打包 → 签安装包」顺序。
- **设计文档**：新增 `docs/code-signing.md`，记录定稿设计、阶段拆分、验收证据与使用方式。

### 实测
- `cargo test -p qqhu-codesign`：32 通过 / 0 失败；`cargo check --workspace` 与 `pnpm build` 通过。
- 自签根 CA + 数字签名叶证书签真实 exe 并附加 DigiCert RFC 3161 时间戳，`signtool verify /pa /v` 退出码 0、`Get-AuthenticodeSignature` 判 `Valid`，时间戳与证书链正确显示。
- 用同一证书由 `signtool sign` 签出的文件经自研验签为 `valid`，与 Windows 官方工具双向互认；无时间戳签名同样有效。
- 批量签名 exe / dll 均 `Valid`，manifest 记录的 SHA-256 与文件实际哈希逐一一致；PFX 导入、重签回归通过。
- 已知限制：PFX 导入仅支持旧式 PBE（3DES/RC2），PBES2/AES 的现代 PFX 待后续补齐；过期证书 + 时间戳场景与 `scripts/sign-release.ps1` 整链路尚未实机执行。

## [4.0.0-alpha.19] — 2026-12-25

### 新增
- **品牌更名为「青丘湖Linkforge」并更换图标**：窗口标题、关于页、导出报告页脚、Agent 提示词与 README 同步改名；
  新图标为透明底双色青色盾牌（主色 `#007175`）内嵌白色网络拓扑，以 `public/logo.svg` 为唯一来源经
  `tauri icon` 生成桌面 5 件套；`build.rs` 为图标文件增加 `rerun-if-changed`，修复换图标后标题栏不更新的问题。
- **明 / 暗 / 青三主题**：`styles.css` 颜色全部令牌化并按 `data-theme` 切换，主题落盘持久化；
  青主题取低饱和青瓷浅底，避免亮青刺眼。
- **中英双语界面**：新增轻量 i18n（`t()` / `tf()`，中文原文为键 + 545 条英文词条 + `localStorage` 持久化），
  17 个界面文件全部接入；顶栏以图标按钮切换主题与语言，语言按钮带「中 / EN」角标。
- **系统托盘常驻**：新增 `tray.rs`，关闭窗口改为隐藏到托盘，左键唤回并置前，右键菜单提供「显示主窗口 / 退出」；
  tauri 启用 `tray-icon` 特性。
- **AI 对话输入区改造**：输入框改为圆角合并容器，发送 / 停止按钮以图标内置于右下角；左下角 `+` 号展开身份菜单
  （网络工程师 / 运维工程师 / 白帽子安全工程师），当前身份以胶囊显示，白帽子沿用警示色；快捷键说明并入 placeholder；
  移除对话栏顶部三枚身份胶囊。
- **新建 CA 固定身份字段**：CA 名称 / 组织 / 部门 / 国家 / 电子邮箱改为带英文默认值的只读字段
  （`Qingqiuhu Internal Root CA` / `Qingqiuhu Technology Co., Ltd.` / `Network Security Department` / `CN` / `contact@qingqiuhu.com`）；
  `CaSpec` 新增 `email` 并写入证书 DN 的 `emailAddress`（OID `1.2.840.113549.1.9.1`），附格式校验与单测。
- **README 英文版**：新增 `README.en.md`，中英两版顶部可互相点击切换。

### 变更
- 基础字号 13 → 14px，其余字号按比例整体上调（12→13、11→12、10→11、15→16 等），TSX 内联 11px 同步为 12px；
  侧栏 216→236px、右侧 AI 栏 372→392px。
- 默认窗口尺寸由 1500×940 调整为原 80% 即 1200×752；默认落地页改为「网络诊断」，右侧 AI 面板默认收起。
- 侧栏副标题文字改为 `qingqiuhu-linkforge`，原顶栏系统平台胶囊移至副标题后。
- IP 扫描默认范围固定为 `192.168.1.0/24`（不再从本机网卡自动推断）；关于页邮箱改为 `bob@qingqiuhu.com`，
  代码仓库改为 `qingqiuhu-linkforge`。

### 修复
- **AI 面板收起后中间区域不向右铺满**：根因是 `.stack` 设了 `max-width: 940px`，宽屏下卡片不随中间列变宽；
  改为 `width: 100%` 去掉上限。
- **定宽输入框相互挤压重叠**：网络诊断 / 路径追踪 / IP 扫描 / MAC 扫描 / 证书签发等页的 `.field` 网格列被
  input 固有宽度撑开，定宽 110–140px 的字段溢出压到相邻字段；`.field` 网格列改为 `minmax(0, 1fr)`，
  直属控件加 `width: 100%; min-width: 0`。

### 实测
- `pnpm build`（`tsc --noEmit` + `vite build`）通过。
- `cargo test -p qqhu-agent --lib` 93 passed；`qqhu-report` 12 passed；`qqhu-pki` 21 passed；`qqhu-app` 24 passed。
- 浏览器预览与无头 Chromium 截图核对：三主题切换、中英切换与语言角标、AI 输入区与身份菜单、折叠态 1600px 下铺满、
  五个表单页输入框间距、CA 只读字段与新图标 32/512px 渲染。

## [4.0.0-alpha.18] — 2026-11-30

### 新增
- **AI Agent 三种执业身份**：网络管理 / 运维 / 白帽子。设置页与对话栏都能切换，
  全局生效 —— system prompt 每轮重建，切换后下一次提问即按新身份回答，历史会话同样适用。
  - 身份只换视角与边界，**不换能力**：三种身份共用同一批只读诊断工具，白帽子也拿不到扫描器。
    安全靠工具面不给，不靠提示词里劝阻。
  - 白帽子不是「放开渗透」：涉及具体目标的验证前必须确认**目标清单 / 授权来源 / 测试窗口**
    三件套，缺任意一项只给方法论、不给可执行步骤；DDoS、批量口令爆破、免杀、供应链投毒、
    横向移动、可复制的攻击载荷本体永久不做，无论用户如何声明授权。
    这些边界全部配了断言测试（`whitehat_requires_authorization_gate` /
    `whitehat_keeps_hard_ban_list`），删掉就会红。
- **每个身份一套内置技能**（10 篇，`include_str!` 编译期内嵌，不依赖安装目录，不会被误删）：
  - 网络管理：分层排障、网段规划、证书排障
  - 运维：变更安全五问、故障分级与首响、脚本与配置审阅
  - 白帽子：授权确认清单、暴露面梳理、漏洞验证、加固与合规映射
  - 内置技能不可删除、只能停用；停用状态记在 `config.disabled_builtin`，
    不另建状态文件 —— 两处真值迟早不一致。
  - 注入预算：有导入技能时内置占 2/3、导入占 1/3；单篇超额度截断并注明。
- **对话栏内切换身份**：会话条下方一行三枚胶囊，当前身份高亮；白帽子用警示色，
  避免忘了自己正处在哪个人格里问问题。

### 变更
- 系统提示词结构改为「身份开场 → 身份专属职责与边界 → 共享事实纪律 → 命令规则 →
  当前模块 → 内置技能 → 导入技能」。事实纪律三身份共享，防止三份提示词各自漂移。
- `Skill` 增加 `builtin` / `persona` 字段，`serde(default)` 兼容旧 `meta.json`；
  `list()` 改为内置优先、导入在后，界面直接按返回顺序分组。
- 命令白名单收紧：新增 `-l`（ICMP 大包）禁用项，`ping -n` 限制 1–10 次。
  大包与长跑属于压测手法，不该出现在只读诊断通道里 —— 白帽子身份最容易借这条通道做放大。

### 实测
- `cargo test -p qqhu-agent --lib`：93 passed / 0 failed。
- 三份提示词互相隔离（关键词串味检查全过）：网络管理 3420 字 / 3 技能、运维 2998 字 /
  3 技能、白帽子 4605 字 / 4 技能；三者可用工具数均为 4。
- `cargo check --workspace` 无 warning；`npm run build`（`tsc --noEmit` + `vite build`）通过。

## [4.0.0-alpha.17] — 2026-11-17

### 修复
- **右侧 AI 栏在窄窗口下被裁**：`.app` 第三列原本是固定 `372px`，视口窄于
  `216 + 372 = 588` 时，多出来的部分会被 `.app` 的 `overflow: hidden` 直接切掉 ——
  和栏里放了什么无关。改为 `minmax(0, 372px)` 允许压缩。
  实测（真实样式表 + 构造同结构 DOM，读 computedStyle）：视口 496px 时
  `cols = 216px / 0 / 280px`，溢出从 92px 降到 0；700 / 900 / 1366px 下仍为 372px，
  宽屏行为完全不变。
  - 定位过程中先试过「按钮组撑破容器」，用同样方法复现失败：6 个按钮在 343px 内容宽度
    下会正常换行、`scrollWidth == clientWidth`。所以原先归因于按钮组是不对的，
    `.ai-body > * { min-width: 0 }` 那条规则也一并删掉 —— 它在 flex 交叉轴上不生效。
- **服务商快捷填充改为下拉**：6 个按钮平铺改成 `<select>`，省下三行高度，
  窄栏下也不用再挤。同时修掉一个会写错配置的边界：从预设切到「自定义」时清空已填的
  BaseURL 与模型 ID，否则界面显示「自定义」、实际仍在用上一个厂商的地址。
- `.playwright-cli/` 加入 `.gitignore`。

## [4.0.0-alpha.16] — 2026-11-17

### 新增
- **数据目录改为跨平台可写**：报告、证书库、Agent 配置不再一律写程序目录。
  - 三种落点，各有对应场景：开发态落仓库根；便携版落可执行文件同级
    （`portable.flag` 标记，或同级已有 `pki/` `reports/` `agent/` `config/`）；
    安装版落用户数据目录（`%LOCALAPPDATA%` / `Application Support` / XDG）。
  - **判定逻辑抽成纯函数 `plan_root(exe, exe_writable)`**，三条分支各自对应一个真实场景，
    可直接单测；不需要为了验证「Program Files 能不能写」去搞一台装 MSI 的机器。
  - 选**本地**数据目录而非漫游目录：证书私钥与模型凭据不该被域漫游配置同步到服务器。
  - 「关于」页新增「数据目录」卡：实际路径、落点模式、一键打开目录。
- **旧数据自动迁移**：便携版被装进受保护目录时（MSI 覆盖安装、手工塞进 Program Files），
  首次启动把 `pki` / `reports` / `agent` / `config` 复制到新位置。
  - **只复制不删除**，并在目标目录留下 `MIGRATED.txt` 记录来源与时间。
    `pki/` 里是 CA 私钥与已签证书，删错等于整套证书体系报废，让用户自己确认后再清理。
  - 目标已存在时整目录跳过，绝不覆盖。
  - 复制完做「文件数 + 总字节」校验，不一致就清掉半成品目录 ——
    否则下次启动会因为「目标已存在」而跳过，留下残缺数据且无人发现。
- **Agent 对话历史按预算裁剪**（新模块 `qqhu_agent::context`）：长会话不再撞上下文上限。
  - 单条消息最多占预算 1/3，超了保头保尾、中间打省略标记。
  - **首条用户提问单独保留**：丢了它模型就不知道这轮在解决什么问题。
  - 保留段取**连续尾部切片**，不零散挑消息 —— 上下文指代依赖先后顺序。
  - 剪掉没有合法父消息的 `tool` 消息，避免落单导致 400。
  - 发生裁剪时向模型追加说明，让它「说明无法确认」而不是把缺失上下文当成记得的内容编下去。

### 修复
- **目录创建失败被静默吞掉**：全链路 `let _ = create_dir_all()` 改为启动时就建目录并实际
  写探针文件验证，失败直接中止启动并打印真实原因。旧实现里权限问题要飘到第一次写报告、
  写私钥时才炸，错误信息与根因完全对不上。
- 应用启动顺序：数据目录就绪后才拉起后台证书续期，避免续期任务与目录初始化抢跑。
- **落点解析不再按构建类型劈成两份**：初版用 `#[cfg(debug_assertions)]` 拆成两个 `resolve()`，
  代价是两个都要承受的 —— release 那份在 `cargo test` / `cargo check`（默认 debug）里根本不
  参与编译，写错了要等打包才发现；debug 构建又会把只在 release 用到的辅助函数全标成
  dead_code，只能靠一串 `allow(dead_code)` 压住，等于把「这段没被验证」的告警关掉。
  改为同一个函数内用运行期 `cfg!` 区分，两种构建编译同一份逻辑，豁免注解全部删除。

### 说明
- 便携模式要固定数据在程序旁边，在可执行文件同级放一个空的 `portable.flag` 即可。
- `QQHU_DATA_DIR` 可强制指定数据根目录，用于测试与特殊部署。
- macOS / Linux 的落点分支只保证可编译，未在真机验证。

### 测试
- 新增 22 项：落点决策 4 项、迁移 3 项、探针与形态校验 3 项、便携判定 3 项、
  真实环境初始化 1 项、上下文裁剪 8 项。总计 275 项。
- 修掉一处测试自身的并发缺陷：探针文件名固定，多线程同时调用会撞 Windows 文件
  共享冲突，表现为「单跑通过、全量跑偶发失败」。改为带进程号与纳秒时间戳的唯一名。

## [4.0.0-alpha.15] — 2026-11-09

### 新增
- **会话导出为 Markdown 报告**：排查完可以直接贴进工单、发给供应商或存档。
  - 新模块 `qqhu_agent::report`：渲染是纯函数（不读磁盘、不读配置），环境信息由调用方传入。
  - 结构：标题 → 一句话结论 → 会话信息 → **问题** → 结论与建议（含所依据的工具调用）
    → 排查过程（仅多轮对话时）→ 说明（实测与推断的界线）。
  - 「问题」独立成节是刻意设计：只给结论不给问题，报告没法独立看懂。
  - 一问一答时省略「排查过程」整节 —— 那一节只剩用户那句提问，没有信息量。
  - 结论区的工具表单独保留：结论往往正是靠工具实测得出的，不能因为「在结论里」就丢掉。
  - 表格单元格转义竖线与换行；工具名同时给中文名与内部名，便于对日志。
  - 落盘 `reports/agent/<session_id>/report.md`，与诊断报告同根。
- 命令 `agent_session_export`；会话条新增导出按钮与「已导出 + 打开目录」提示条。

### 修复
- **Windows 中文控制台输出乱码**：`from_utf8_lossy` 把所有中文变成 `?`，工具输出原样进对话
  与导出的报告，等于把这条记录作废。改为 UTF-8 失败后按 GBK（CP936）真正解码，
  并加测试锁住「字节=32 时间<1ms」这类真实输出。
- **工具摘要是半截 JSON**：`subnet_calc` 之类返回的 JSON 前 400 字塞进标签和报告表格，
  读者看不懂。改为在工具层按结果生成一句话摘要（如「10.20.28.0/22，可用主机 1022 个
  （10.20.28.1 – 10.20.31.254）」）；完整输出仍只回给模型，不丢信息。

### 说明
- 报告不含模型的思考过程；工具调用表只保留摘要，原始输出仍在会话上下文里于当轮使用。
- 导出为覆盖写：同一会话重复导出会更新同一份报告，不产生一堆副本。

## [4.0.0-alpha.14] — 2026-11-09

### 新增
- **对话历史落盘与多会话**：关掉窗口再打开，之前的对话还在。
  - 新模块 `qqhu_agent::session`：一个会话一个 JSON 文件，**不维护全局索引** ——
    索引文件一旦与目录不同步，用户就会看到「列表里有、点开是空的」，比慢一点糟得多。
  - 会话 id 由「时间戳-随机短串」组成，天然按时间排序，也挡住路径穿越（只允许字母数字与 `-`）。
  - **标题从首条用户消息推导**（首行 + 压缩空白 + 24 字截断），不调模型：
    标题多一次请求、多一份等待，模型挂掉时连会话都没名字。
  - 落盘只存对话可见内容（用户消息、助手回复、工具标签的 name/status/preview），
    不存完整工具输出 —— 那东西动辄几十 KB，而用户切回来看的其实是「当时调了什么、成没成」。
  - 写入用「先写 .tmp 再 rename」；单个文件损坏只跳过该文件，不影响整张列表。
  - 上限：单会话 400 条消息、单条 20000 字符、最多保留 100 个会话，超出自动裁最旧。
  - 界面：对话页顶部会话条（标题 / 重命名 / 新建），下拉列最近会话（时间 + 条数 + 摘要），
    当前项用左侧竖条高亮，条目内可直接删除。
- 命令：`agent_sessions` / `agent_session_get` / `agent_session_new` / `agent_session_save` /
  `agent_session_rename` / `agent_session_delete` / `agent_session_append`。

### 修复
- **快速连点「发送」会发两轮**：`busy` 是异步 state，两次点击都能通过检查。
  改用 `sendingRef` 同步守卫，并在所有提前返回的分支复位。
- **反复点「新建」堆出一排「新对话」**：已有空会话时直接复用，并顺带删掉历史遗留的多余空会话。
- 当前会话在列表里只靠底色区分，实际屏幕上几乎看不出差别，改为左侧竖条 + 更实的底色。

### 说明
- 会话文件存放在 `<安装目录>/agent/sessions/`，与 `pki/` 一样已加入 `.gitignore`。
- 历史里保留的是可见文本；一次对话中间的工具往返过程不会回放。

## [4.0.0-alpha.13] — 2026-11-05

### 新增
- **AI Agent（右侧常驻面板）**：可配置主流模型的 OpenAI 兼容接口，边聊边调本机诊断能力。
  - 新 crate `qqhu-agent`：`config`（模型配置）/ `secrets`（Key 保管）/ `skills`（技能）/
    `prompt`（角色与边界）/ `chat`（流式与工具调用）/ `tools`（工具定义与命令白名单）。
  - 新 crate `qqhu-secret`：凭据保管统一收口，ACME 与 Agent 共用一套 keyring 逻辑。
  - **模型接入**：任意 OpenAI 兼容服务（DeepSeek / 通义 / Kimi / 智谱 / OpenAI / 本地 Ollama），
    填 BaseURL + 模型 ID 即可；内置常用服务商快捷填充。API Key 存系统凭据管理器，
    配置文件里不出现明文。
  - **流式对话**：SSE 逐字输出，支持中途「停止」；一轮最多 6 次工具往返。
  - **工具调用**：内置 `subnet_calc` / `ping_host` / `trace_route` / `check_ssl`；
    开启命令执行后额外提供 `run_command`。
  - **技能**：扫描本机 Claude Code / WorkBuddy / Codex / Cursor / Qoder 的技能目录，
    列出候选并可导入（**只读扫描，导入是复制**，不改对方文件）；支持启停与删除。
    技能正文按预算注入系统提示词，超出截断。
  - **角色与边界**：系统提示词固定角色（网络运维助手）与拒绝规则（渗透 / 攻击 /
    越权 / 无关话题），并附事实纪律（实测 / 推断 / 建议分开）与命令纪律；
    与技能内容冲突时以边界为准。
- 命令 `agent_*`（配置、Key、技能、对话、取消、确认），事件 `agent-delta` /
  `agent-tool` / `agent-confirm`。

### 安全设计
- 命令执行**默认关闭**；开启后每条命令仍需用户点「允许执行」确认，120 秒未确认视为拒绝。
- 命令走**白名单 + 参数校验**：只允许 ping / tracert / nslookup / arp / ipconfig /
  route print / netstat，拒绝管道、重定向、分号等字符；`route add`、`netstat -s`、
  `ipconfig /release`、`ping -t` 这类会被单独拦下。
- 直接 spawn 进程、不经 shell；Windows 下不弹控制台窗口，命令超时 20 秒。

### 修复
- 命令确认期间无法中断：原先只等 120 秒超时，用户点「停止」或刷新页面后对话会一直占着
  后端。现在确认等待同时监听取消信号（300ms 轮询），前端挂载时也会清理上一次残留请求。
- 技能描述解析：真实技能常用 YAML 块标量（`description: |` 加缩进多行），
  原先只取冒号右边，结果描述变成字面量 `|`。现已支持 `|` / `>` / `|-` / `>-` 四种写法。
- 面板复选框里的补充说明与主文案挤成一句，补充了块级样式。

### 说明
- 仅支持 OpenAI 兼容协议（含流式与工具调用）；Anthropic / Gemini 原生协议未接入。
- 技能扫描只覆盖有明确目录约定的 Agent（Claude Code / WorkBuddy / Codex / Cursor / Qoder），
  不做全盘搜索，避免把无关 Markdown 当技能。
- 对话历史只存在界面内存，刷新即清空；没有做会话落盘。

## [4.0.0-alpha.12] — 2026-11-05

### 新增
- **证书自动续期（M4 收尾）**：到期前 30 天自动重签，不用再记着手动点。
  - 后台调度：应用启动即检查一轮，之后每 6 小时一轮；同一时刻只允许一个续期任务，
    多张证书串行处理（并发会在同一域名下互相干扰，也会打满 CA 频率额度）。
  - 判定规则独立成纯函数 `qqhu_acme::renewal::is_due`（自动续期开关 + 进入 30 天窗口
    + 已过 12 小时退避），可直接单测，不必等真实时间流逝。
  - 失败后写回 `lastError` / `lastAttemptAt` 并进入 12 小时退避，界面显示「上次失败：…」。
  - **续期沿用原证书 id**，覆盖写入同一目录 —— Nginx 里写的 `pki/acme/certs/<id>/chain.pem`
    路径不需要改。
- **DNS 凭据保管**：自动续期必须能无人值守写 DNS，因此凭据改存
  **系统凭据管理器**（Windows Credential Manager / macOS Keychain，经 `keyring`），
  不再落在明文文件里；仅无凭据管理器的平台退回 0600 文件，并在界面标明当前后端。
  关闭自动续期时会一并删除已保存的凭据。
- 命令 `acme_set_auto_renew` / `acme_renewal_status` / `acme_check_renewals` /
  `acme_renew_now`，进度事件 `acme-renew`。
- 界面：新增「自动续期」状态卡（上次/下次检查、待续期数量、凭据后端、续期日志、
  立即检查）；申请表单增加「启用自动续期」开关；证书表格增加自动续期开关、
  已续期次数与失败原因，并支持「立即续期」。

### 修复
- 证书表格在长失败信息下被挤成竖排单字：覆盖域名与错误信息改为单行截断 + 悬停显示全文，
  表格列合并为「域名 / 到期 / 自动续期 / 操作」四列。

### 说明
- 自动续期依赖程序运行：窗口关闭后不会续期，下次启动会立即补一次检查。
  没有注册系统计划任务（会带来提权与卸载残留问题），这是明确的取舍。
- macOS 上 `keyring` 走 Keychain，未在真机验证（仅保证编译）。

## [4.0.0-alpha.11] — 2026-11-05

### 新增
- **ACME 证书签发（M4 第二块，DNS-01）**：不占公网 80/443，内网机器也能签公网证书，
  且支持泛域名。
  - 新 crate `qqhu-acme`：`model` 校验 / `dns` 服务商适配 / `propagate` 传播确认 /
    `store` 落盘 / `issue` 流程编排。
  - **阿里云 DNS**：RPC 风格 API，HMAC-SHA1 签名。签名实现用官方文档样例做回归
    （`OLeaidS1JvxuMvnyHOwuJ+uX5qY=`），把排序、编码、密钥拼接、Base64 四个环节一起锁住。
  - **腾讯云 DNSPod**：API 3.0，TC3-HMAC-SHA256 逐级派生密钥签名。签名值对照
    Python 独立实现的结果做断言，避免「自己算自己验」。
  - 区域自动识别：拉取账号下全部域名，取**最长匹配后缀**。同时托管 `example.com`
    与 `a.example.com` 时，记录不会误写到父域。
  - 先写完全部 TXT 再统一等待，多域名不会把等待时间乘以域名数；
    用 DoH（阿里 / Cloudflare 双源）确认记录生效后再交给 CA 校验。
  - 无论成功失败都会清理写入的 TXT 记录，不在域名下留垃圾。
  - 账户凭据按 ACME 目录地址分文件存放，正式与测试环境互不干扰；
    签发结果含 `cert.pem` / `chain.pem`（Nginx 直用）/ `key.pem`（PKCS#8）/ `cert.pfx`。
  - 界面新增「ACME 证书」模块：服务商切换、AccessKey 输入（仅本次使用，不落盘）、
    测试环境开关、DNS 等待可调、**逐阶段进度实时推送**、证书列表、内容复制与 PFX 导出。
- 命令：`acme_overview` / `acme_issue` / `acme_delete_cert` / `acme_cert_text` /
  `acme_export_pfx` / `acme_dir_of`，进度事件 `acme-progress`。
- 手动联调入口：`live_provider_smoke`（`QQHU_ACME_PROVIDER` / `QQHU_ACME_AK` /
  `QQHU_ACME_SK`），可直接验证某套 AccessKey 能否列出域名。

### 修复
- 磁盘写满导致编译中断：清理 `target/debug/incremental`（11 GB）后恢复，
  后续构建建议加 `CARGO_INCREMENTAL=0`。

### 说明
- AccessKey 只用于写入 TXT 记录，不保存；**账户密钥**（含账户私钥）保存在
  `pki/acme/accounts/`，属于必须保护的凭据。
- 证书**续期**需手动重新申请：Let's Encrypt 证书 90 天有效，界面按剩余天数着色提醒。
- 未做 HTTP-01 与 TLS-ALPN-01；EAB（ZeroSSL 等）也未支持。

## [4.0.0-alpha.10] — 2026-11-05

### 新增
- **私有 CA 与证书签发（M4 第一块）**：内网 HTTPS / 设备证书不再需要装 OpenSSL 敲命令行。
  - 新 crate `qqhu-pki`，三层职责：`model`（输入校验，纯逻辑）、`issue`（rcgen 生成，
    不碰文件）、`store`（目录布局与元信息）。
  - 根 CA：自签名、`KeyCertSign` + `CrlSign`，默认 3650 天，可填 O / OU / C / ST / L。
  - 站点证书：SAN 同时支持 DNS 名、通配符（只允许最左一级）与 IP，用途可选
    服务器 / 客户端 / 两者（对应 Extended Key Usage）。
  - **子证书有效期自动受 CA 剩余有效期截断**，避免出现「每张证书都没过期、链却验不过」。
  - `chain.pem` 按「服务器证书 → CA」顺序拼接，可直接用于 Nginx `ssl_certificate`。
  - PKCS#12（`.pfx`）导出：口令保护，打包时一并写入 CA 证书，Windows 双击即可导入。
    使用 PKCS#12 传统的 RC2-40 加密（Windows / IIS 全版本兼容；OpenSSL 3 默认禁用该算法，
    需要 `-provider legacy` 才能读取，界面已注明）。
  - 界面新增「证书签发」模块：CA 列表与创建、签发证书、证书内容查看与复制、
    PFX 导出、目录定位、删除保护（CA 下仍有证书时拒绝删除）。
- 命令：`pki_overview` / `pki_create_ca` / `pki_delete_ca` / `pki_issue` /
  `pki_delete_cert` / `pki_export_pfx` / `pki_cert_text` / `pki_dir_of`。

### 说明
- 按选择，私钥以**明文 PEM** 保存在 `<安装目录>/pki/`，界面顶部固定提示该路径与风险。
- 目前仅支持 ECDSA P-256 与 Ed25519：rcgen 的 ring 后端无法生成 RSA 密钥，
  启用 RSA 需引入 aws-lc-rs（额外依赖 cmake / nasm），待确有需要再加。
- ACME（Let's Encrypt DNS-01）不在本批次，留作 M4 下一块。

## [4.0.0-alpha.9] — 2026-11-05

### 新增
- **路径追踪（M2.1 第一块）**：定位「在哪一跳开始不通」。
  - `qqhu-probe::icmp`：自建原始 ICMP socket（`SOCK_RAW + IPPROTO_ICMP`），
    手写 Echo 报文与校验和、跳过 IP 首部解析 Echo Reply / Time Exceeded /
    Fragmentation Needed，并从差错报文的内层包取出目的地址与序号做匹配。
    Windows 普通用户即可创建 raw ICMP socket；Linux/macOS 需 root 或 `CAP_NET_RAW`。
  - `qqhu-probe::traceroute`：逐跳递增 TTL，每跳重建 socket（TTL 是 socket 级选项）；
    连续 5 跳无响应提前收尾，避免对屏蔽 ICMP 的目标死等。
  - 界面：逐跳实时推送（事件 `trace-progress`）、跳数 / RTT / 备注表格、
    到达提示、重复地址告警（ECMP 或路由环路）。
- **路径 MTU 探测（M2.1 第二块）**：排查「网页能开、大文件卡住」的分片黑洞。
  - 发带 DF 标志的 ICMP Echo 并二分查找最大可通尺寸，十几轮收敛到 1 字节。
  - 先打基线 1500：本机网卡拒绝更大包时（`EMSGSIZE`）直接判定 1500，
    不再对 1500–9000 做十几次无意义二分（实测探测次数 14 → 2）。
  - 区分「本地接口 MTU 封顶」与「路径上路由器回 ICMP 3/4」，并读取路由器回报的下一跳 MTU。
  - 界面：以本机网关为默认目标，结论横幅 + 每次探测明细（MTU / 载荷 / 结果 / RTT / 下一跳 MTU）。
- 新命令 `trace_route`、`probe_mtu`；侧栏新增「路径追踪」模块（图标 `route`）。

### 修复
- **ICMP 应答误判**：只比对 ident/seq 时，raw socket 收到的其他 ICMP Echo Reply
  会被当作「已到达目标」（实测跟踪公网时第 2 跳错报网关即目标）。
  现在 Echo Reply 必须来自目标地址，差错报文的内层包目的地址也必须匹配。
- MTU 目标不响应 ICMP 时错误文案曾误用「目标地址无效」，改为直接说明探测失败的
  原因与替代建议（新增 `ProbeError::ProbeFailed`）。

## [4.0.0-alpha.8] — 2026-11-05

### 新增
- **SSL 证书检查模块**（M4 第一块）：排查站点证书问题不再依赖浏览器或 `openssl s_client`。
  - `qqhu-core::sslcert`：证书模型、有效期分级（有效 / 30 天内过期 / 已过期 / 尚未生效）、
    RFC 6125 主机名匹配（含通配符只跨一级、SAN 优先于 CN、IP SAN）、
    自签名识别、告警汇总（弱密钥、SHA-1 签名、链上中间证书过期、TLS 1.0/1.1）。
  - `qqhu-probe::sslcert`：`rustls` + `x509-parser` 原生握手与解析，无外部命令。
    先按信任链握手一次判断「是否被本机信任」，失败后换「接受任意证书」的只读连接再取一次证书，
    因此**自签、过期、域名不符的证书同样能看到完整信息**。
  - 信任判定同时加载**系统根证书**与 **Mozilla 根证书**并取并集：主流浏览器用自带根存储，
    只认系统根会把浏览器能正常访问的站点误判为不受信任。
  - 界面：检查表单（支持 `域名`、`域名:端口`、`https://…` 等写法）、结论横幅、
    证书详情（主体 / 签发者 / 有效期 / 剩余天数 / 签名与公钥算法 / SAN / SHA-256 指纹）、
    可展开的证书链表格。

### 变更
- 「SSL 证书」从占位页转为可用模块，导航描述改为「证书链检查、有效期与信任校验」。
- 证书签发（ACME DNS-01 / 私有 CA / PFX）留在 M4 后续批次。

## [4.0.0-alpha.7] — 2026-11-05

### 新增
- **本机网段自动识别**：IP 扫描与 MAC 扫描不再写死 `192.168.1.0/24`。
  - `qqhu-sys::netif`：原生接口枚举 —— Windows `GetAdaptersAddresses`、
    Linux/macOS `getifaddrs`；默认网关 —— Windows `GetIpForwardTable2`、
    Linux `/proc/net/route`、macOS `sysctl(NET_RT_DUMP)`。全程不解析本地化命令行输出。
  - `suggest_scope` 纯函数：优先取默认路由出口所在接口，跳过环回与 `169.254/16`
    链路本地地址；前缀过窄（>30，点对点）或过宽（<8）时收敛到 /24，避免扫出无意义目标。
  - 新命令 `local_network`：返回接口列表、默认网关与建议网段。
  - 界面：两个扫描模块首次进入自动填入本机网段，上次用过的范围仍优先生效。

### 变更
- `HostPlatform` 新增 `interfaces()` 与 `suggested_scope()`，默认实现走 `netif`，
  三个平台实现不再各自返回 `None` 的死代码。

## [4.0.0-alpha.6] — 2026-11-03

### 新增
- **MAC 扫描模块**（M3 第二块）：本机 ARP 邻居表 + OUI 厂商识别。
  - `qqhu-core::macscan`：ARP 条目模型、MAC 归一化（冒号/短横线/点分/纯十六进制四种写法）、
    OUI 厂商库、本地管理地址（手机随机化 MAC）识别、非主机条目过滤。
  - `qqhu-sys::arp`：三平台采集 —— Windows `GetIpNetTable2`、Linux `/proc/net/arp`、
    macOS `sysctl(NET_RT_FLAGS)`；出口统一过滤广播与全零 MAC。
  - `qqhu-probe::macscan`：可选「先探活再读表」。同网段 ICMP 必经 ARP 解析，
    因此探活能顺带填充邻居表，且全程不需要管理员权限。
    **以 ARP 表为准，探测结果只用于标注在线状态**——没有 MAC 的地址对这一屏没有意义。
  - 界面：探测开关、统计、按 IP/MAC/厂商/接口搜索、仅显示在线、CSV 导出、进度与取消。
- `config/oui.csv` 扩展机制：放入 IEEE 官方 OUI 列表即可补齐全量厂商数据，
  下次扫描生效，无需重启。

### 变更
- 扫描取消入口统一为 `cancelScan`：IP 扫描与 MAC 扫描共用后端同一个取消开关，
  按模块命名会误导。
- 统计卡片在窄容器下改用更紧凑列宽，避免 4 格退化成 2+1 后留出大片空白。

### 修复
- 广播地址 `ff:ff:ff:ff:ff:ff` 因第一字节命中本地管理位而被误标为「随机地址」。
- 子网定向广播（如 /27 的 `.63`）曾混进 ARP 列表，现于采集出口统一过滤。

### 测试
- 新增 16 项：MAC 归一化与 OUI 库 9 项、`/proc/net/arp` 解析 3 项、
  MAC 扫描编排 3 项（只读模式不给在线状态、厂商不猜、探测计数）、
  MAC CSV 格式 1 项。总计 87 项。

### 已知限制
- macOS 的 `sysctl` 路由表解析**未在真机验证**（开发环境为 Windows），仅保证可编译。
  首次在 mac 上使用时需要确认采集结果正确。
- 内置 OUI 库只收录确信的前缀（22 条），未命中显示 6 位前缀原值。
  宁可留空也不给错误归属；需要全量数据请放 `config/oui.csv`。

## [4.0.0-alpha.5] — 2026-11-03

### 新增
- **IP 扫描模块**（M3 第一块）：网段 / 区间 / 单 IP 三种输入，并发 ICMP 探活。
  - `qqhu-core::ipscan`：扫描范围解析（CIDR、闭区间、`192.168.1.10-50` 短写），
    正确排除网络与广播地址，`/31` `/32` 按现代语义处理，单次上限 4096 个地址。
  - `qqhu-probe::ipscan`：共享单个 ICMP Client + 滑动并发窗口，
    支持中途取消（`AtomicBool`）、进度节流回调、结果按地址升序。
  - **TCP 兜底**：ICMP 无响应的地址可再试指定端口，命中即判存活并记录端口；
    解决企业网络禁 ICMP 时「ping 不通 ≠ 主机不在线」的误判。
  - CSV 导出（UTF-8 BOM、`reports/ipscan/`），界面支持搜索过滤、仅显示存活、
    进度条与存活计数。
- 命令行示例 `ipscan_demo`，便于在无 GUI 环境验证与对拍。

### 变更
- 前端版本号改由 `vite define` 从 `package.json` 注入，消除浏览器预览模式下
  硬编码的 `4.0.0-dev` 这一冗余版本来源。

### 修复
- 浏览器预览模式的占位模块清单补齐「关于 / 许可」。

### 测试
- 新增 13 项扫描范围解析测试、6 项扫描引擎测试（含取消、进度顺序、TCP-only 模式）、
  1 项 CSV 导出格式测试。

## [4.0.0-alpha.4] — 2026-11-03

### 变更
- **侧栏改为扁平列表**：取消「核心 / 网络 / 工具 / 信息」分组标题，所有模块同级平铺，
  7 个入口一屏可见，减少纵向空间与视觉层级。
- **每个菜单项配图标**：新增 `src/components/icons.tsx` 图标注册表，采用统一线条风格
  （1.6px 描边、`currentColor` 跟随主题）。后端 `ModuleInfo` 的 `group` 字段替换为
  `icon` 语义名（`wave` / `split` / `radar` / `chip` / `shield` / `info` / `doc`），
  前端按名查表渲染，未登记名称回退默认圆点。
- 选中项增加左侧竖条指示，低对比环境下不必仅靠背景色辨识。
- 浏览器预览模式的占位模块清单补齐「关于 / 许可」，与真实后端保持一致。

### 测试
- 新增 `every_module_has_icon`：防止新增模块时漏写图标名导致侧栏空白位。

## [4.0.0-alpha.3] — 2026-11-03

### 新增
- **诊断报告归档**：每次诊断在 `reports/diagnosis/<task_id>/report.md` 生成完整
  Markdown 技术报告，含任务信息、结论建议、输入参数、解析、ICMP 逐包结果、端口表、
  质量评判、降级事件。
- **历史索引与对比**：`reports/diagnosis/_history.json` 记录同目标历次结果（上限 500 条，
  原子写入，损坏时降级为空不阻断诊断），自动生成「上次 vs 本次」档位、丢包、时延、抖动变化。
- **qqhu-report crate**：`persist()` 统一报告落盘与历史登记，Tauri 命令与 CLI 共用同一路径。
- 界面新增对比卡片与「打开所在目录」，可一键定位报告文件。

### 变更
- `run_diagnosis` 返回结构由 `DiagnosticReport` 改为 `DiagnosisOutcome`
  （含 report / reportPath / compare）。

### 验证
- 单元测试 50 项通过；端到端连跑两次，第二次正确输出对比结论

---

## [4.0.0-alpha.2] — 2026-11-03

### 新增
- **网络诊断**（首个核心探测模块）：
  - 原生 ICMP 探测，输出丢包率、最小/最大/平均 RTT 与逐包序列，**不依赖系统 `ping`**
  - 原生 TCP 端口探测（并发 + 多样本），**不依赖 `tcping.exe`**，可区分拒绝/超时/不可达
  - DNS 解析与耗时统计
  - 链路质量综合评判（极佳/正常/较差/堵塞）与结论摘要、处置建议
  - 界面实时进度推送（`diag-progress` 事件）与 RTT 序列图
- `qqhu-probe` crate：探针层（icmp / tcp / dns / 诊断编排）

### 修复
- 结论判定逻辑：ICMP 可达但端口全不通时，判为「主机可达，端口未响应」（降级），
  不再误判为「链路中断」

### 验证
- M0 spike 结论：Windows 非管理员进程可创建原生 ICMP socket 并完成远端探测
  （实测网关与内网 DNS 服务器 3/3 通）
- 单元测试 38 项通过

---

## [4.0.0-alpha.1] — 2026-11-03

### 新增
- **重写为 Rust + Tauri 2 架构**：`qqhu-core`（领域模型 / 子网计算 / 质量评分，零平台依赖）、
  `qqhu-sys`（平台抽象层 + 能力矩阵）、`qqhu-app`（Tauri IPC 层）。
- **三栏界面**：左侧导航 / 中间模块 / 右侧常驻 AI Agent 侧栏，导航清单由 Rust 按平台能力返回。
- **子网计算**：前缀与点分掩码双模式、12 项推导结果、等长子网划分。
- **关于 / 许可**：应用信息、作者联系方式、运行环境；MIT 全文编译期内嵌。
- **跨平台能力矩阵**：Windows / macOS / Linux 各一份实现，模块可用性由后端统一给出。

### 变更
- 仓库主线切换：`main` 现为 Rust 实现；Python 实现归档至 `legacy/python-v3`。
- 项目更名为「青丘湖Linkforge」。

### 已知限制
- 网络诊断、IP/MAC 扫描、SSL 证书、AI 接入尚未实现。
- 域与策略、数字签名、安全诊断仅计划在 Windows 构建中提供。

---

## [3.4.0] — 2026-05-26

### 新增
- **抓包分析**独立模块：实时抓包（自选网卡、BPF 过滤器、定时/大小限制）、pcap/pcapng 离线分析、Display Filter、报文预览、Markdown 报告（`reports/packet_capture/`）。
- 网络诊断结果区 **「在抓包分析中打开」**，可从诊断历史载入 pcap 深入分析。
- 帮助页新增 **抓包分析** 说明；设计文档 [`docs/packet-capture-design.md`](docs/packet-capture-design.md) 状态更新为 v1 已实现。

---

## [2.1.6] — 2026-05-15

### 新增
- **SSL 证书**模块（导航「SSL证书」）：**Let's Encrypt**（ACME DNS-01，阿里云 DNS / 腾讯云 DNSPod API）；**私有证书**（`cryptography` 根 CA + 站点证书，固定 10 年有效期，可选 PFX）；内置帮助与方案文档 [`docs/ssl_certificate_scheme.md`](docs/ssl_certificate_scheme.md)。
- 依赖：`acme`、`requests`（Let's Encrypt）；延续 `cryptography`（私有证书）。

### 文档
- **打包**：README 中 PyInstaller / Nuitka 长篇说明迁至 [`docs/packaging.md`](docs/packaging.md)，英文 [`docs/packaging.en.md`](docs/packaging.en.md)；README 仅保留摘要与链接。

---

## [2026-05-13] [文档] 设计方案 v1.5

- 新增 `docs/network-diagnostic-tool-design_v1.5.md`：主窗口多模块（子网计算、交换机、数据库诊断）、扩展依赖与 `reports/db_diagnosis/`、`switch_console/` 路径约定；`v1.4` 文档保留并标注归档。
- README、`pyproject.toml`、`network_diagnosis.version.DESIGN_DOC_REF` 引用已同步至 v1.5。

## [2026-05-13] [优化] GUI 左右分栏与运行态

- 主界面改为左右分割（`Panedwindow` 水平）：左侧为探测表单、工具按钮、任务状态与报告入口；右侧为「结论」与「进度与详情」，右侧纵向约 1:4 分配以加高日志区。
- 运行中：`任务状态` 区域高亮、加粗文案，并显示不确定进度条；结束或失败时恢复。

## [2026-05-13] [修复] GUI：Panedwindow 与 Python 3.14 / Tcl 9

- 移除 `paneconfigure` 调用（`ttk::panedwindow` 不再支持该子命令），避免启动即崩溃。

## [2026-05-13] [优化] GUI 布局

- 主界面采用垂直分割（`Panedwindow`）分隔「表单 + 结论」与「日志」；探测目标/选项分组、状态条与操作按钮区对齐优化；默认窗口与分割条比例调整。

## [2026-05-13] [文档] 项目 README

- 新增根目录 `README.md`（安装、运行、报告目录、第三方资源、仓库结构）；`pyproject.toml` 的 `readme` 改为指向该文件。

## [2026-05-13] [变更] 报告默认输出目录

- 诊断任务与 Markdown 默认写入**项目根目录**下 `reports/`（打包后为可执行文件同目录下 `reports/`），不再使用「文档」目录。

## [2026-05-13] [新增] 网络诊断桌面工具 MVP

- 依据 `docs/network-diagnostic-tool-design_v1.4.md` 实现 Python + tkinter + ttkbootstrap GUI。
- 同源诊断模型：DNS、可选 ICMP ping、多端口 tcping、可选 tshark 抓包；双输出 GUI 摘要 + Markdown 技术报告。
- 内置 `ThirdParty/tcping/` 相对路径解析；Wireshark 安装包引导与同捆目录探测。
