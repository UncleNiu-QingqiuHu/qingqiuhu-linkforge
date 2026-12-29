# 角色定位差距分析与落地清单

> 状态：已按本清单落地 7 项并完成验证，其余 6 项与 1 项部分落地项在第五节标注
> 适用版本：v4.2.1 基线（落地内容位于未发布工作区，版本号待定）
> 关联代码：`src-tauri/src/commands.rs`（模块清单）、`crates/qqhu-agent/src/{persona,prompt,tools,skills}.rs`、`src-tauri/src/agent.rs`、`src/modules/*`

## 一、结论

当前版本（4.2.1）对**网络工程师基本够用**，对**运维工程师只覆盖一部分**，对**白帽子**覆盖了「内网暴露面初筛」这一半，距离完整的白帽子安全评估还有明显差距；三种身份的差异目前只体现在 AI 的提示词与技能上，模块能力不随身份变化，这是定位上最大的结构性问题。

| 定位 | 满足度 | 一句话判断 |
|---|---|---|
| 网络工程师 | ~75% | 排障主链路（连通性、路径、子网、IP/MAC、端口、证书）齐全，缺抓包、IPv6、批量与定时、设备侧能力 |
| 运维工程师 | ~55% | 证书全生命周期自动化是亮点，但运维核心（资产巡检、监控告警、日志、批量处置）基本空白 |
| 白帽子安全工程师 | ~50-55% | 内网端口/服务/证书暴露面 + 授权门禁扎实，Web 应用层、资产测绘、漏洞验证闭环缺失 |

## 二、现状能力盘点

- **模块面**：网络诊断（ICMP/TCP/DNS/质量评判/历史对比/本机网络配置）、路径追踪（Traceroute + 路径 MTU）、子网计算（IPv4）、IP 扫描（TCP 兜底）、MAC 扫描（ARP + OUI）、端口扫描（RustScan → Nmap → fscan，授权协议门禁 + 自定义命令）、SSL 证书检查、私有 CA 与证书签发、ACME DNS-01 自动续期、Windows 代码签名、关于/许可。
- **AI 面**：右栏常驻，OpenAI 兼容流式对话，三种执业身份（提示词 + 内置技能隔离），工具面仅 `subnet_calc` / `ping_host` / `trace_route` / `check_ssl` 四个内置工具加一个白名单 `run_command`（7 个只读命令，需用户逐条确认）。

## 三、逐角色核对

### 3.1 网络工程师（基本满足）

- 已覆盖：原生 ICMP/TCP/DNS 诊断与质量评判、历史对比报告、路径追踪与路径 MTU、子网计算与等分、IP 扫描（TCP 兜底）、MAC 扫描、端口扫描、SSL 证书链检查、本机网络配置（接口/网关/DNS/公网多源出口/代理）。
- 关键缺口：**抓包分析没有从 Python v3 迁移过来**（v3.4.0 有实时抓包与 pcap 离线分析，Rust 版无入口，`ThirdParty/Wireshark` 目录还在）；**IPv6 全线缺失**（子网、IP 扫描、路径追踪、端口扫描目标解析全是 IPv4）；DNS 只做解析耗时，没有记录类型、多解析器对比、SPF/DMARC/DNSSEC 检查；没有批量多目标诊断与定时拨测；没有 SNMP/LLDP 邻居、VLAN、交换机配置读取；iperf3 随包分发但带宽测试未接入。

### 3.2 运维工程师（部分满足）

- 已覆盖：私有 CA、ACME DNS-01（阿里云/腾讯云）、自动续期（到期前 30 天 + 退避 + 凭据进系统凭据管理器）、证书检查、Windows 代码签名、诊断报告归档、AI 运维技能（变更五问/故障分级/脚本审阅）。
- 关键缺口：**没有资产台账与巡检计划**，扫描结果是一次性报告，不沉淀、不对比趋势；**没有系统与服务监控**（CPU/内存/磁盘/服务状态/进程），本机信息只有网络配置；没有日志与告警接入，运维技能里「日志告警解读」只能靠用户手工粘贴；没有批量/远程处置通道（刻意只读可以理解，但连「生成处置脚本」都只停留在 AI 文本）；自动续期依赖程序运行，没有注册系统计划任务，窗口关了就不续；没有变更单/工单对接，只支持导出 Markdown。

### 3.3 白帽子安全工程师（部分满足）

- 已覆盖：RustScan + Nmap + fscan 三段式端口扫描与自定义命令模式、逐端口风险分析/加固建议报告、授权协议阻塞门禁（前后端双校验 + 报告留痕）、TLS 弱项告警（TLS 1.0/1.1、弱密钥、SHA-1、链上中间证书过期）、AI 白帽授权三件套与硬禁令断言测试。
- 关键缺口：**没有 Web 应用层扫描**（目录爆破、注入、XSS、SSRF、未授权访问、默认口令、Web 指纹），fscan 又按合规要求 `-nobr` 禁了爆破，所以 Web 面基本空白；**没有子域名枚举与资产测绘**（证书透明日志、DNS 枚举、空间测绘）；**没有漏洞库/CVE 关联**，只有 fscan POC 结果与内置端口知识库；**没有基线核查工具**（账号口令策略、远程管理面、日志审计），等保 2.0 / ISO 27001 映射只写在提示词里，不是结构化检查表；**没有复测对比**（扫描→复现→整改→复测无闭环）；UDP 扫描缺失；DNS 安全（SPF/DMARC/DNSSEC）未覆盖。

## 四、结构性问题

1. **AI 工具面与模块能力割裂**：`run_tool` 只认四个内置工具加 `run_command`，左侧 IP 扫描、MAC 扫描、端口扫描、MTU、本机配置、证书签发全都没有暴露给 Agent；README 宣称「身份边界由工具面约束而非仅靠提示词」，但三种身份拿到的是同一套工具，「边界」只在「限制为只读」这一层成立，并没有做身份差异化。
2. **白帽子口径自相矛盾**：左侧「端口扫描」模块带授权协议门禁后可用，右侧白帽提示词却写「不做端口扫描，需要扫描能力时说明该用专门工具」，同一产品对同一动作两套说法。
3. **能力矩阵与事实不符**：`CapabilitySet.port_scan` 三平台都标 `Full`，但实际强依赖 RustScan/Nmap/fscan 外部可执行文件；同时 IPv6 全线不支持却无任何能力位标注。

## 五、落地清单

> 勾选规则：`[x]` 表示本次已在代码中落地并有单测/构建验证；`[ ]` 表示尚未落地，括号内注明原因或计划。
> 状态统计（2026-12-29）：**已落地 7 项，部分落地 1 项，未落地 6 项**。

### 共同

- [x] **C1 AI 工具面扩展与身份差异化**：工具面从 4 个内置工具扩展到 13 个（新增 `dns_lookup` / `mtu_probe` / `host_network_info` / `host_system_info` / `ip_scan` / `mac_scan` / `web_exposure` / `subdomain_enum` / `baseline_checklist`），按身份分配：网络工程师拿到规划与探测类工具，运维工程师拿到本机与基线类工具，白帽子拿到 Web 暴露面、子域名枚举与基线清单，端口扫描不进入任何身份工具面；运行时白名单与 `definitions()` 共用 `allowed_tool_names()` 单一真值，提示词同步列出当前身份可用工具。

### 网络工程师

- [ ] **N1 抓包分析**：离线 pcap/pcapng 解析或实时抓包（未落地：实时抓包需引入 Npcap/libpcap 驱动依赖，离线解析需新建抓包解析与展示链路，超出本次范围）。
- [x] **N2 IPv6 支持（部分）**：IPv6 子网计算已落地（`qqhu-core::subnet_v6`，支持地址或 CIDR 输入、作用域分类、2^128 地址总数十进制输出，子网计算页新增 IPv4 / IPv6 切换）；**IP 扫描与路径追踪仍仅支持 IPv4**，待后续补齐。
- [x] **N3 DNS 深度诊断**：新增「DNS 诊断」模块，支持 A/AAAA/CNAME/MX/TXT/NS/SOA 记录查询，系统 DNS 与阿里 / 腾讯 / Google / Cloudflare 公共解析器并发对比（响应码、记录值、TTL、耗时、AD 位），TXT 查询附带 SPF / DMARC 检查，结果不一致时给出告警；同步暴露为 Agent 工具 `dns_lookup`。
- [ ] **N4 批量目标与定时诊断**：多目标并发诊断与定时任务（未落地：需要新建批量任务编排、进度事件与持久化调度，超出本次范围）。

### 运维工程师

- [ ] **O1 资产台账与巡检计划**：扫描结果入库、跨次对比、定时巡检（未落地：需要独立资产库与巡检调度设计，超出本次范围；端口扫描的跨次对比已由 W5 部分覆盖）。
- [ ] **O2 续期任务系统化**：注册系统计划任务，程序关闭后仍可续期（未落地：需要独立的无界面续期入口与三平台计划任务注册，超出本次范围）。
- [x] **O3 本机系统状态**：新增 `qqhu-sys::system_status`（基于 `sysinfo`）与 Tauri 命令 `host_system_status`，网络诊断页新增「本机系统状态」卡片，展示 CPU 核数与使用率、内存、交换区、运行时间、进程数与磁盘容量 / 使用率；同步暴露为运维身份 Agent 工具 `host_system_info`。
- [ ] **O4 工单导出模板**：故障/变更/巡检报告的结构化工单模板（未落地）。

### 白帽子安全工程师

- [x] **W1 子域名与资产测绘**：新增 `qqhu-probe::subdomain`，结合证书透明日志（crt.sh）与 44 个常见前缀 DNS 解析探测枚举子域，返回来源与解析地址；在「Web 暴露面」页提供入口，并暴露为白帽子身份 Agent 工具 `subdomain_enum`。
- [x] **W2 Web 指纹与暴露面检查**：新增「Web 暴露面」模块与 `qqhu-probe::webcheck`，只读 GET 探测安全响应头（HSTS / CSP / X-Frame-Options / nosniff / Referrer-Policy / Permissions-Policy 与信息泄露头）、Cookie 属性、技术栈指纹、16 条固定敏感路径与 TLS 摘要，按严重级别汇总发现项与加固建议；暴露为白帽子身份 Agent 工具 `web_exposure`。
- [ ] **W3 版本到 CVE 关联**：基于服务版本的漏洞知识映射（未落地：缺少离线 CVE 数据源，联网查询 NVD 需另行设计缓存与限流）。
- [x] **W4 等保 2.0 / ISO 27001 结构化基线检查表**：新增「基线核查」模块与 `qqhu-core::baseline`，内置等保 2.0 三级 20 项、ISO 27001:2022 附录 A 14 项条款摘要与核查方法，支持逐项结论（未检查 / 符合 / 不符合 / 不适用）与核查记录，结论持久化到 `config/baseline-<framework>.json`，可导出 Markdown 报告到 `reports/baseline/`；后续补充「本机自动检查」，对可本机客观判定的技术条款给出建议结论与证据，其余条款仍由人工填写。
- [x] **W5 端口扫描复测对比**：新增 `qqhu-core::portscan_diff` 与 Tauri 命令 `portscan_history` / `portscan_compare`，端口扫描页底部新增「复测对比」卡片，选择基线与复测两份历史报告后给出新增 / 消失 / 服务指纹变化端口、主机增减与一句话摘要。

## 六、落地记录

### 已落地项的实现要点

| 项 | 代码位置 | 说明 |
|---|---|---|
| C1 | `crates/qqhu-agent/src/{tools,prompt}.rs`、`src-tauri/src/agent.rs` | `definitions(persona, allow_commands)` 与 `allowed_tool_names()` 统一工具面；`run_tool` 按身份白名单二次校验并实现新工具 |
| N2 | `crates/qqhu-core/src/subnet_v6.rs`、`src-tauri/src/commands.rs`、`src/modules/SubnetCalc.tsx` | IPv6 子网计算与页面 IPv4/IPv6 切换 |
| N3 | `crates/qqhu-probe/src/dns_tool.rs`、`src-tauri/src/insight.rs`、`src/modules/DnsTool.tsx` | 手写 DNS 报文编解码（无新增依赖）、多解析器对比、SPF/DMARC |
| O3 | `crates/qqhu-sys/src/status.rs`、`src-tauri/src/netinfo.rs`、`src/components/HostSystemCard.tsx` | sysinfo 采集与网络诊断页卡片 |
| W1 | `crates/qqhu-probe/src/subdomain.rs`、`src/modules/WebExposure.tsx` | crt.sh + 常见前缀 DNS 探测 |
| W2 | `crates/qqhu-probe/src/webcheck.rs`、`src/modules/WebExposure.tsx` | 安全头 / Cookie / 指纹 / 敏感路径 / TLS 摘要 |
| W4 | `crates/qqhu-core/src/baseline.rs`、`src-tauri/src/insight.rs`、`src/modules/BaselineCheck.tsx` | 清单定义、结论持久化、Markdown 导出 |
| W5 | `crates/qqhu-core/src/portscan_diff.rs`、`src-tauri/src/insight.rs`、`src/modules/PortScanCompare.tsx` | 历史报告列表与端口级差异对比 |

### 验证结果（2026-12-29）

- `cargo test --workspace`：**412 通过 / 0 失败 / 12 忽略**（新增子网 IPv6、基线清单、端口扫描对比、DNS 报文编解码与 SPF/DMARC、Web 响应头 / Cookie / 指纹 / 路径分类、子域名提取、系统状态、Agent 工具面身份差异化等单测）。
- 真实网络用例（`--ignored`）：`dns_tool::tests::real_query_example_com`、`webcheck::tests::real_check_example_com`、`subdomain::tests::real_enum_example_com` 全部通过。
- `pnpm build`（`tsc --noEmit && vite build`）通过；`cargo check --workspace` 无告警。
- 新增 Tauri 命令：`subnet_calc_v6`、`dns_record_types`、`dns_diagnose`、`web_exposure_check`、`subdomain_enum`、`baseline_load`、`baseline_save`、`baseline_export`、`portscan_history`、`portscan_compare`、`host_system_status`，导航新增 `dns`、`webExposure`、`baseline` 三个入口。

### 未落地项与原因

- N1 抓包分析、N4 批量/定时诊断、O1 资产台账与巡检、O2 续期任务系统化、O4 工单模板、W3 CVE 关联：均需要独立的数据存储、调度或外部数据源设计，本次未实现，保留为后续里程碑。
- N2 的 IP 扫描与路径追踪 IPv6 支持、W4 的自动填充判定：分别受限于 IPv6 探测链路改造与自动判定可靠性，当前仅落地子网计算与人工核查清单。
