import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  AboutInfo,
  AcmeCertMeta,
  AcmeCertText,
  AcmeIssueSpec,
  AcmeOverview,
  AcmeProgress,
  RenewalStatus,
  RenewEvent,
  AppInfo,
  DiagnosisOutcome,
  HostNetworkInfo,
  HostSystemStatus,
  LocalConnectionsView,
  PublicIpSource,
  IpScanProgress,
  IpScanReport,
  IpScanRequest,
  LocalNetworkInfo,
  MacScanProgress,
  MacScanReport,
  MacScanRequest,
  CustomScanRequest,
  PortScanAgreementStatus,
  PortScanOutcome,
  PortScanProgress,
  PortScanRequest,
  ToolStatus,
  CaMeta,
  CaSpec,
  CertMeta,
  CertSpec,
  CertText,
  CodeSignBatchResult,
  CodeSignCaSpec,
  CodeSignCertMeta,
  CodeSignFileResult,
  CodeSignIdentitySpec,
  CodeSignOverview,
  CodeSignSignOptions,
  CodeSignVerifyReport,
  MtuReport,
  PkiOverview,
  SslCheckReport,
  SubnetCalcResult,
  TraceProgress,
  TraceReport,
  UpdateConfig,
  UpdateStatus,
  SubnetV6Result,
  DnsToolReport,
  WebExposureReport,
  SubdomainReport,
  BaselineAutoCheckResult,
  BaselineItem,
  BaselineState,
  PortScanHistoryItem,
  PortScanDiff,
} from "./types";
import { PORTSCAN_AGREEMENT_VERSION } from "./portscanAgreement";

/** 是否运行在 Tauri 容器内。浏览器直接 `pnpm dev` 时为 false。 */
export const isTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

const BROWSER_INFO: AppInfo = {
  version: __APP_VERSION__,
  platform: "windows",
  platformDisplay: "Windows",
  hostname: "browser-preview",
  osSummary: "浏览器预览模式（未连接 Rust 后端）",
  elevated: false,
  capabilities: {
    platform: "windows",
    networkProbe: "full",
    subnet: "full",
    ipScan: "full",
    macScan: "full",
    portScan: "full",
    dhcp: "full",
    switchConsole: "full",
    database: "full",
    packetCapture: "full",
    arpMonitor: "full",
    securityBaseline: "full",
    domain: "full",
    codeSigning: "full",
    sslCert: "full",
    aiAssistant: "full",
    notes: [],
  },
  modules: [
    { key: "network", label: "网络诊断", icon: "wave" },
    { key: "subnet", label: "子网计算", icon: "split" },
    { key: "ipMacScan", label: "IP 与 MAC 扫描", icon: "radar" },
    { key: "portScan", label: "端口扫描", icon: "ports" },
    { key: "certCenter", label: "证书管理", icon: "shield" },
    { key: "about", label: "关于", icon: "info" },
    { key: "license", label: "许可", icon: "doc" },
  ],
};

export async function appInfo(): Promise<AppInfo> {
  if (!isTauri) {
    console.warn("[qqhu] 浏览器预览模式：Rust 后端未连接，接口返回占位数据。");
    return BROWSER_INFO;
  }
  return invoke<AppInfo>("app_info");
}

/** 本机接口与建议扫描范围。浏览器预览下返回空结果，不抛错。 */
export async function localNetwork(): Promise<LocalNetworkInfo> {
  if (!isTauri) return { scope: null, gateway: null, interfaces: [] };
  return invoke<LocalNetworkInfo>("local_network");
}

// ---------------------------------------------------------------- 本机网络配置与公网出口

const BROWSER_HOST_NETWORK: HostNetworkInfo = {
  hostname: "browser-preview",
  generatedAt: "",
  defaultGateway: "192.168.60.62",
  interfaces: [
    {
      name: "以太网（浏览器预览示例）",
      description: "浏览器预览示例",
      ip: "192.168.60.58",
      prefixLen: 27,
      mac: "04:7c:16:09:71:7c",
      isUp: true,
      isLoopback: false,
      hasGateway: true,
      gateways: ["192.168.60.62"],
      dnsServers: ["202.96.134.133"],
    },
    {
      name: "Hyper-V Virtual Ethernet Adapter（浏览器预览示例）",
      description: "浏览器预览示例",
      ip: "172.24.192.1",
      prefixLen: 20,
      mac: "00:15:5d:86:81:83",
      isUp: true,
      isLoopback: false,
      hasGateway: false,
      gateways: [],
      dnsServers: [],
    },
  ],
  proxy: {
    env: [],
    system: {
      available: false,
      enabled: false,
      server: "",
      bypass: "",
      pacUrl: "",
      autoDetect: false,
      source: "浏览器预览模式",
      note: "浏览器预览模式（未连接 Rust 后端）",
    },
  },
  notes: ["浏览器预览模式（未连接 Rust 后端），以上为示例数据，真实内容请在桌面应用中查看。"],
};

/** 本机网络配置（主机名、接口、网关、DNS、代理），不发起网络请求。 */
export async function hostNetworkInfo(): Promise<HostNetworkInfo> {
  if (!isTauri) return { ...BROWSER_HOST_NETWORK, generatedAt: localTimestamp() };
  return invoke<HostNetworkInfo>("host_network_info");
}

/** 并发查询公网 IPv4 多源结果；timeoutMs 为单个源超时（默认 4500）。 */
export async function publicIpProbe(timeoutMs?: number): Promise<PublicIpSource[]> {
  if (!isTauri) {
    return [
      { name: "浏览器预览示例", url: "", ip: "203.0.113.10", location: "", error: "", elapsedMs: 0 },
    ];
  }
  return invoke<PublicIpSource[]>("public_ip_probe", { timeoutMs: timeoutMs ?? null });
}

/** 检查目标站点的 TLS 证书。 */
export async function sslCheck(input: string, timeoutMs = 8000): Promise<SslCheckReport> {
  if (!isTauri) throw new Error("证书检查需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<SslCheckReport>("ssl_check", { input, timeoutMs });
}

export async function subnetCalc(
  ip: string,
  prefix: number | null,
  netmask: string | null,
): Promise<SubnetCalcResult> {
  if (!isTauri) throw new Error("子网计算需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<SubnetCalcResult>("subnet_calc", { ip, prefix, netmask });
}

export async function subnetFromCidr(combo: string): Promise<SubnetCalcResult> {
  if (!isTauri) throw new Error("子网计算需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<SubnetCalcResult>("subnet_from_cidr", { combo });
}

export async function subnetSubdivide(
  parent: string,
  childPrefix: number,
  maxList = 64,
): Promise<string> {
  if (!isTauri) throw new Error("子网划分需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<string>("subnet_subdivide", { parent, childPrefix, maxList });
}

/** 与后端 copyright_line 保持一致：起始年 2025，结束年取当前年份。 */
function browserCopyright(): string {
  const year = new Date().getFullYear();
  return year > 2025 ? `Copyright © 2025-${year} Mr. Z` : "Copyright © 2025 Mr. Z";
}

export async function aboutInfo(): Promise<AboutInfo> {
  // 浏览器预览没有 Rust 后端，返回与真实环境同形的占位数据，避免「关于」页整页报错、便于检查更新卡片样式
  if (!isTauri) {
    return {
      name: "青丘湖Linkforge",
      nameEn: "qingqiuhu-linkforge",
      version: __APP_VERSION__,
      platformDisplay: "浏览器预览",
      hostname: "browser-preview",
      osSummary: "浏览器预览模式（未连接 Rust 后端）",
      elevated: false,
      author: "Mr. Z",
      email: "bob@qingqiuhu.com",
      qq: "40061980",
      qqGroup: "292621190",
      website: "https://www.qingqiuhu.com",
      repository: "https://github.com/UncleNiu-QingqiuHu/qingqiuhu-linkforge.git",
      community: "https://www.pheks.com/community/",
      copyright: browserCopyright(),
      license: "MIT License",
      dataRoot: "浏览器预览（未连接 Rust 后端）",
      dataMode: "浏览器预览",
      dataMigrated: [],
      dataMigratedFrom: "",
    };
  }
  return invoke<AboutInfo>("about_info");
}

export async function licenseText(): Promise<string> {
  if (!isTauri) throw new Error("许可全文需要 Rust 后端。");
  return invoke<string>("license_text");
}

// ---------------------------------------------------------------- 网络诊断

export interface DiagnosisRequest {
  target: string;
  ports: number[];
  enablePing: boolean;
  pingCount: number;
  samplesPerPort: number;
}

export async function runDiagnosis(req: DiagnosisRequest): Promise<DiagnosisOutcome> {
  if (!isTauri) throw new Error("网络诊断需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<DiagnosisOutcome>("run_diagnosis", {
    target: req.target,
    ports: req.ports,
    enablePing: req.enablePing,
    pingCount: req.pingCount,
    samplesPerPort: req.samplesPerPort,
  });
}

/** 订阅诊断阶段文案，返回取消订阅函数。 */
export async function onDiagnosisProgress(handler: (msg: string) => void): Promise<() => void> {
  if (!isTauri) return () => undefined;
  return listen<string>("diag-progress", (e) => handler(e.payload));
}

// ---------------------------------------------------------------- IP 扫描

export async function startIpScan(req: IpScanRequest): Promise<IpScanReport> {
  if (!isTauri) throw new Error("IP 扫描需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<IpScanReport>("ip_scan_start", {
    input: req.input,
    count: req.count,
    timeoutMs: req.timeoutMs,
    concurrency: req.concurrency,
    tcpPorts: req.tcpPorts,
  });
}

/**
 * 取消当前正在进行的扫描。
 *
 * IP 扫描与 MAC 扫描共用后端的同一个取消开关（两者都是长任务，
 * 同时只可能有一个在跑），所以这里是一个通用入口而不是按模块命名。
 */
export async function cancelScan(): Promise<void> {
  if (!isTauri) return;
  await invoke("ip_scan_cancel");
}

/** 后端写 CSV 到 reports/ipscan/，返回文件绝对路径。 */
export async function exportIpScanCsv(report: IpScanReport): Promise<string> {
  if (!isTauri) throw new Error("导出需要 Rust 后端。");
  return invoke<string>("ip_scan_export_csv", { report });
}

/** 订阅扫描进度，返回取消订阅函数。 */
export async function onIpScanProgress(
  handler: (p: IpScanProgress) => void,
): Promise<() => void> {
  if (!isTauri) return () => undefined;
  return listen<IpScanProgress>("ipscan-progress", (e) => handler(e.payload));
}

// ---------------------------------------------------------------- MAC 扫描

export async function runMacScan(req: MacScanRequest): Promise<MacScanReport> {
  if (!isTauri) throw new Error("MAC 扫描需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<MacScanReport>("mac_scan_run", {
    probeInput: req.probeInput,
    concurrency: req.concurrency,
    timeoutMs: req.timeoutMs,
  });
}

export async function exportMacScanCsv(report: MacScanReport): Promise<string> {
  if (!isTauri) throw new Error("导出需要 Rust 后端。");
  return invoke<string>("mac_scan_export_csv", { report });
}

/** 订阅 MAC 扫描进度，返回取消订阅函数。 */
export async function onMacScanProgress(
  handler: (p: MacScanProgress) => void,
): Promise<() => void> {
  if (!isTauri) return () => undefined;
  return listen<MacScanProgress>("macscan-progress", (e) => handler(e.payload));
}

// ---------------------------------------------------------------- 端口扫描

const BROWSER_TOOLS: ToolStatus[] = [
  {
    key: "rustscan",
    name: "RustScan",
    available: false,
    path: "",
    version: "",
    requiredFor: "端口发现与服务识别必需",
    hint: "浏览器预览模式（未连接 Rust 后端）",
    downloadUrl: "https://github.com/bee-san/RustScan/releases",
    installGuide:
      "打开 GitHub Releases 页面下载 Windows 版压缩包（rustscan_*_windows.zip 或带 windows 标识的资产），解压得到 rustscan.exe，然后在页面「配置路径」中填入该 exe 的绝对路径；也可以把 rustscan.exe 放到 PATH 中，或设置环境变量 QQHU_RUSTSCAN 指向它。",
  },
  {
    key: "nmap",
    name: "Nmap",
    available: false,
    path: "",
    version: "",
    requiredFor: "服务识别与深度验证必需",
    hint: "浏览器预览模式（未连接 Rust 后端）",
    downloadUrl: "https://nmap.org/download.html",
    installGuide:
      "打开 nmap.org 下载页获取 Windows 自安装版（nmap-*-setup.exe）并按向导安装，默认位于 Program Files (x86)\\Nmap；也可以直接使用随包 ThirdParty\\Nmap 便携目录，页面仍未识别时在「配置路径」中填入 nmap.exe 的绝对路径，或设置环境变量 QQHU_NMAP。",
  },
  {
    key: "fscan",
    name: "fscan",
    available: false,
    path: "",
    version: "",
    requiredFor: "深度验证必需",
    hint: "浏览器预览模式（未连接 Rust 后端）",
    downloadUrl: "https://github.com/shadow1ng/fscan/releases",
    installGuide:
      "打开 GitHub Releases 页面下载与系统匹配的压缩包（Windows 选文件名含 windows 的资产，通常为 fscan_*_windows_amd64.zip），解压得到 fscan.exe，在页面「配置路径」中填入该 exe 的绝对路径，或设置环境变量 QQHU_FSCAN；fscan 属于主动探测工具，请仅在已获授权的环境使用。",
  },
];

const BROWSER_AGREEMENT_KEY = "qqhu.portscan.agreement";

function localTimestamp(d = new Date()): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

/** 浏览器预览模式：同意记录退化为 localStorage，仅用于界面验证。 */
function browserAgreement(): PortScanAgreementStatus {
  let rec: { version?: string; acceptedAt?: string } | null = null;
  try {
    rec = JSON.parse(localStorage.getItem(BROWSER_AGREEMENT_KEY) ?? "null");
  } catch {
    rec = null;
  }
  const accepted = !!rec && rec.version === PORTSCAN_AGREEMENT_VERSION;
  return {
    version: PORTSCAN_AGREEMENT_VERSION,
    accepted,
    acceptedVersion: rec?.version ?? "",
    acceptedAt: accepted ? (rec?.acceptedAt ?? "") : "",
    hostname: accepted ? "browser-preview" : "",
    username: accepted ? "browser-preview" : "",
  };
}

/** 读取《端口扫描用户授权协议》当前状态与同意留痕。 */
export async function portScanAgreement(): Promise<PortScanAgreementStatus> {
  if (!isTauri) return browserAgreement();
  return invoke<PortScanAgreementStatus>("portscan_agreement");
}

/** 记录用户同意当前版本的授权协议；后端会校验版本一致后落盘留痕。 */
export async function portScanAcceptAgreement(version: string): Promise<PortScanAgreementStatus> {
  if (!isTauri) {
    if (version !== PORTSCAN_AGREEMENT_VERSION) {
      throw new Error("授权协议版本不一致，请刷新页面后重新阅读并同意。");
    }
    localStorage.setItem(
      BROWSER_AGREEMENT_KEY,
      JSON.stringify({ version, acceptedAt: localTimestamp() }),
    );
    return browserAgreement();
  }
  return invoke<PortScanAgreementStatus>("portscan_accept_agreement", { version });
}

/** 撤回授权协议同意记录；撤回后需重新同意才能扫描。 */
export async function portScanRevokeAgreement(): Promise<PortScanAgreementStatus> {
  if (!isTauri) {
    localStorage.removeItem(BROWSER_AGREEMENT_KEY);
    return browserAgreement();
  }
  return invoke<PortScanAgreementStatus>("portscan_revoke_agreement");
}

export async function portScanTools(): Promise<ToolStatus[]> {
  if (!isTauri) return BROWSER_TOOLS;
  return invoke<ToolStatus[]>("portscan_tools");
}

/** 保存单个工具路径（空串恢复自动探测），返回最新工具状态列表。 */
export async function portScanSetToolPath(key: string, path: string): Promise<ToolStatus[]> {
  if (!isTauri) throw new Error("工具配置需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<ToolStatus[]>("portscan_set_tool_path", { key, path });
}

export async function startPortScan(req: PortScanRequest): Promise<PortScanOutcome> {
  if (!isTauri) throw new Error("端口扫描需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<PortScanOutcome>("portscan_start", { req });
}

export async function startCustomPortScan(req: CustomScanRequest): Promise<PortScanOutcome> {
  if (!isTauri) throw new Error("端口扫描需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<PortScanOutcome>("portscan_custom_start", { req });
}

export async function cancelPortScan(): Promise<void> {
  if (!isTauri) return;
  await invoke("portscan_cancel");
}

/** 订阅端口扫描阶段进度，返回取消订阅函数。 */
export async function onPortScanProgress(
  handler: (p: PortScanProgress) => void,
): Promise<() => void> {
  if (!isTauri) return () => undefined;
  return listen<PortScanProgress>("portscan-progress", (e) => handler(e.payload));
}

/** 路径追踪：逐跳结果通过事件推送，最终返回完整报告。 */
export async function traceRoute(
  target: string,
  maxHops = 30,
  timeoutMs = 1200,
): Promise<TraceReport> {
  if (!isTauri) throw new Error("路径追踪需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<TraceReport>("trace_route", { target, maxHops, timeoutMs });
}

/** 订阅逐跳进度，返回取消订阅函数。 */
export async function onTraceProgress(
  handler: (p: TraceProgress) => void,
): Promise<() => void> {
  if (!isTauri) return () => undefined;
  return listen<TraceProgress>("trace-progress", (e) => handler(e.payload));
}

/** 路径 MTU 探测。 */
export async function probeMtu(target: string, timeoutMs = 1200): Promise<MtuReport> {
  if (!isTauri) throw new Error("MTU 探测需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<MtuReport>("probe_mtu", { target, timeoutMs });
}

// ---------------------------------------------------------------- 私有 CA

export async function pkiOverview(): Promise<PkiOverview> {
  if (!isTauri) throw new Error("证书签发需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<PkiOverview>("pki_overview");
}

export async function pkiCreateCa(spec: CaSpec): Promise<CaMeta> {
  if (!isTauri) throw new Error("证书签发需要 Rust 后端。");
  return invoke<CaMeta>("pki_create_ca", { spec });
}

export async function pkiDeleteCa(id: string): Promise<void> {
  if (!isTauri) throw new Error("证书签发需要 Rust 后端。");
  return invoke<void>("pki_delete_ca", { id });
}

export async function pkiIssue(spec: CertSpec): Promise<CertMeta> {
  if (!isTauri) throw new Error("证书签发需要 Rust 后端。");
  return invoke<CertMeta>("pki_issue", { spec });
}

export async function pkiDeleteCert(id: string): Promise<void> {
  if (!isTauri) throw new Error("证书签发需要 Rust 后端。");
  return invoke<void>("pki_delete_cert", { id });
}

/** 导出 PKCS#12，返回落盘路径。 */
export async function pkiExportPfx(id: string, password: string): Promise<string> {
  if (!isTauri) throw new Error("证书签发需要 Rust 后端。");
  return invoke<string>("pki_export_pfx", { id, password });
}

export async function pkiCertText(id: string): Promise<CertText> {
  if (!isTauri) throw new Error("证书签发需要 Rust 后端。");
  return invoke<CertText>("pki_cert_text", { id });
}

/** 返回目录路径（kind 为 ca / cert）。 */
export async function pkiDirOf(id: string, kind: "ca" | "cert"): Promise<string> {
  if (!isTauri) throw new Error("证书签发需要 Rust 后端。");
  return invoke<string>("pki_dir_of", { id, kind });
}

// ---------------------------------------------------------------- ACME

export async function acmeOverview(): Promise<AcmeOverview> {
  if (!isTauri) throw new Error("ACME 签发需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<AcmeOverview>("acme_overview");
}

/** 申请证书：耗时较长，进度通过 acme-progress 事件推送。 */
export async function acmeIssue(spec: AcmeIssueSpec): Promise<AcmeCertMeta> {
  if (!isTauri) throw new Error("ACME 签发需要 Rust 后端。");
  return invoke<AcmeCertMeta>("acme_issue", { spec });
}

/** 订阅签发进度，返回取消订阅函数。 */
export async function onAcmeProgress(
  handler: (p: AcmeProgress) => void,
): Promise<() => void> {
  if (!isTauri) return () => undefined;
  return listen<AcmeProgress>("acme-progress", (e) => handler(e.payload));
}

export async function acmeCertText(id: string): Promise<AcmeCertText> {
  if (!isTauri) throw new Error("ACME 签发需要 Rust 后端。");
  return invoke<AcmeCertText>("acme_cert_text", { id });
}

export async function acmeDeleteCert(id: string): Promise<void> {
  if (!isTauri) throw new Error("ACME 签发需要 Rust 后端。");
  return invoke<void>("acme_delete_cert", { id });
}

export async function acmeExportPfx(id: string, password: string): Promise<string> {
  if (!isTauri) throw new Error("ACME 签发需要 Rust 后端。");
  return invoke<string>("acme_export_pfx", { id, password });
}

export async function acmeDirOf(id: string): Promise<string> {
  if (!isTauri) throw new Error("ACME 签发需要 Rust 后端。");
  return invoke<string>("acme_dir_of", { id });
}

export async function acmeSetAutoRenew(
  id: string,
  enabled: boolean,
  credentials?: { accessKeyId: string; accessKeySecret: string } | null,
): Promise<AcmeCertMeta> {
  if (!isTauri) throw new Error("ACME 签发需要 Rust 后端。");
  return invoke<AcmeCertMeta>("acme_set_auto_renew", { id, enabled, credentials });
}

export async function acmeRenewalStatus(): Promise<RenewalStatus> {
  if (!isTauri) throw new Error("ACME 签发需要 Rust 后端。");
  return invoke<RenewalStatus>("acme_renewal_status");
}

/** 立即检查一轮：命令返回即代表本轮结束，进度走 acme-renew 事件。 */
export async function acmeCheckRenewals(): Promise<void> {
  if (!isTauri) throw new Error("ACME 签发需要 Rust 后端。");
  return invoke<void>("acme_check_renewals");
}

export async function acmeRenewNow(id: string): Promise<AcmeCertMeta> {
  if (!isTauri) throw new Error("ACME 签发需要 Rust 后端。");
  return invoke<AcmeCertMeta>("acme_renew_now", { id });
}

/** 订阅后台续期进度，返回取消订阅函数。 */
export async function onAcmeRenew(
  handler: (e: RenewEvent) => void,
): Promise<() => void> {
  if (!isTauri) return () => undefined;
  return listen<RenewEvent>("acme-renew", (e) => handler(e.payload));
}

// ---------------------------------------------------------------- 数字签名

export async function codesignOverview(): Promise<CodeSignOverview> {
  if (!isTauri) throw new Error("数字签名需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<CodeSignOverview>("codesign_overview");
}

export async function codesignCreateCa(spec: CodeSignCaSpec): Promise<CodeSignCertMeta> {
  if (!isTauri) throw new Error("数字签名需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<CodeSignCertMeta>("codesign_create_ca", { spec });
}

export async function codesignIssueIdentity(spec: CodeSignIdentitySpec): Promise<CodeSignCertMeta> {
  if (!isTauri) throw new Error("数字签名需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<CodeSignCertMeta>("codesign_issue_identity", { spec });
}

export async function codesignImportPfx(pfxPath: string, password: string): Promise<CodeSignCertMeta> {
  if (!isTauri) throw new Error("数字签名需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<CodeSignCertMeta>("codesign_import_pfx", { pfxPath, password });
}

export async function codesignDeleteCa(id: string): Promise<void> {
  if (!isTauri) throw new Error("数字签名需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<void>("codesign_delete_ca", { id });
}

export async function codesignDeleteIdentity(id: string): Promise<void> {
  if (!isTauri) throw new Error("数字签名需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<void>("codesign_delete_identity", { id });
}

/** 导出根证书 DER，返回落盘路径。 */
export async function codesignExportRoot(caId: string): Promise<string> {
  if (!isTauri) throw new Error("数字签名需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<string>("codesign_export_root", { caId });
}

/** 按指定口令导出签名身份 PFX，返回落盘路径。 */
export async function codesignExportPfx(id: string, password: string): Promise<string> {
  if (!isTauri) throw new Error("数字签名需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<string>("codesign_export_pfx", { id, password });
}

export async function codesignDirOf(kind: "ca" | "identity", id: string): Promise<string> {
  if (!isTauri) throw new Error("数字签名需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<string>("codesign_dir_of", { kind, id });
}

/** 预扫描待签名文件列表（去重后的绝对路径）。 */
export async function codesignCollectFiles(
  paths: string[],
  recursive: boolean,
  extensions: string[],
): Promise<string[]> {
  if (!isTauri) throw new Error("数字签名需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<string[]>("codesign_collect_files", { paths, recursive, extensions });
}

/** 批量签名：逐文件进度通过 codesign-progress 事件推送，全部结束返回汇总。 */
export async function codesignSignBatch(
  identityId: string,
  options: CodeSignSignOptions,
): Promise<CodeSignBatchResult> {
  if (!isTauri) throw new Error("数字签名需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<CodeSignBatchResult>("codesign_sign_batch", { identityId, options });
}

export async function codesignVerifyFiles(paths: string[]): Promise<CodeSignVerifyReport[]> {
  if (!isTauri) throw new Error("数字签名需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<CodeSignVerifyReport[]>("codesign_verify_files", { paths });
}

/** 保存批量签名 manifest；outPath 留空时写入默认 manifests 目录。 */
export async function codesignSaveManifest(
  batch: CodeSignBatchResult,
  outPath?: string,
): Promise<string> {
  if (!isTauri) throw new Error("数字签名需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<string>("codesign_save_manifest", { batch, outPath });
}

/** 订阅批量签名逐文件进度，返回取消订阅函数。 */
export async function onCodeSignProgress(
  cb: (r: CodeSignFileResult) => void,
): Promise<() => void> {
  if (!isTauri) return () => undefined;
  return listen<CodeSignFileResult>("codesign-progress", (e) => cb(e.payload));
}

// ---------------------------------------------------------------- 在线更新

const BROWSER_UPDATE_STATUS: UpdateStatus = {
  phase: "idle",
  currentVersion: __APP_VERSION__,
  version: null,
  notes: null,
  publishedAt: null,
  downloaded: 0,
  total: null,
  lastCheck: null,
  nextCheck: null,
  error: null,
};

/** 浏览器预览下返回固定的未检查状态，卡片仍能展示版本号。 */
export async function updateStatus(): Promise<UpdateStatus> {
  if (!isTauri) return BROWSER_UPDATE_STATUS;
  return invoke<UpdateStatus>("update_status");
}

export async function updateConfigGet(): Promise<UpdateConfig> {
  if (!isTauri) return { autoCheck: false, autoDownload: false };
  return invoke<UpdateConfig>("update_config_get");
}

export async function updateConfigSet(config: UpdateConfig): Promise<UpdateConfig> {
  if (!isTauri) throw new Error("在线更新需要桌面应用，请在 Tauri 窗口中运行。");
  return invoke<UpdateConfig>("update_config_set", { config });
}

/** 手动检查更新；发现新版本且开启自动下载时会继续下载，返回最终状态。 */
export async function checkUpdate(): Promise<UpdateStatus> {
  if (!isTauri) throw new Error("在线更新需要桌面应用，请在 Tauri 窗口中运行。");
  return invoke<UpdateStatus>("update_check");
}

/** 下载并验签当前待更新的安装包。 */
export async function downloadUpdate(): Promise<UpdateStatus> {
  if (!isTauri) throw new Error("在线更新需要桌面应用，请在 Tauri 窗口中运行。");
  return invoke<UpdateStatus>("update_download");
}

/** 安装已下载的更新；Windows 上会启动安装器并退出应用，macOS / Linux 安装后自动重启。 */
export async function installUpdate(): Promise<void> {
  if (!isTauri) throw new Error("在线更新需要桌面应用，请在 Tauri 窗口中运行。");
  return invoke<void>("update_install");
}

/** 订阅更新状态与下载进度，返回取消订阅函数。 */
export async function onUpdateStatus(
  handler: (status: UpdateStatus) => void,
): Promise<() => void> {
  if (!isTauri) return () => undefined;
  return listen<UpdateStatus>("update-status", (e) => handler(e.payload));
}

// ---------------------------------------------------------------- IPv6 子网

export async function subnetCalcV6(ip: string, prefix: number | null): Promise<SubnetV6Result> {
  if (!isTauri) throw new Error("IPv6 子网计算需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<SubnetV6Result>("subnet_calc_v6", { ip, prefix });
}

// ---------------------------------------------------------------- DNS 诊断

export async function dnsRecordTypes(): Promise<string[]> {
  if (!isTauri) return ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA"];
  return invoke<string[]>("dns_record_types");
}

export async function dnsDiagnose(
  target: string,
  recordType: string,
  resolvers: string[] | null,
  timeoutMs = 3000,
): Promise<DnsToolReport> {
  if (!isTauri) throw new Error("DNS 诊断需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<DnsToolReport>("dns_diagnose", { target, recordType, resolvers, timeoutMs });
}

// ---------------------------------------------------------------- Web 暴露面

export async function webExposureCheck(
  target: string,
  timeoutMs = 8000,
): Promise<WebExposureReport> {
  if (!isTauri) throw new Error("Web 暴露面检查需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<WebExposureReport>("web_exposure_check", { target, timeoutMs });
}

// ---------------------------------------------------------------- 基线核查

export async function baselineLoad(framework: string): Promise<BaselineState> {
  if (!isTauri) throw new Error("基线核查需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<BaselineState>("baseline_load", { framework });
}

export async function baselineSave(
  framework: string,
  items: BaselineItem[],
): Promise<BaselineState> {
  if (!isTauri) throw new Error("基线核查需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<BaselineState>("baseline_save", { framework, items });
}

/** 导出 Markdown 核查报告，返回落盘路径。 */
export async function baselineExport(
  framework: string,
  items: BaselineItem[],
): Promise<string> {
  if (!isTauri) throw new Error("基线核查需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<string>("baseline_export", { framework, items });
}

/** 执行本机自动检查（只读本机账号策略、注册表与防护软件状态）。 */
export async function baselineAutoCheck(): Promise<BaselineAutoCheckResult> {
  if (!isTauri) throw new Error("基线核查需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<BaselineAutoCheckResult>("baseline_auto_check");
}

// ---------------------------------------------------------------- 端口扫描复测对比

export async function portScanHistory(): Promise<PortScanHistoryItem[]> {
  if (!isTauri) return [];
  return invoke<PortScanHistoryItem[]>("portscan_history");
}

export async function portScanCompare(
  before: string,
  after: string,
): Promise<PortScanDiff> {
  if (!isTauri) throw new Error("端口扫描对比需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<PortScanDiff>("portscan_compare", { before, after });
}

// ---------------------------------------------------------------- 子域名枚举

export async function subdomainEnum(domain: string, timeoutMs = 8000): Promise<SubdomainReport> {
  if (!isTauri) throw new Error("子域名枚举需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<SubdomainReport>("subdomain_enum", { domain, timeoutMs });
}

// ---------------------------------------------------------------- 本机系统状态

export async function hostSystemStatus(): Promise<HostSystemStatus> {
  if (!isTauri) throw new Error("本机系统状态需要 Rust 后端，请在 Tauri 窗口中运行。");
  return invoke<HostSystemStatus>("host_system_status");
}

// ---------------------------------------------------------------- 本机连接

const BROWSER_CONNECTIONS: LocalConnectionsView = {
  collectedAt: "浏览器预览示例数据",
  supported: true,
  warnings: [],
  connections: [
    {
      protocol: "tcp",
      localAddr: "0.0.0.0",
      localPort: 445,
      remoteAddr: "0.0.0.0",
      remotePort: 0,
      state: "LISTEN",
      pid: 4,
      processName: "System",
      processPath: "C:////Windows////System32////drivers////srv2.sys",
      user: "SYSTEM",
      serviceName: "SMB 文件共享",
      serviceDesc: "SMB 用于 Windows 文件与打印共享，直接暴露在不可信网络时容易成为口令爆破与横向移动入口。",
    },
    {
      protocol: "tcp",
      localAddr: "127.0.0.1",
      localPort: 54321,
      remoteAddr: "93.184.216.34",
      remotePort: 443,
      state: "ESTABLISHED",
      pid: 8812,
      processName: "chrome.exe",
      processPath: "C:////Program Files////Google////Chrome////Application////chrome.exe",
      user: "Bob",
      serviceName: "HTTPS 加密网页服务",
      serviceDesc: "HTTPS 通过 TLS 提供加密的网页访问。",
    },
    {
      protocol: "udp",
      localAddr: "0.0.0.0",
      localPort: 5353,
      remoteAddr: null,
      remotePort: null,
      state: "UDP",
      pid: 2104,
      processName: "svchost.exe",
      processPath: "C:////Windows////System32////svchost.exe",
      user: "SYSTEM",
      serviceName: "",
      serviceDesc: "",
    },
  ],
};

export async function localConnections(): Promise<LocalConnectionsView> {
  if (!isTauri) return BROWSER_CONNECTIONS;
  return invoke<LocalConnectionsView>("local_connections");
}
