/**
 * 与 Rust 侧 serde 契约一一对应。
 * 修改任何一侧都必须同步这里；后续可用 ts-rs 自动导出，避免手工漂移。
 */

export type PlatformKind = "windows" | "macOs" | "linux";
export type CapabilityLevel = "full" | "partial" | "unavailable";

export interface ModuleNote {
  module: string;
  reason: string;
}

export interface CapabilitySet {
  platform: PlatformKind;
  networkProbe: CapabilityLevel;
  subnet: CapabilityLevel;
  ipScan: CapabilityLevel;
  macScan: CapabilityLevel;
  portScan: CapabilityLevel;
  dhcp: CapabilityLevel;
  switchConsole: CapabilityLevel;
  database: CapabilityLevel;
  packetCapture: CapabilityLevel;
  arpMonitor: CapabilityLevel;
  securityBaseline: CapabilityLevel;
  domain: CapabilityLevel;
  codeSigning: CapabilityLevel;
  sslCert: CapabilityLevel;
  aiAssistant: CapabilityLevel;
  notes: ModuleNote[];
}

export interface ModuleInfo {
  key: string;
  label: string;
  /** 侧栏图标语义名，未知值前端回退默认图标 */
  icon: string;
}

export interface AppInfo {
  version: string;
  platform: PlatformKind;
  platformDisplay: string;
  hostname: string;
  osSummary: string;
  elevated: boolean;
  capabilities: CapabilitySet;
  modules: ModuleInfo[];
}

export interface AboutInfo {
  name: string;
  nameEn: string;
  version: string;
  platformDisplay: string;
  hostname: string;
  osSummary: string;
  elevated: boolean;
  author: string;
  email: string;
  qq: string;
  qqGroup: string;
  website: string;
  repository: string;
  community: string;
  copyright: string;
  license: string;
  /** 数据根目录（报告 / 证书库 / Agent 配置的父目录）。 */
  dataRoot: string;
  /** 落点说明：开发态（仓库根）/ 便携模式（程序目录）/ 用户数据目录。 */
  dataMode: string;
  /** 本次启动从旧版本位置迁移过来的子目录名。 */
  dataMigrated: string[];
  /** 迁移来源目录，未迁移时为空串。 */
  dataMigratedFrom: string;
}

// ---------------------------------------------------------------- 网络诊断

export type OverallStatus = "ok" | "degraded" | "failed";
export type PortFailureClass = "ok" | "timeout" | "refused" | "unreachable" | "error" | "unknown";
export type Grade = "excellent" | "normal" | "poor" | "congested" | "unknown";

export interface DegradationEvent {
  code: string;
  message: string;
  detail: string;
}

export interface DnsAnswer {
  family: string;
  addresses: string[];
  elapsedMs: number;
  error: string | null;
}

export interface PingSample {
  seq: number;
  rttMs: number | null;
  ttl: number | null;
}

export interface PingStats {
  target: string;
  attempted: number;
  received: number;
  lost: number;
  rttsMs: number[];
  minMs: number | null;
  maxMs: number | null;
  avgMs: number | null;
  samples: PingSample[];
  rawStdout: string;
}

export interface PortSample {
  success: boolean;
  rttMs: number | null;
  failure: PortFailureClass;
  detail: string;
}

export interface PortProbeResult {
  port: number;
  samples: PortSample[];
  failureClass: PortFailureClass;
  successCount: number;
  successRate: number;
}

export interface NetworkQualityAssessment {
  grade: Grade;
  lossPct: number | null;
  avgLatencyMs: number | null;
  jitterMs: number | null;
  throughputNote: string;
  metricLines: string[];
}

export interface GuiSummary {
  headline: string;
  overall: OverallStatus;
  grade: Grade;
  bullets: string[];
  actions: string[];
}

export interface TaskMeta {
  taskId: string;
  startedAt: string;
  finishedAt: string | null;
  appVersion: string;
  hostname: string;
  osSummary: string;
  reportDir: string;
}

export interface HistoryCompare {
  previousFinishedAt: string;
  previousGrade: Grade;
  currentGrade: Grade;
  lossDelta: number | null;
  latencyDeltaMs: number | null;
  jitterDeltaMs: number | null;
  summary: string;
}

export interface DiagnosisOutcome {
  report: DiagnosticReport;
  reportPath: string;
  compare: HistoryCompare | null;
}

export interface DiagnosticReport {  meta: TaskMeta;
  input: Record<string, unknown>;
  dns: DnsAnswer | null;
  ping: PingStats | null;
  ports: PortProbeResult[];
  traceroute: unknown | null;
  mtu: unknown | null;
  httpTls: unknown | null;
  bandwidth: unknown | null;
  iperfUdp: unknown | null;
  quality: NetworkQualityAssessment | null;
  degradations: DegradationEvent[];
  overall: OverallStatus;
  summary: GuiSummary | null;
}

export interface SubnetCalcResult {
  inputInterface: string;
  networkCidr: string;
  networkAddress: string;
  broadcastAddress: string;
  netmask: string;
  wildcardMask: string;
  prefixLen: number;
  totalAddresses: number;
  usableHosts: number;
  firstHost: string;
  lastHost: string;
  scopeNote: string;
  hostRoleNote: string;
}

// ---------------------------------------------------------------- IP 扫描

export type ScanScopeKind = "cidr" | "range" | "single";
export type ProbeMethod = "icmp" | "tcp" | "none";

export interface IpScanHost {
  ip: string;
  alive: boolean;
  method: ProbeMethod;
  rttMs: number | null;
  lossPercent: number;
  openPort: number | null;
}

export interface IpScanParams {
  count: number;
  timeoutMs: number;
  concurrency: number;
  tcpFallbackPorts: number[];
}

export interface IpScanReport {
  input: string;
  scopeDesc: string;
  startedAt: string;
  durationMs: number;
  total: number;
  aliveCount: number;
  hosts: IpScanHost[];
  cancelled: boolean;
  params: IpScanParams;
  warnings: string[];
}

export interface IpScanProgress {
  done: number;
  total: number;
  alive: number;
  current: string;
}

export interface IpScanRequest {
  input: string;
  count: number;
  timeoutMs: number;
  concurrency: number;
  tcpPorts: number[];
}

// ---------------------------------------------------------------- 端口扫描

export type ScanDepth = "discover" | "service" | "deep";
export type ScanMode = "standard" | "custom";
export type PortScopeKind = "top1000" | "full" | "custom";
export type RiskLevel = "info" | "low" | "medium" | "high" | "critical";

export interface PortScanAgreementStatus {
  /** 当前协议版本 */
  version: string;
  /** 是否已同意当前版本（旧版本同意记录不算） */
  accepted: boolean;
  acceptedVersion: string;
  acceptedAt: string;
  hostname: string;
  username: string;
}

export interface CustomToolCommand {
  tool: string;
  command: string;
}

export interface CustomScanRequest {
  commands: CustomToolCommand[];
  timeoutSecs: number;
  agreementVersion: string;
}

export interface ToolStatus {
  key: string;
  name: string;
  available: boolean;
  path: string;
  version: string;
  requiredFor: string;
  hint: string;
  /** 官方下载 / 发布页地址 */
  downloadUrl: string;
  /** 下载安装与路径配置指引 */
  installGuide: string;
}

export interface ScanScriptOutput {
  id: string;
  output: string;
}

export interface FscanServiceInfo {
  service: string;
  product: string;
  os: string;
  banner: string;
  plugin: string;
}

export interface PortEntry {
  port: number;
  protocol: string;
  state: string;
  service: string;
  product: string;
  version: string;
  extraInfo: string;
  cpe: string[];
  scripts: ScanScriptOutput[];
  fscan: FscanServiceInfo | null;
  serviceName: string;
  description: string;
  risk: RiskLevel;
  riskReason: string;
  advice: string;
  source: string;
  notes: string[];
}

export interface HostResult {
  address: string;
  hostname: string;
  osGuess: string;
  ports: PortEntry[];
}

export interface ScanFinding {
  level: RiskLevel;
  source: string;
  kind: string;
  title: string;
  target: string;
  port: number | null;
  detail: string;
  advice: string;
}

export interface StageRecord {
  key: string;
  title: string;
  tool: string;
  command: string;
  /** ok / skipped / warning / failed */
  status: string;
  durationMs: number;
  summary: string;
  outputFile: string;
  outputExcerpt: string;
}

export interface PortScanParams {
  target: string;
  targetDisplay: string;
  depth: ScanDepth;
  portScope: PortScopeKind;
  customPorts: string;
  portSpecDesc: string;
  batchSize: number;
  timeoutMs: number;
  fscanPoc: boolean;
  authorized: boolean;
  agreementVersion: string;
  agreementAcceptedAt: string;
  mode: ScanMode;
  customCommands: CustomToolCommand[];
  customTimeoutSecs: number;
}

export interface PortScanSummary {
  headline: string;
  hostCount: number;
  openPortCount: number;
  serviceCount: number;
  highRiskCount: number;
  findingCount: number;
  overallRisk: RiskLevel;
  bullets: string[];
}

export interface PortScanReport {
  taskId: string;
  target: string;
  startedAt: string;
  durationMs: number;
  params: PortScanParams;
  tools: ToolStatus[];
  stages: StageRecord[];
  hosts: HostResult[];
  findings: ScanFinding[];
  summary: PortScanSummary;
  warnings: string[];
}

export interface PortScanOutcome {
  report: PortScanReport;
  reportPath: string;
  reportDir: string;
}

export interface PortScanProgress {
  stage: string;
  message: string;
}

export interface PortScanRequest {
  target: string;
  depth: ScanDepth;
  portScope: PortScopeKind;
  customPorts: string;
  batchSize: number;
  timeoutMs: number;
  fscanPoc: boolean;
  authorized: boolean;
  agreementVersion: string;
}

// ---------------------------------------------------------------- MAC 扫描

export type ArpState = "reachable" | "stale" | "permanent" | "incomplete" | "other";

export interface ArpEntry {
  ip: string;
  mac: string;
  /** OUI 厂商；未命中为空串 */
  vendor: string;
  /** 接口友好名 */
  interface: string;
  state: ArpState;
  /** 本地管理地址（手机随机化 MAC 的典型特征） */
  randomized: boolean;
  /** 主动探测结果；null 表示本次未探测 */
  alive: boolean | null;
}

export interface MacScanReport {
  collectedAt: string;
  rawCount: number;
  entries: ArpEntry[];
  probed: number;
  probedAlive: number;
  warnings: string[];
}

export interface MacScanProgress {
  message: string;
  done: number;
  total: number;
}

export interface MacScanRequest {
  probeInput: string | null;
  concurrency: number;
  timeoutMs: number;
}

/** 本机一个 IPv4 接口。 */
export interface NetInterface {
  name: string;
  description: string;
  ip: string;
  /** 前缀长度（掩码中 1 的个数） */
  prefixLen: number;
  mac: string | null;
  isUp: boolean;
  isLoopback: boolean;
  hasGateway: boolean;
  /** 该接口的 IPv4 默认网关（通常 0–1 条） */
  gateways: string[];
  /** 该接口的 IPv4 DNS 服务器 */
  dnsServers: string[];
}

/** 本机网络概况：用于自动填入扫描范围，替代硬编码网段。 */
export interface LocalNetworkInfo {
  /** 推断出的建议扫描范围，如 `192.168.60.0/24`；无可用接口时为 null */
  scope: string | null;
  gateway: string | null;
  interfaces: NetInterface[];
}

/** 命中的代理环境变量条目。 */
export interface ProxyEnvEntry {
  name: string;
  value: string;
}

/** 系统级代理配置摘要。 */
export interface SystemProxy {
  available: boolean;
  enabled: boolean;
  server: string;
  bypass: string;
  pacUrl: string;
  autoDetect: boolean;
  source: string;
  note: string;
}

export interface ProxySummary {
  env: ProxyEnvEntry[];
  system: SystemProxy;
}

/** 本机网络配置快照（主机名、接口、网关、DNS、代理）。 */
export interface HostNetworkInfo {
  hostname: string;
  generatedAt: string;
  defaultGateway: string | null;
  interfaces: NetInterface[];
  proxy: ProxySummary;
  notes: string[];
}

/** 公网 IPv4 单个查询源的结果。 */
export interface PublicIpSource {
  name: string;
  url: string;
  ip: string | null;
  location: string;
  error: string;
  elapsedMs: number;
}

/** 证书有效期状态 */
export type CertStatus = "valid" | "expiringSoon" | "expired" | "notYetValid";

export interface CertInfo {
  subject: string;
  issuer: string;
  commonName: string | null;
  serial: string;
  notBefore: string;
  notAfter: string;
  status: CertStatus;
  /** 距到期天数，已过期为负 */
  daysRemaining: number;
  sans: string[];
  signatureAlgorithm: string;
  keyAlgorithm: string;
  keyBits: number | null;
  isCa: boolean;
  selfSigned: boolean;
  sha256Fingerprint: string;
  /** 是否为服务器证书（链上第一张） */
  isLeaf: boolean;
}

export interface SslCheckReport {
  host: string;
  port: number;
  checkedAt: string;
  remoteIp: string;
  tlsVersion: string;
  cipherSuite: string;
  chain: CertInfo[];
  hostnameMatched: boolean;
  /** 系统根证书校验是否通过 */
  trusted: boolean;
  trustError: string | null;
  durationMs: number;
  warnings: string[];
}



/** 路径追踪单跳 */
export interface TraceHop {
  ttl: number;
  /** 全超时为 null */
  addr: string | null;
  rttMs: number | null;
  reached: boolean;
  note: string | null;
}

export interface TraceReport {
  target: string;
  resolvedIp: string;
  hops: TraceHop[];
  /** 是否到达目标（否则被跳数限制或提前收尾） */
  completed: boolean;
  cancelled: boolean;
  durationMs: number;
  warnings: string[];
}

export interface TraceProgress {
  hop: TraceHop;
  done: number;
  total: number;
}

export interface MtuProbe {
  /** 本次探测的 MTU 候选值 */
  mtu: number;
  passed: boolean;
  /** 路由器回报的下一跳 MTU */
  nextHopMtu: number | null;
  rttMs: number | null;
  /** ok / too-big / too-big-local / unreachable / timeout / send-error */
  outcome: string;
}

export interface MtuReport {
  target: string;
  resolvedIp: string;
  pathMtu: number;
  probes: MtuProbe[];
  /** 有探测超时，结论可能受丢包影响 */
  uncertain: boolean;
  durationMs: number;
  warnings: string[];
  /** 一句话结论（后端生成） */
  summary: string;
}

// ---------------------------------------------------------------- 私有 CA

export type KeyAlgorithm = "ecdsaP256" | "ed25519";
export type CertUsage = "server" | "client" | "both";

export interface CaSpec {
  commonName: string;
  organization?: string | null;
  organizationalUnit?: string | null;
  /** 联系邮箱，写入 DN 的 emailAddress */
  email?: string | null;
  country?: string | null;
  state?: string | null;
  locality?: string | null;
  validityDays?: number | null;
  keyAlgorithm?: KeyAlgorithm;
}

export interface CaMeta {
  id: string;
  commonName: string;
  /** 完整 DN，取自证书本身 */
  subject: string;
  serial: string;
  fingerprint: string;
  keyAlgorithm: string;
  createdAt: string;
  notBefore: string;
  notAfter: string;
  daysRemaining: number;
  /** 该 CA 已签发证书数 */
  issuedCount: number;
}

export interface CertSpec {
  caId: string;
  commonName: string;
  sans: string[];
  validityDays?: number | null;
  keyAlgorithm?: KeyAlgorithm;
  usage?: CertUsage;
}

export interface CertMeta {
  id: string;
  caId: string;
  commonName: string;
  sans: string[];
  serial: string;
  fingerprint: string;
  keyAlgorithm: string;
  usage: string;
  createdAt: string;
  notBefore: string;
  notAfter: string;
  daysRemaining: number;
}

export interface PkiOverview {
  cas: CaMeta[];
  certs: CertMeta[];
  /** 私钥以明文 PEM 存放的根目录 */
  rootDir: string;
}

export interface CertText {
  certPem: string;
  chainPem: string;
  dir: string;
}

// ---------------------------------------------------------------- ACME

export type DnsProviderKind = "aliyun" | "tencent";

export interface DnsCredentials {
  accessKeyId: string;
  accessKeySecret: string;
}

export interface AcmeIssueSpec {
  domains: string[];
  provider: DnsProviderKind;
  credentials: DnsCredentials;
  staging: boolean;
  directoryUrl?: string | null;
  dnsWaitSecs?: number | null;
  /** 启用自动续期：凭据存入系统凭据管理器 */
  enableAutoRenew: boolean;
}

export interface AcmeCertMeta {
  id: string;
  primaryDomain: string;
  domains: string[];
  directory: string;
  /** 测试环境签出的证书不受信任 */
  staging: boolean;
  provider: string;
  serial: string;
  fingerprint: string;
  createdAt: string;
  notBefore: string;
  notAfter: string;
  daysRemaining: number;
  autoRenew: boolean;
  providerKey: string;
  renewCount: number;
  lastAttemptAt: string | null;
  lastError: string | null;
  renewedAt: string | null;
}

export interface AcmeOverview {
  certs: AcmeCertMeta[];
  /** 证书与私钥的存放目录（明文私钥） */
  rootDir: string;
}

export interface AcmeCertText {
  certPem: string;
  keyPem: string;
  chainPem: string;
  dir: string;
}

export interface AcmeProgress {
  /** account / order / dns / verify / challenge / finalize / save / cleanup / done */
  stage: string;
  message: string;
}


export interface RenewDue {
  id: string;
  domain: string;
  daysRemaining: number;
  lastError: string | null;
}

export interface RenewalStatus {
  /** 正在执行续期 */
  checking: boolean;
  lastCheck: string | null;
  nextCheck: string | null;
  /** 凭据存放后端（系统凭据管理器 / 本地文件） */
  vaultBackend: string;
  /** 到期前多少天开始续期 */
  leadDays: number;
  due: RenewDue[];
}

export interface RenewEvent {
  id: string;
  domain: string;
  /** start / account / dns / challenge / save / done / error / idle */
  stage: string;
  message: string;
  ok: boolean | null;
}

// ---------------------------------------------------------------- 数字签名

export interface CodeSignCertMeta {
  id: string;
  /** ca 或 identity */
  kind: string;
  /** 签名身份所属 CA（导入的身份可能为空） */
  caId?: string | null;
  commonName: string;
  subject: string;
  issuer: string;
  serial: string;
  /** SHA-256 指纹，冒号分隔大写十六进制 */
  fingerprint: string;
  keyAlgorithm: string;
  /** generated / imported */
  source: string;
  isCa: boolean;
  createdAt: string;
  notBefore: string;
  notAfter: string;
  daysRemaining: number;
}

export interface CodeSignOverview {
  cas: CodeSignCertMeta[];
  identities: CodeSignCertMeta[];
  /** 证书库根目录（私钥为加密 PKCS#12） */
  rootDir: string;
  /** 保护口令的存放后端（系统凭据管理器） */
  secretBackend: string;
  /** 内置默认时间戳服务地址 */
  defaultTsa: string[];
}

export interface CodeSignCaSpec {
  commonName: string;
  organization?: string | null;
  organizationalUnit?: string | null;
  country?: string | null;
  state?: string | null;
  locality?: string | null;
  validityDays?: number | null;
  keyBits?: number | null;
}

export interface CodeSignIdentitySpec {
  caId?: string | null;
  commonName: string;
  organization?: string | null;
  organizationalUnit?: string | null;
  country?: string | null;
  validityDays?: number | null;
  keyBits?: number | null;
}

export type CodeSignOutputMode = "inPlace" | "backup" | "outDir";

export interface CodeSignSignOptions {
  paths: string[];
  recursive?: boolean;
  extensions?: string[];
  tsaUrls?: string[];
  allowNoTimestamp?: boolean;
  skipThirdParty?: boolean;
  outputMode?: CodeSignOutputMode;
  outDir?: string | null;
  concurrency?: number | null;
}

export interface CodeSignFileResult {
  path: string;
  fileName: string;
  status: "signed" | "skipped" | "failed";
  message: string;
  sizeBefore: number;
  sizeAfter: number;
  sha256Before: string;
  sha256After: string;
  signerSubject: string;
  signerFingerprint: string;
  timestampTime?: string | null;
  tsaSubject?: string | null;
  timestamped: boolean;
  hadPreviousSignature: boolean;
}

export interface CodeSignBatchResult {
  total: number;
  signed: number;
  skipped: number;
  failed: number;
  startedAt: string;
  finishedAt: string;
  results: CodeSignFileResult[];
}

export interface CodeSignTimestampInfo {
  present: boolean;
  /** rfc3161 或 pkcs9 */
  kind: string;
  genTime?: string | null;
  tsaSubject?: string | null;
  messageImprintMatches: boolean;
}

export interface CodeSignVerifyReport {
  path: string;
  fileName: string;
  status: "valid" | "untrusted" | "invalid" | "unsigned";
  message: string;
  peDigestOk: boolean;
  signatureOk: boolean;
  digestAlgorithm: string;
  signerSubject: string;
  signerIssuer: string;
  signerFingerprint: string;
  serial: string;
  notBefore?: string | null;
  notAfter?: string | null;
  timestamp?: CodeSignTimestampInfo | null;
  /** Windows 上 WinVerifyTrust 的原始返回值 */
  windowsTrustCode?: number | null;
  /** 是否已通过系统信任校验 */
  systemTrusted: boolean;
}

// ---------------------------------------------------------------- 在线更新

export type UpdatePhase =
  | "idle"
  | "checking"
  | "upToDate"
  | "available"
  | "downloading"
  | "ready"
  | "installing"
  | "error";

export interface UpdateStatus {
  phase: UpdatePhase;
  currentVersion: string;
  /** 远端最新版本，仅在发现更新或下载 / 安装阶段有值 */
  version: string | null;
  notes: string | null;
  publishedAt: string | null;
  downloaded: number;
  /** 服务端未返回 Content-Length 时为空 */
  total: number | null;
  lastCheck: string | null;
  nextCheck: string | null;
  error: string | null;
}

export interface UpdateConfig {
  autoCheck: boolean;
  autoDownload: boolean;
}

// ---------------------------------------------------------------- IPv6 子网

export interface SubnetV6Result {
  inputInterface: string;
  networkCidr: string;
  networkAddress: string;
  lastAddress: string;
  prefixLen: number;
  totalAddresses: string;
  usableHosts: string;
  scopeNote: string;
  hostRoleNote: string;
}

// ---------------------------------------------------------------- DNS 诊断

export interface DnsRecord {
  recordType: string;
  value: string;
  ttl: number;
}

export interface DnsResolverResult {
  resolver: string;
  label: string;
  ok: boolean;
  rcode: string;
  answers: DnsRecord[];
  elapsedMs: number;
  dnssecAd: boolean;
  error?: string | null;
}

export interface DnsEmailAuth {
  kind: string;
  present: boolean;
  record?: string | null;
  policy?: string | null;
  note: string;
}

export interface DnsToolReport {
  target: string;
  recordType: string;
  results: DnsResolverResult[];
  spf: DnsEmailAuth;
  dmarc: DnsEmailAuth;
  warnings: string[];
}

// ---------------------------------------------------------------- Web 暴露面

export interface WebHeaderItem {
  name: string;
  value: string;
}

export interface WebHeaderCheck {
  name: string;
  present: boolean;
  ok: boolean;
  value?: string | null;
  note: string;
  severity: string;
}

export interface WebCookieCheck {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite?: string | null;
  note: string;
}

export interface WebTechItem {
  name: string;
  evidence: string;
}

export interface WebPathProbe {
  path: string;
  status?: number | null;
  size: number;
  interesting: boolean;
  note: string;
}

export interface WebRedirectHop {
  url: string;
  status: number;
  location?: string | null;
}

export interface WebFinding {
  severity: string;
  title: string;
  detail: string;
  advice: string;
}

export interface WebTlsSummary {
  tlsVersion: string;
  cipherSuite: string;
  trusted: boolean;
  hostnameMatched: boolean;
  subject?: string | null;
  issuer?: string | null;
  daysRemaining?: number | null;
  warnings: string[];
}

export interface WebExposureReport {
  target: string;
  baseUrl: string;
  finalUrl: string;
  status: number;
  elapsedMs: number;
  title?: string | null;
  server?: string | null;
  poweredBy?: string | null;
  redirects: WebRedirectHop[];
  headers: WebHeaderItem[];
  securityHeaders: WebHeaderCheck[];
  cookies: WebCookieCheck[];
  tech: WebTechItem[];
  paths: WebPathProbe[];
  tls?: WebTlsSummary | null;
  findings: WebFinding[];
  warnings: string[];
}

// ---------------------------------------------------------------- 基线核查

export type BaselineStatus = "unchecked" | "pass" | "fail" | "na";

export interface BaselineItem {
  id: string;
  framework: string;
  category: string;
  title: string;
  requirement: string;
  checkMethod: string;
  status: BaselineStatus;
  note: string;
  /** 本机自动检查结论：pass / fail / unchecked，空串表示未参与自动检查 */
  autoResult?: BaselineStatus | "";
  autoEvidence?: string;
  autoCheckedAt?: string;
}

export interface BaselineAutoFinding {
  id: string;
  verdict: "pass" | "fail" | "unchecked";
  evidence: string;
}

export interface BaselineAutoCheckResult {
  checkedAt: string;
  supported: boolean;
  reason: string;
  elevated: boolean;
  findings: BaselineAutoFinding[];
}

export interface BaselineSummary {
  total: number;
  pass: number;
  fail: number;
  na: number;
  unchecked: number;
}

export interface BaselineState {
  framework: string;
  items: BaselineItem[];
  summary: BaselineSummary;
  hostname: string;
  osSummary: string;
  elevated: boolean;
  savedAt?: string | null;
}

// ---------------------------------------------------------------- 端口扫描复测对比

export interface PortScanHistoryItem {
  taskId: string;
  target: string;
  startedAt: string;
  hostCount: number;
  openPortCount: number;
  findingCount: number;
  headline: string;
}

export interface PortDiff {
  address: string;
  port: number;
  protocol: string;
  beforeService: string;
  afterService: string;
  change: string;
}

export interface PortScanDiff {
  beforeTaskId: string;
  afterTaskId: string;
  beforeTarget: string;
  afterTarget: string;
  beforeStartedAt: string;
  afterStartedAt: string;
  added: PortDiff[];
  removed: PortDiff[];
  changed: PortDiff[];
  unchanged: number;
  hostsAdded: string[];
  hostsRemoved: string[];
  summary: string;
}

// ---------------------------------------------------------------- 子域名枚举

export interface SubdomainEntry {
  host: string;
  sources: string[];
  addresses: string[];
  note: string;
}

export interface SubdomainReport {
  domain: string;
  entries: SubdomainEntry[];
  crtError?: string | null;
  dnsProbed: number;
  warnings: string[];
}

// ---------------------------------------------------------------- 本机系统状态

export interface DiskStatus {
  name: string;
  mount: string;
  totalBytes: number;
  availableBytes: number;
}

export interface HostSystemStatus {
  hostname: string;
  os: string;
  cpuCount: number;
  cpuUsagePercent: number;
  totalMemory: number;
  usedMemory: number;
  totalSwap: number;
  usedSwap: number;
  uptimeSecs: number;
  processCount: number;
  disks: DiskStatus[];
  warnings: string[];
}

// ---------------------------------------------------------------- 本机连接

export interface LocalConnection {
  protocol: string;
  localAddr: string;
  localPort: number;
  remoteAddr?: string | null;
  remotePort?: number | null;
  state: string;
  pid?: number | null;
  processName: string;
  processPath: string;
  user: string;
  processStartTime?: number | null;
  processMemory?: number | null;
  serviceName: string;
  serviceDesc: string;
}

export interface LocalConnectionsView {
  collectedAt: string;
  supported: boolean;
  warnings: string[];
  connections: LocalConnection[];
}
