import { useEffect, useRef, useState } from "react";
import { openUrl, revealItemInDir } from "@tauri-apps/plugin-opener";
import {
  cancelPortScan,
  isTauri,
  onPortScanProgress,
  portScanAcceptAgreement,
  portScanAgreement,
  portScanRevokeAgreement,
  portScanSetToolPath,
  portScanTools,
  startCustomPortScan,
  startPortScan,
} from "../lib/api";
import { PORTSCAN_AGREEMENT_VERSION } from "../lib/portscanAgreement";
import { AgreementModal } from "./PortScanAgreement";
import PortScanCompare from "./PortScanCompare";
import type {
  PortEntry,
  PortScanAgreementStatus,
  PortScanOutcome,
  PortScanProgress,
  PortScopeKind,
  RiskLevel,
  ScanDepth,
  ScanMode,
  ToolStatus,
} from "../lib/types";
import { t, tf } from "../lib/i18n";

const RISK_LABEL: Record<RiskLevel, string> = {
  info: "信息",
  low: "低风险",
  medium: "中风险",
  high: "高风险",
  critical: "严重风险",
};

const RISK_TONE: Record<RiskLevel, string> = {
  info: "muted",
  low: "info",
  medium: "warn",
  high: "bad",
  critical: "bad",
};

const DEPTH_LABEL: Record<ScanDepth, string> = {
  discover: "端口发现",
  service: "服务识别",
  deep: "深度验证",
};

const DEPTH_DESC: Record<ScanDepth, string> = {
  discover:
    "仅用 RustScan 发现开放端口，速度快但不识别服务与版本，报告中的服务说明按端口号对照内置知识库给出。",
  service:
    "RustScan 发现端口后调用 Nmap（-sV -sC）识别服务、版本并运行默认安全脚本，报告会给出每个端口的用途、风险分析与加固建议。",
  deep: "在服务识别基础上追加 fscan 服务插件与 POC 验证（禁用爆破），属于主动探测，仅在同意《端口扫描用户授权协议》后可用。",
};

const SCOPE_LABEL: Record<PortScopeKind, string> = {
  top1000: "常用端口",
  full: "全端口",
  custom: "自定义",
};

const SCOPE_NOTE: Record<PortScopeKind, string> = {
  top1000: "RustScan 内置 Top 1000 端口",
  full: "1–65535 全端口，耗时取决于网络与批量",
  custom: "逗号分隔端口或区间，如 80,443,8000-8100",
};

const STAGE_LABEL: Record<string, string> = {
  ok: "成功",
  skipped: "已跳过",
  warning: "有告警",
  failed: "失败",
};

const STAGE_TONE: Record<string, string> = {
  ok: "ok",
  skipped: "muted",
  warning: "warn",
  failed: "bad",
};

const STAGE_ID_LABEL: Record<string, string> = {
  tools: "检测工具",
  rustscan: "端口发现",
  nmap: "服务识别",
  fscan: "深度验证",
  report: "生成报告",
};

const TOOL_KEYS = ["rustscan", "nmap", "fscan"] as const;

const CUSTOM_EXAMPLES: Record<string, string> = {
  rustscan: "rustscan -a 192.168.1.10 --top -g --no-banner --scripts none -b 1200 -t 2000",
  nmap: "nmap -Pn -sV -p 80,443,445 192.168.1.10",
  fscan: "fscan -h 192.168.1.10 -p 80,443,445 -nobr -nopoc -np -nocolor -nopg",
};

function customToolLabel(key: string, name?: string) {
  if (name) return name;
  if (key === "rustscan") return "RustScan";
  if (key === "nmap") return "Nmap";
  return key;
}

function requiredTools(depth: ScanDepth): string[] {
  if (depth === "discover") return ["rustscan"];
  if (depth === "service") return ["rustscan", "nmap"];
  return ["rustscan", "nmap", "fscan"];
}

function headlineTone(level: RiskLevel): "ok" | "warn" | "bad" {
  if (level === "high" || level === "critical") return "bad";
  if (level === "medium") return "warn";
  return "ok";
}

export default function PortScan() {
  const [tools, setTools] = useState<ToolStatus[] | null>(null);
  const [toolError, setToolError] = useState("");
  const [cfgOpen, setCfgOpen] = useState(false);
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [savingTools, setSavingTools] = useState(false);

  const [target, setTarget] = useState("");
  const [depth, setDepth] = useState<ScanDepth>("service");
  const [portScope, setPortScope] = useState<PortScopeKind>("top1000");
  const [customPorts, setCustomPorts] = useState("");
  const [batchSize, setBatchSize] = useState(1200);
  const [timeoutMs, setTimeoutMs] = useState(2000);
  const [fscanPoc, setFscanPoc] = useState(true);

  const [mode, setMode] = useState<ScanMode>("standard");
  const [customPicked, setCustomPicked] = useState<Record<string, boolean>>({
    rustscan: true,
    nmap: false,
    fscan: false,
  });
  const [customCmds, setCustomCmds] = useState<Record<string, string>>({
    rustscan: "",
    nmap: "",
    fscan: "",
  });
  const [customTimeout, setCustomTimeout] = useState(900);

  const [agreement, setAgreement] = useState<PortScanAgreementStatus | null>(null);
  const [agreementModal, setAgreementModal] = useState<"blocking" | "review" | null>(null);
  const [agreementBusy, setAgreementBusy] = useState(false);
  const [agreementError, setAgreementError] = useState("");

  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<PortScanProgress | null>(null);
  const [outcome, setOutcome] = useState<PortScanOutcome | null>(null);
  const [error, setError] = useState("");

  const unlistenRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    let cancelled = false;
    void onPortScanProgress((p) => setProgress(p)).then((fn) => {
      if (cancelled) fn();
      else unlistenRef.current = fn;
    });
    void refreshTools();
    void refreshAgreement(true);
    return () => {
      cancelled = true;
      unlistenRef.current?.();
    };
    // 仅在挂载时检测一次工具
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function refreshTools() {
    setToolError("");
    try {
      const list = await portScanTools();
      setTools(list);
      setDrafts(Object.fromEntries(list.map((x) => [x.key, x.path])));
    } catch (e) {
      setToolError(e instanceof Error ? e.message : String(e));
      setTools([]);
    }
  }

  async function refreshAgreement(openIfNeeded = false) {
    setAgreementError("");
    try {
      const st = await portScanAgreement();
      setAgreement(st);
      if (openIfNeeded && !st.accepted) setAgreementModal("blocking");
    } catch (e) {
      setAgreementError(e instanceof Error ? e.message : String(e));
    }
  }

  async function acceptAgreement() {
    setAgreementBusy(true);
    setAgreementError("");
    try {
      const st = await portScanAcceptAgreement(PORTSCAN_AGREEMENT_VERSION);
      setAgreement(st);
      if (st.accepted) {
        setAgreementModal(null);
      } else {
        setAgreementError(t("授权协议版本已更新，请重新阅读并同意最新版本。"));
      }
    } catch (e) {
      setAgreementError(e instanceof Error ? e.message : String(e));
    } finally {
      setAgreementBusy(false);
    }
  }

  async function revokeAgreement() {
    if (
      !window.confirm(
        t("撤回同意后必须重新阅读并同意《端口扫描用户授权协议》才能继续扫描，确认撤回？"),
      )
    ) {
      return;
    }
    setAgreementBusy(true);
    setAgreementError("");
    try {
      const st = await portScanRevokeAgreement();
      setAgreement(st);
      setAgreementModal("blocking");
    } catch (e) {
      setAgreementError(e instanceof Error ? e.message : String(e));
    } finally {
      setAgreementBusy(false);
    }
  }

  async function saveTools() {
    setSavingTools(true);
    setToolError("");
    try {
      let latest: ToolStatus[] = tools ?? [];
      for (const key of TOOL_KEYS) {
        latest = await portScanSetToolPath(key, drafts[key] ?? "");
      }
      setTools(latest);
      setDrafts(Object.fromEntries(latest.map((x) => [x.key, x.path])));
      setCfgOpen(false);
    } catch (e) {
      setToolError(e instanceof Error ? e.message : String(e));
    } finally {
      setSavingTools(false);
    }
  }

  const agreementAccepted =
    agreement?.accepted === true && agreement.version === PORTSCAN_AGREEMENT_VERSION;

  const toolAvailable = (key: string) => !!tools?.some((x) => x.key === key && x.available);
  const depthMissing = (d: ScanDepth) => requiredTools(d).filter((k) => !toolAvailable(k));
  const missing = tools === null ? [] : depthMissing(depth);
  const toolName = (key: string) => tools?.find((x) => x.key === key)?.name ?? key;
  const toolsReady = tools !== null;
  const customPickedKeys = TOOL_KEYS.filter((k) => customPicked[k]);
  const customMissing = toolsReady
    ? customPickedKeys.filter((k) => !toolAvailable(k))
    : [];
  const customHasBlank = customPickedKeys.some((k) => !(customCmds[k] ?? "").trim());
  const standardCanStart = toolsReady && missing.length === 0 && !running;
  const customCanStart =
    toolsReady &&
    customPickedKeys.length > 0 &&
    customMissing.length === 0 &&
    !customHasBlank &&
    !running;
  const canStart = mode === "standard" ? standardCanStart : customCanStart;

  async function start() {
    setError("");
    setOutcome(null);
    setProgress(null);
    if (!agreementAccepted) {
      setAgreementModal("blocking");
      return;
    }
    if (mode === "custom") {
      if (customPickedKeys.length === 0) {
        setError(t("请至少勾选一个工具并填写命令。"));
        return;
      }
      if (customMissing.length > 0) {
        setError(
          tf(
            "所选工具缺少可执行文件：{0}，请先下载安装或配置路径。",
            customMissing.map(toolName).join("、"),
          ),
        );
        return;
      }
      const blank = customPickedKeys.find((k) => !(customCmds[k] ?? "").trim());
      if (blank) {
        setError(tf("已勾选 {0}，请填写对应的命令或取消勾选。", toolName(blank)));
        return;
      }
      setRunning(true);
      try {
        const r = await startCustomPortScan({
          commands: customPickedKeys.map((k) => ({
            tool: k,
            command: (customCmds[k] ?? "").trim(),
          })),
          timeoutSecs: customTimeout,
          agreementVersion: PORTSCAN_AGREEMENT_VERSION,
        });
        setOutcome(r);
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        setRunning(false);
        setProgress(null);
      }
      return;
    }
    if (!target.trim()) {
      setError(t("请填写扫描目标。"));
      return;
    }
    if (portScope === "custom" && !customPorts.trim()) {
      setError(t("请填写自定义端口。"));
      return;
    }
    setRunning(true);
    try {
      const r = await startPortScan({
        target: target.trim(),
        depth,
        portScope,
        customPorts: portScope === "custom" ? customPorts.trim() : "",
        batchSize,
        timeoutMs,
        fscanPoc: depth === "deep" ? fscanPoc : false,
        authorized: agreementAccepted,
        agreementVersion: PORTSCAN_AGREEMENT_VERSION,
      });
      setOutcome(r);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
      setProgress(null);
    }
  }

  async function stop() {
    try {
      await cancelPortScan();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function reveal(path: string) {
    try {
      await revealItemInDir(path);
    } catch {
      await navigator.clipboard.writeText(path).catch(() => undefined);
      setError(t("无法定位文件，路径已复制到剪贴板。"));
    }
  }

  async function openExternal(url: string) {
    if (!url) return;
    try {
      if (isTauri) {
        await openUrl(url);
      } else {
        const w = window.open(url, "_blank", "noopener,noreferrer");
        if (!w) throw new Error("popup blocked");
      }
    } catch {
      await navigator.clipboard.writeText(url).catch(() => undefined);
      // 提示放在「外部工具」卡片内，避免点击位置与提示位置相距过远
      setToolError(t("无法打开下载链接，地址已复制到剪贴板。"));
    }
  }

  const requestStart = () => {
    if (!agreementAccepted) {
      setAgreementModal("blocking");
      return;
    }
    void start();
  };

  return (
    <div className="stack">
      <section className="card">
        <div className="card-head ps-head">
          <span className="card-title">{t("扫描目标与维度")}</span>
          <span className="card-hint">
            {t("RustScan 端口发现 → Nmap 服务识别 → fscan 深度验证，结果融合为带详细说明的报告")}
          </span>
        </div>

        <div className="ps-mode-bar">
          <div className="segmented" role="tablist" aria-label={t("扫描模式")}>
            <button
              type="button"
              className={mode === "standard" ? "on" : ""}
              onClick={() => {
                setMode("standard");
                setError("");
              }}
              disabled={running}
            >
              {t("标准扫描")}
            </button>
            <button
              type="button"
              className={mode === "custom" ? "on" : ""}
              onClick={() => {
                setMode("custom");
                setError("");
              }}
              disabled={running}
            >
              {t("进阶：自定义命令")}
            </button>
          </div>
          <span className="ps-dim-note">
            {mode === "standard"
              ? t("按目标、端口范围与扫描深度由应用组装外部工具命令，并融合生成详细报告")
              : t("自由勾选 1–3 个工具并填写各自的命令，应用按 RustScan → Nmap → fscan 顺序执行并汇总报告")}
          </span>
        </div>

        <div className="form-row">
          {mode === "standard" ? (
            <div className="field" style={{ flex: "1 1 320px" }}>
              <label htmlFor="ps-target">{t("扫描目标")}</label>
              <input
                id="ps-target"
                className="input mono"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && canStart && requestStart()}
                placeholder={t("192.168.1.10、192.168.1.0/24、192.168.1.10-20 或域名")}
                disabled={running}
              />
            </div>
          ) : (
            <div className="field" style={{ flex: "1 1 320px" }}>
              <span className="ps-dim-note">
                {t("自定义命令模式不单独填写目标与端口，请在下方每个工具的命令中包含目标与端口参数。")}
              </span>
            </div>
          )}
          {running ? (
            <button className="btn" onClick={() => void stop()} type="button">
              {t("取消扫描")}
            </button>
          ) : (
            <button
              className="btn primary"
              onClick={requestStart}
              disabled={!canStart}
              title={!agreementAccepted ? t("请先阅读并同意《端口扫描用户授权协议》") : undefined}
              type="button"
            >
              {t("开始扫描")}
            </button>
          )}
        </div>

        {mode === "standard" ? (
          <div className="ps-dimensions">
          <div className="ps-dim">
            <span className="ps-dim-label">{t("端口范围")}</span>
            <div className="segmented">
              {(["top1000", "full", "custom"] as PortScopeKind[]).map((s) => (
                <button
                  key={s}
                  type="button"
                  className={portScope === s ? "on" : ""}
                  onClick={() => setPortScope(s)}
                  disabled={running}
                >
                  {t(SCOPE_LABEL[s])}
                </button>
              ))}
            </div>
            <span className="ps-dim-note">{t(SCOPE_NOTE[portScope])}</span>
          </div>

          {portScope === "custom" && (
            <div className="ps-dim">
              <span className="ps-dim-label">{t("自定义端口")}</span>
              <input
                className="input mono"
                style={{ flex: "1 1 280px", maxWidth: 420 }}
                value={customPorts}
                onChange={(e) => setCustomPorts(e.target.value)}
                placeholder={t("80,443,8000-8100")}
                disabled={running}
                aria-label={t("自定义端口")}
              />
            </div>
          )}

          <div className="ps-dim">
            <span className="ps-dim-label">{t("扫描深度")}</span>
            <div className="segmented">
              {(["discover", "service", "deep"] as ScanDepth[]).map((d) => {
                const need = toolsReady ? depthMissing(d) : [];
                const unavailable = toolsReady && need.length > 0;
                return (
                  <button
                    key={d}
                    type="button"
                    className={depth === d ? "on" : ""}
                    onClick={() => setDepth(d)}
                    disabled={running || unavailable}
                    title={
                      unavailable
                        ? tf("缺少工具：{0}", need.map(toolName).join("、"))
                        : t(DEPTH_LABEL[d])
                    }
                  >
                    {t(DEPTH_LABEL[d])}
                  </button>
                );
              })}
            </div>
          </div>
          <div className="ps-depth-desc">{t(DEPTH_DESC[depth])}</div>

          <div className="ps-dim">
            <span className="ps-dim-label">{t("高级参数")}</span>
            <label className="ps-inline" htmlFor="ps-batch">
              {t("批量大小")}
              <input
                id="ps-batch"
                className="input mono"
                style={{ width: 84 }}
                value={batchSize}
                onChange={(e) => setBatchSize(Number(e.target.value) || 1200)}
                disabled={running}
              />
            </label>
            <label className="ps-inline" htmlFor="ps-timeout">
              {t("端口超时(ms)")}
              <input
                id="ps-timeout"
                className="input mono"
                style={{ width: 84 }}
                value={timeoutMs}
                onChange={(e) => setTimeoutMs(Number(e.target.value) || 2000)}
                disabled={running}
              />
            </label>
            <span className="ps-dim-note">{t("仅作用于 RustScan：批量越大越快，也越容易被限速或触发防护")}</span>
          </div>

          {depth === "deep" && (
            <div className="ps-deep-opts">
              <label className="check">
                <input
                  type="checkbox"
                  checked={fscanPoc}
                  onChange={(e) => setFscanPoc(e.target.checked)}
                  disabled={running}
                />
                <span>{t("启用 fscan POC 漏洞验证（会主动探测漏洞；关闭则仅运行服务插件，附加 -nopoc）")}</span>
              </label>
            </div>
          )}

          </div>
        ) : (
          <div className="ps-dimensions ps-custom">
            <div className="ps-note">
              {t("勾选要执行的工具（可多选），并为每个工具填写命令；命令首词为工具名时会自动剥离，其余参数直接传给该工具，不经过 shell，管道、重定向与 && 不会被解释。")}
            </div>
            {TOOL_KEYS.map((key) => {
              const st = tools?.find((x) => x.key === key);
              const available = !!st?.available;
              const picked = !!customPicked[key];
              const label = customToolLabel(key, st?.name);
              return (
                <div className={`ps-custom-tool${picked ? " picked" : ""}`} key={key}>
                  <div className="ps-custom-tool-head">
                    <label className="check ps-custom-pick">
                      <input
                        type="checkbox"
                        checked={picked}
                        disabled={running || !available}
                        onChange={(e) =>
                          setCustomPicked((d) => ({ ...d, [key]: e.target.checked }))
                        }
                      />
                      <span>
                        <b>{label}</b>
                        <span
                          className={`tag ${available ? "ok" : "bad"}`}
                          style={{ marginLeft: 8 }}
                        >
                          {available ? t("可用") : t("未找到")}
                        </span>
                        {st?.requiredFor && (
                          <span className="ps-custom-role">{t(st.requiredFor)}</span>
                        )}
                      </span>
                    </label>
                    {picked && (
                      <button
                        className="btn ps-example-btn"
                        type="button"
                        onClick={() =>
                          setCustomCmds((d) => ({ ...d, [key]: CUSTOM_EXAMPLES[key] ?? "" }))
                        }
                        disabled={running}
                      >
                        {t("填入示例")}
                      </button>
                    )}
                  </div>
                  {picked && (
                    <textarea
                      className="input mono ps-custom-cmd"
                      rows={2}
                      spellCheck={false}
                      value={customCmds[key] ?? ""}
                      onChange={(e) =>
                        setCustomCmds((d) => ({
                          ...d,
                          [key]: e.target.value.replace(/[\r\n]+/g, " "),
                        }))
                      }
                      placeholder={CUSTOM_EXAMPLES[key] ?? ""}
                      disabled={running}
                      aria-label={tf("{0} 自定义命令", label)}
                    />
                  )}
                  {!available && (
                    <div className="ps-dim-note">
                      {t("未找到可执行文件时无法勾选，请先在下方「外部工具」中下载安装或配置路径。")}
                    </div>
                  )}
                </div>
              );
            })}
            <div className="ps-dim">
              <span className="ps-dim-label">{t("单工具超时")}</span>
              <label className="ps-inline" htmlFor="ps-custom-timeout">
                <input
                  id="ps-custom-timeout"
                  className="input mono"
                  style={{ width: 96 }}
                  value={customTimeout}
                  onChange={(e) => setCustomTimeout(Number(e.target.value) || 900)}
                  disabled={running}
                />
                {t("秒")}
              </label>
              <span className="ps-dim-note">
                {t("每种工具单次执行的最长时间（10–7200 秒），超时会被强制结束并在报告中告警，可随时点击取消扫描")}
              </span>
            </div>
            <div className="ps-note">
              {t("为保证报告可结构化解析，应用会自动补充输出参数：RustScan 缺少时补 -g --no-banner，Nmap 追加 -oX 输出 XML，fscan 追加 -f json -o 输出 JSON，实际执行命令会完整写入报告与 raw/commands.txt；命令中的同名输出参数以追加的为准。")}
            </div>
          </div>
        )}

          {!agreement ? (
            <div className="ps-agreement-bar locked">
              <span className="ps-agreement-meta">{t("正在读取授权协议状态…")}</span>
            </div>
          ) : agreementAccepted ? (
            <div className="ps-agreement-bar ok">
              <div className="ps-agreement-status">
                <span className="tag ok">{tf("已同意授权协议 v{0}", agreement.version)}</span>
                <span className="ps-agreement-meta">
                  {[
                    tf("同意时间 {0}", agreement.acceptedAt || "—"),
                    agreement.hostname,
                    agreement.username,
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                </span>
              </div>
              <div className="ps-agreement-actions">
                <button
                  className="btn"
                  type="button"
                  onClick={() => setAgreementModal("review")}
                  disabled={running}
                >
                  {t("查看协议")}
                </button>
                <button
                  className="btn"
                  type="button"
                  onClick={() => void revokeAgreement()}
                  disabled={running || agreementBusy}
                >
                  {t("撤回同意")}
                </button>
              </div>
            </div>
          ) : (
            <div className="ps-agreement-bar locked">
              <div className="ps-agreement-status">
                <span className="tag warn">{t("尚未同意授权协议")}</span>
                <span className="ps-agreement-meta">
                  {t("执行端口扫描前必须阅读并同意《端口扫描用户授权协议》，未同意时无法开始扫描。")}
                </span>
              </div>
              <div className="ps-agreement-actions">
                <button
                  className="btn primary"
                  type="button"
                  onClick={() => setAgreementModal("blocking")}
                >
                  {t("阅读并同意协议")}
                </button>
              </div>
            </div>
          )}

          {agreementError && (
            <div className="alert error" style={{ marginTop: 8 }}>
              {agreementError}
            </div>
          )}

          <div className="ps-note">
            {t("仅对已获授权的目标执行扫描；深度验证会运行 fscan 服务插件与 POC 探测，可能留下访问日志或对脆弱服务产生副作用，请选择合适的时间窗口。")}
          </div>

        {running && (
          <div className="scan-progress">
            <div className="scan-bar">
              <div className="scan-bar-fill indeterminate" />
            </div>
            <div className="scan-progress-line">
              <span className="spin" />
              <span>{progress?.message ?? t("准备中…")}</span>
              {progress?.stage && (
                <>
                  <span className="scan-progress-sep" />
                  <span className="mono">
                    {t(STAGE_ID_LABEL[progress.stage] ?? progress.stage)}
                  </span>
                </>
              )}
            </div>
          </div>
        )}

        {error && (
          <div className="alert error" style={{ marginTop: 14 }}>
            {error}
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-head ps-head">
          <span className="card-title">{t("外部工具")}</span>
          <span className="card-hint">
            {t("缺失的工具可点击下方官方链接下载，安装后在「配置路径」中填写路径")}
          </span>
          <div style={{ marginLeft: "auto", display: "flex", gap: 8 }}>
            <button className="btn" onClick={() => void refreshTools()} disabled={running} type="button">
              {t("重新检测")}
            </button>
            <button className="btn" onClick={() => setCfgOpen((v) => !v)} disabled={running} type="button">
              {cfgOpen ? t("收起配置") : t("配置路径")}
            </button>
          </div>
        </div>

        {toolError && <div className="alert error">{toolError}</div>}

        {!tools ? (
          <div className="empty">{t("正在检测外部工具…")}</div>
        ) : (
          <div className="ps-tools">
            {tools.map((tool) => (
              <div className="ps-tool" key={tool.key}>
                <span className={`ps-dot${tool.available ? " on" : ""}`} />
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="ps-tool-name">
                    <b>{tool.name}</b>
                    {tool.available && tool.version && (
                      <span className="mono ps-tool-ver">{tool.version}</span>
                    )}
                    <span className={`tag ${tool.available ? "ok" : "bad"}`}>
                      {tool.available ? t("可用") : t("未找到")}
                    </span>
                  </div>
                  <div className="ps-tool-meta mono">
                    {tool.available ? tool.path : tool.hint || t("未找到可执行文件")}
                  </div>
                  <div className="ps-tool-meta">{t(tool.requiredFor)}</div>
                  {!tool.available && tool.installGuide && (
                    <div className="ps-tool-guide">{t(tool.installGuide)}</div>
                  )}
                  {tool.downloadUrl && (
                    <div className="ps-tool-download">
                      <button
                        className="ps-link-btn"
                        type="button"
                        onClick={() => void openExternal(tool.downloadUrl)}
                        title={tool.downloadUrl}
                      >
                        {tf("下载 {0}（官方发布页）↗", tool.name)}
                      </button>
                      <span className="ps-tool-url mono">{tool.downloadUrl}</span>
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}

        {mode === "standard" && toolsReady && missing.length > 0 && (
          <div className="alert warn" style={{ marginTop: 12 }}>
            {tf(
              "当前扫描深度缺少工具：{0}。请配置路径或切换扫描深度。",
              missing.map(toolName).join("、"),
            )}
          </div>
        )}

        {mode === "custom" && toolsReady && customMissing.length > 0 && (
          <div className="alert warn" style={{ marginTop: 12 }}>
            {tf(
              "所选工具缺少可执行文件：{0}，请先下载安装或配置路径。",
              customMissing.map(toolName).join("、"),
            )}
          </div>
        )}

        {cfgOpen && (
          <div className="ps-tool-config">
            {TOOL_KEYS.map((key) => (
              <div className="ps-tool-field" key={key}>
                <label htmlFor={`ps-tool-${key}`}>{toolName(key)}</label>
                <input
                  id={`ps-tool-${key}`}
                  className="input mono"
                  value={drafts[key] ?? ""}
                  onChange={(e) => setDrafts((d) => ({ ...d, [key]: e.target.value }))}
                  placeholder={t("留空自动探测；也可填写可执行文件绝对路径")}
                  disabled={savingTools}
                />
              </div>
            ))}
            <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
              <button
                className="btn primary"
                onClick={() => void saveTools()}
                disabled={savingTools}
                type="button"
              >
                {savingTools ? t("保存中…") : t("保存工具路径")}
              </button>
              <span className="ps-dim-note">
                {t("保存后立即重新检测；留空恢复自动探测（环境变量 / ThirdParty / PATH / 常见安装路径）。")}
              </span>
            </div>
          </div>
        )}
      </section>

      {outcome && <ReportView outcome={outcome} reveal={(p) => void reveal(p)} />}

      <PortScanCompare refreshKey={outcome?.report.taskId} />

      {agreement && agreementModal && (
        <AgreementModal
          status={agreement}
          reviewOnly={agreementModal === "review"}
          busy={agreementBusy}
          error={agreementError}
          onAccept={() => void acceptAgreement()}
          onDecline={() => {
            setAgreementModal(null);
            setAgreementError("");
          }}
        />
      )}
    </div>
  );
}

function ReportView({
  outcome,
  reveal,
}: {
  outcome: PortScanOutcome;
  reveal: (path: string) => void;
}) {
  const { report } = outcome;
  const s = report.summary;
  const isCustom = report.params.mode === "custom";
  const stageLabel = (status: string) => STAGE_LABEL[status] ?? status;
  const stageTone = (status: string) => STAGE_TONE[status] ?? "muted";

  return (
    <>
      {report.warnings.length > 0 && (
        <div className="alert warn">
          {report.warnings.map((w, i) => (
            <div key={i}>{w}</div>
          ))}
        </div>
      )}

      <section className="card">
        <div className="card-head ps-head">
          <span className="card-title">{t("扫描结论")}</span>
          <span className="card-hint">
            {report.startedAt} · {(report.durationMs / 1000).toFixed(1)} s · {report.params.targetDisplay}
          </span>
        </div>
        <div className="ps-headline-row">
          <span className={`headline ${headlineTone(s.overallRisk)}`} style={{ marginBottom: 0 }}>
            {s.headline}
          </span>
          <span className={`tag ${RISK_TONE[s.overallRisk]}`}>
            {tf("整体风险：{0}", t(RISK_LABEL[s.overallRisk]))}
          </span>
        </div>
        <div className="result-grid compact" style={{ marginTop: 12 }}>
          <Cell k={t("目标主机")} v={String(s.hostCount)} />
          <Cell k={t("开放端口")} v={String(s.openPortCount)} />
          <Cell k={t("识别服务")} v={String(s.serviceCount)} />
          <Cell k={t("高风险端口")} v={String(s.highRiskCount)} />
          <Cell k={t("风险发现")} v={String(s.findingCount)} />
        </div>
        {s.bullets.length > 0 && (
          <ul className="bullets" style={{ marginTop: 12 }}>
            {s.bullets.map((b, i) => (
              <li key={i}>{b}</li>
            ))}
          </ul>
        )}
      </section>

      <section className="card">
        <div className="card-head ps-head">
          <span className="card-title">{t("风险发现与验证结果")}</span>
          <span className="card-hint">{tf("共 {0} 条，按风险等级排序", report.findings.length)}</span>
        </div>
        {report.findings.length === 0 ? (
          <div className="empty">
            {isCustom
              ? t("未产生结构化风险发现条目；请结合端口清单与原始输出核对，风险等级不代表绝对安全。")
              : t("未产生结构化风险发现条目；请结合端口清单与业务用途核对，风险等级不代表绝对安全。")}
          </div>
        ) : (
          <div>
            {report.findings.map((f, i) => (
              <div className="ps-finding" key={i}>
                <div className="ps-finding-head">
                  <span className={`tag ${RISK_TONE[f.level]}`}>{t(RISK_LABEL[f.level])}</span>
                  <span className="ps-finding-title">{f.title}</span>
                  <span className="muted-cell mono">
                    {f.target}
                    {f.port !== null ? `:${f.port}` : ""}
                  </span>
                  <span className="tag muted">{f.source === "fscan" ? "fscan" : t("规则判定")}</span>
                </div>
                {f.detail && (
                  <div className="ps-finding-body">
                    <b>{t("详情：")}</b>
                    {f.detail}
                  </div>
                )}
                {f.advice && (
                  <div className="ps-finding-body">
                    <b>{t("建议：")}</b>
                    {f.advice}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-head ps-head">
          <span className="card-title">{t("主机与端口详情")}</span>
          <span className="card-hint">{tf("共 {0} 台有开放端口的主机", report.hosts.length)}</span>
        </div>
        {report.hosts.length === 0 ? (
          <div className="empty">
            {isCustom
              ? t("自定义命令的输出中未解析到开放端口。可能是命令未包含目标或端口、输出格式无法解析、执行失败或目标未开放所测端口，请结合原始输出复核。")
              : t("未发现开放端口。可能是端口未监听、目标不可达或被防火墙拦截，建议核对目标与端口范围后复测。")}
          </div>
        ) : (
          report.hosts.map((host) => (
            <div className="ps-host" key={host.address}>
              <div className="ps-host-head">
                <span className="ps-host-addr">{host.address}</span>
                {host.hostname && <span className="tag muted">{host.hostname}</span>}
                {host.osGuess && <span className="tag info">{host.osGuess}</span>}
                <span className="muted-cell">{tf("{0} 个开放端口", host.ports.length)}</span>
              </div>
              {host.ports.map((p) => (
                <PortItem key={`${host.address}:${p.port}:${p.protocol}`} p={p} />
              ))}
            </div>
          ))
        )}
      </section>

      <section className="card">
        <div className="card-head ps-head">
          <span className="card-title">{t("扫描方法与执行记录")}</span>
          <span className="card-hint">
            {isCustom
              ? t("进阶模式实际执行命令与输出留痕；完整说明与原始输出清单见 report.md")
              : t("工具链执行留痕；完整方法说明、风险等级定义与原始输出清单见 report.md")}
          </span>
        </div>
        <div className="ps-kv" style={{ marginBottom: 12 }}>
          {isCustom ? (
            <>
              <span className="k">{t("扫描模式")}</span>
              <span>{t("进阶：自定义命令")}</span>
              <span className="k">{t("单工具超时")}</span>
              <span>
                {tf("{0} 秒", report.params.customTimeoutSecs > 0 ? report.params.customTimeoutSecs : 900)}
              </span>
              <span className="k">{t("授权协议")}</span>
              <span>
                {report.params.agreementVersion
                  ? tf(
                      "已同意《端口扫描用户授权协议》v{0}（同意时间 {1}）",
                      report.params.agreementVersion,
                      report.params.agreementAcceptedAt || "—",
                    )
                  : t("未记录（历史版本报告）")}
              </span>
            </>
          ) : (
            <>
              <span className="k">{t("扫描深度")}</span>
              <span>
                {t(DEPTH_LABEL[report.params.depth])}（{report.params.targetDisplay}）
              </span>
              <span className="k">{t("端口范围")}</span>
              <span>{report.params.portSpecDesc}</span>
              <span className="k">{t("授权协议")}</span>
              <span>
                {report.params.agreementVersion
                  ? tf(
                      "已同意《端口扫描用户授权协议》v{0}（同意时间 {1}）",
                      report.params.agreementVersion,
                      report.params.agreementAcceptedAt || "—",
                    )
                  : t("未记录（历史版本报告）")}
              </span>
              <span className="k">{t("fscan POC")}</span>
              <span>
                {report.params.depth !== "deep"
                  ? t("未执行深度验证")
                  : report.params.fscanPoc
                    ? t("已启用（-nobr 禁用爆破）")
                    : t("已禁用（附加 -nopoc）")}
              </span>
            </>
          )}
        </div>
        {isCustom && report.params.customCommands.length > 0 && (
          <div className="ps-custom-submitted">
            <div className="cell-k" style={{ marginBottom: 6 }}>
              {t("用户填写的命令")}
            </div>
            {report.params.customCommands.map((c, i) => (
              <div className="ps-custom-submitted-row" key={i}>
                <span className="tag muted">{customToolLabel(c.tool)}</span>
                <code className="mono">{c.command}</code>
              </div>
            ))}
          </div>
        )}
        {report.stages.map((st, i) => (
          <div className="ps-stage" key={`${st.key}-${i}`}>
            <div className="ps-stage-head">
              <b className="ps-stage-title">{st.title}</b>
              <span className={`tag ${stageTone(st.status)}`}>{t(stageLabel(st.status))}</span>
              <span className="muted-cell">{(st.durationMs / 1000).toFixed(1)} s</span>
              {st.outputFile && <span className="muted-cell mono">{st.outputFile}</span>}
            </div>
            {st.summary && <div className="ps-stage-summary">{st.summary}</div>}
            {st.command && <div className="ps-stage-cmd">{st.command}</div>}
            {st.outputExcerpt && (
              <details className="ps-stage-detail">
                <summary>{t("查看关键输出")}</summary>
                <pre className="pre" style={{ marginTop: 8 }}>
                  {st.outputExcerpt}
                </pre>
              </details>
            )}
          </div>
        ))}
        <div className="report-bar" style={{ marginTop: 14 }}>
          <div style={{ minWidth: 0 }}>
            <div className="cell-k">{t("详细报告已生成")}</div>
            <div className="kv-v mono" style={{ marginTop: 4, overflowWrap: "anywhere" }}>
              {outcome.reportPath}
            </div>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            <button className="btn" type="button" onClick={() => reveal(outcome.reportPath)}>
              {t("打开报告目录")}
            </button>
          </div>
        </div>
      </section>
    </>
  );
}

function PortItem({ p }: { p: PortEntry }) {
  const [open, setOpen] = useState(p.risk === "critical" || p.risk === "high");
  const identParts: string[] = [];
  if (p.service) identParts.push(`${t("服务")} ${p.service}`);
  if (p.product) identParts.push(`${t("产品")} ${p.product}`);
  if (p.version) identParts.push(`${t("版本")} ${p.version}`);
  if (p.extraInfo) identParts.push(p.extraInfo);
  const fscanParts: string[] = [];
  if (p.fscan) {
    if (p.fscan.service) fscanParts.push(`${t("服务")} ${p.fscan.service}`);
    if (p.fscan.product) fscanParts.push(`${t("产品")} ${p.fscan.product}`);
    if (p.fscan.os) fscanParts.push(`${t("系统")} ${p.fscan.os}`);
    if (p.fscan.plugin) fscanParts.push(`${t("插件")} ${p.fscan.plugin}`);
    if (p.fscan.banner) fscanParts.push(`Banner ${p.fscan.banner}`);
  }

  return (
    <details
      className="ps-port"
      open={open}
      onToggle={(e) => setOpen(e.currentTarget.open)}
    >
      <summary>
        <span className="ps-port-id">
          {p.port}/{p.protocol}
        </span>
        <span className="ps-port-svc">
          <b>{p.serviceName || p.service || t("未知服务")}</b>
          {p.product && (
            <span>
              {" "}
              · {p.product}
              {p.version ? ` ${p.version}` : ""}
            </span>
          )}
        </span>
        <span className={`tag ${RISK_TONE[p.risk]}`}>{t(RISK_LABEL[p.risk])}</span>
        <span className="ps-port-reason">{p.riskReason}</span>
      </summary>
      <div className="ps-port-body">
        <div className="ps-kv">
          <span className="k">{t("识别结果")}</span>
          <span>
            {identParts.length > 0 ? identParts.join("；") : t("未执行服务识别（仅端口发现）")}
            {p.cpe && p.cpe.length > 0 ? `；CPE ${p.cpe.join("、")}` : ""}
          </span>
          <span className="k">{t("服务说明")}</span>
          <span>{p.description}</span>
          <span className="k">{t("风险分析")}</span>
          <span>{p.riskReason}</span>
          <span className="k">{t("加固建议")}</span>
          <span>{p.advice}</span>
          {p.fscan && (
            <>
              <span className="k">fscan</span>
              <span>{fscanParts.join("；") || "—"}</span>
            </>
          )}
          {p.notes && p.notes.length > 0 && (
            <>
              <span className="k">{t("补充说明")}</span>
              <span>{p.notes.join("；")}</span>
            </>
          )}
        </div>
        {p.scripts && p.scripts.length > 0 && (
          <div>
            <div className="cell-k" style={{ marginBottom: 6 }}>
              {t("Nmap 脚本输出")}
            </div>
            {p.scripts.map((sc, i) => (
              <div key={i} style={{ marginTop: i ? 8 : 0 }}>
                <div className="cell-k mono">{sc.id}</div>
                <pre className="pre" style={{ marginTop: 4, maxHeight: 220 }}>
                  {sc.output || "—"}
                </pre>
              </div>
            ))}
          </div>
        )}
      </div>
    </details>
  );
}

function Cell({ k, v }: { k: string; v: string }) {
  return (
    <div className="cell">
      <span className="cell-k">{k}</span>
      <span className="cell-v">{v}</span>
    </div>
  );
}
