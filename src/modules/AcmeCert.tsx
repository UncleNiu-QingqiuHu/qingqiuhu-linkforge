import { useCallback, useEffect, useRef, useState } from "react";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import { t, tf } from "../lib/i18n";
import {
  acmeCertText,
  acmeCheckRenewals,
  acmeDeleteCert,
  acmeDirOf,
  acmeExportPfx,
  acmeIssue,
  acmeOverview,
  acmeRenewalStatus,
  acmeRenewNow,
  acmeSetAutoRenew,
  onAcmeProgress,
  onAcmeRenew,
} from "../lib/api";
import type {
  AcmeCertMeta,
  AcmeCertText,
  AcmeOverview,
  AcmeProgress,
  DnsProviderKind,
  RenewEvent,
  RenewalStatus,
} from "../lib/types";

const PROVIDER_LABEL: Record<DnsProviderKind, string> = {
  aliyun: "阿里云 DNS",
  tencent: "腾讯云 DNSPod",
};

/** 进度阶段的中文名，用于日志前缀。 */
const STAGE_LABEL: Record<string, string> = {
  account: "账户",
  order: "下单",
  dns: "DNS",
  verify: "传播",
  challenge: "校验",
  finalize: "签发",
  save: "保存",
  cleanup: "清理",
  start: "续期",
  done: "完成",
  error: "失败",
  idle: "检查",
};

function fmtDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString("zh-CN");
}

function fmtTime(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString("zh-CN");
}

function daysTone(days: number): string {
  if (days < 0) return "bad";
  if (days < 15) return "warn";
  return "ok";
}

export default function AcmeCert() {
  const [overview, setOverview] = useState<AcmeOverview | null>(null);
  const [status, setStatus] = useState<RenewalStatus | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  // ---- 申请表单 ----
  const [domainsText, setDomainsText] = useState("");
  const [provider, setProvider] = useState<DnsProviderKind>("aliyun");
  const [ak, setAk] = useState("");
  const [sk, setSk] = useState("");
  const [staging, setStaging] = useState(false);
  const [waitSecs, setWaitSecs] = useState(20);
  const [autoRenew, setAutoRenew] = useState(true);

  const [running, setRunning] = useState(false);
  const [logs, setLogs] = useState<AcmeProgress[]>([]);
  const [renewLogs, setRenewLogs] = useState<RenewEvent[]>([]);

  // ---- 详情与导出 ----
  const [detail, setDetail] = useState<AcmeCertText | null>(null);
  const [detailId, setDetailId] = useState("");
  const [pfxFor, setPfxFor] = useState("");
  const [pfxPass, setPfxPass] = useState("");
  const [pfxPath, setPfxPath] = useState("");

  // ---- 为已有证书开启自动续期时的凭据输入 ----
  const [autoFor, setAutoFor] = useState("");
  const [autoAk, setAutoAk] = useState("");
  const [autoSk, setAutoSk] = useState("");

  const unlistenRef = useRef<(() => void) | null>(null);
  const unlistenRenewRef = useRef<(() => void) | null>(null);

  const refresh = useCallback(async () => {
    try {
      setOverview(await acmeOverview());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      setStatus(await acmeRenewalStatus());
    } catch {
      // 状态查询失败不该打断主流程（例如窗口刚启动、后端尚未就绪）
    }
  }, []);

  useEffect(() => {
    void refresh();
    void refreshStatus();
  }, [refresh, refreshStatus]);

  // 后台每 6 小时检查一次，这里定期刷新状态牌，避免「上次/下次检查」长期显示旧值
  useEffect(() => {
    const timer = setInterval(() => void refreshStatus(), 30_000);
    return () => clearInterval(timer);
  }, [refreshStatus]);

  useEffect(() => {
    let cancelled = false;
    void onAcmeProgress((p) => {
      setLogs((cur) => [...cur, p].slice(-40));
    }).then((fn) => {
      if (cancelled) fn();
      else unlistenRef.current = fn;
    });
    void onAcmeRenew((e) => {
      setRenewLogs((cur) => [...cur, e].slice(-40));
      // 后台续期完成或失败后刷新列表，用户不用手动点刷新
      if (e.stage === "done" || e.stage === "error") {
        void refresh();
        void refreshStatus();
      }
    }).then((fn) => {
      if (cancelled) fn();
      else unlistenRenewRef.current = fn;
    });
    return () => {
      cancelled = true;
      unlistenRef.current?.();
      unlistenRenewRef.current?.();
      unlistenRef.current = null;
      unlistenRenewRef.current = null;
    };
  }, [refresh, refreshStatus]);



  async function run<T>(fn: () => Promise<T>, okMsg?: string): Promise<T | null> {
    setError("");
    setNotice("");
    try {
      const r = await fn();
      if (okMsg) setNotice(okMsg);
      return r;
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return null;
    }
  }

  function parseDomains(input: string): string[] {
    return input
      .split(/[\s,，;；]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  async function issue() {
    const domains = parseDomains(domainsText);
    if (domains.length === 0) {
      setError(t("请填写至少一个域名。"));
      return;
    }
    if (!ak.trim() || !sk.trim()) {
      setError(t("请填写 AccessKey ID 与 Secret。"));
      return;
    }

    setRunning(true);
    setLogs([]);
    setError("");
    setNotice("");
    setDetail(null);
    setDetailId("");

    try {
      const meta = await acmeIssue({
        domains,
        provider,
        credentials: { accessKeyId: ak.trim(), accessKeySecret: sk.trim() },
        staging,
        dnsWaitSecs: waitSecs,
        enableAutoRenew: autoRenew,
      });
      setNotice(
        tf("证书已签发：{0}，有效期至 {1}。", meta.primaryDomain, fmtDate(meta.notAfter)) +
          (meta.staging ? t("（测试环境证书不被浏览器信任，仅用于验证流程）") : "") +
          (meta.autoRenew ? t(" 已开启自动续期。") : ""),
      );
      // 申请成功后不再保留密钥输入，减少旁观者看到的机会
      setSk("");
      await refresh();
      await refreshStatus();
      await openDetail(meta.id);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  }

  async function openDetail(id: string) {
    const text = await run(() => acmeCertText(id));
    if (text) {
      setDetail(text);
      setDetailId(id);
      setPfxFor("");
      setPfxPath("");
    }
  }

  async function copy(text: string, label: string) {
    await navigator.clipboard.writeText(text).catch(() => undefined);
    setNotice(tf("{0}已复制到剪贴板。", label));
  }

  async function exportPfx(id: string) {
    if (pfxPass.length < 4) {
      setError(t("PFX 口令至少 4 位：Windows 导入时对空口令兼容性很差。"));
      return;
    }
    const path = await run(() => acmeExportPfx(id, pfxPass), t("PFX 已导出。"));
    if (path) setPfxPath(path);
  }

  async function openDir(id: string) {
    const dir = await run(() => acmeDirOf(id));
    if (dir) await revealItemInDir(dir).catch(() => undefined);
  }

  async function remove(id: string) {
    if (!window.confirm(t("删除后私钥与证书文件将一并移除，且无法恢复。确认删除？"))) return;
    const ok = await run(() => acmeDeleteCert(id), t("证书已删除。"));
    if (ok !== null) {
      if (detailId === id) {
        setDetail(null);
        setDetailId("");
      }
      await refresh();
      await refreshStatus();
    }
  }

  /** 关闭自动续期：同时删除已保存的凭据。 */
  async function disableAuto(id: string) {
    if (!window.confirm(t("关闭后不再自动续期，已保存的 DNS 凭据也会被删除。继续？"))) return;
    const meta = await run(() => acmeSetAutoRenew(id, false), t("已关闭自动续期，凭据已删除。"));
    if (meta) {
      await refresh();
      await refreshStatus();
    }
  }

  /** 开启自动续期：优先用表单里已填的 AccessKey，否则展开专门的输入行。 */
  async function beginEnableAuto(id: string) {
    if (ak.trim() && sk.trim()) {
      const meta = await run(
        () =>
          acmeSetAutoRenew(id, true, {
            accessKeyId: ak.trim(),
            accessKeySecret: sk.trim(),
          }),
        t("已开启自动续期，凭据已保存。"),
      );
      if (meta) {
        setSk("");
        await refresh();
        await refreshStatus();
      }
      return;
    }
    setAutoFor(autoFor === id ? "" : id);
    setAutoAk("");
    setAutoSk("");
  }

  async function confirmEnableAuto(id: string) {
    if (!autoAk.trim() || !autoSk.trim()) {
      setError(t("请填写 AccessKey ID 与 Secret。"));
      return;
    }
    const meta = await run(
      () =>
        acmeSetAutoRenew(id, true, {
          accessKeyId: autoAk.trim(),
          accessKeySecret: autoSk.trim(),
        }),
      t("已开启自动续期，凭据已保存。"),
    );
    if (meta) {
      setAutoFor("");
      setAutoSk("");
      await refresh();
      await refreshStatus();
    }
  }

  async function renewNow(id: string) {
    setError("");
    setNotice("");
    setRenewLogs([]);
    setRunning(true);
    try {
      const meta = await acmeRenewNow(id);
      setNotice(tf("续期成功：{0}，新的有效期至 {1}。", meta.primaryDomain, fmtDate(meta.notAfter)));
      await refresh();
      await refreshStatus();
      await openDetail(meta.id);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      await refresh();
      await refreshStatus();
    } finally {
      setRunning(false);
    }
  }

  async function checkNow() {
    setError("");
    setNotice("");
    setRunning(true);
    try {
      await acmeCheckRenewals();
      setNotice(t("已完成一轮续期检查。"));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
      await refresh();
      await refreshStatus();
    }
  }

  const certs: AcmeCertMeta[] = overview?.certs ?? [];
  const latest = logs.length > 0 ? logs[logs.length - 1] : null;

  return (
    <div className="stack">
      <div className="alert warn">
        {t("证书与")}
        <strong>{t("明文私钥")}</strong>
        {t("保存在")}{" "}
        <span className="mono">{overview?.rootDir ?? t("（证书库目录）")}</span>
        {t("，请限制该目录访问权限。Let's Encrypt 有频率限制（同一域名每周 50 张、完全重复的证书每周 5 张），调试流程请先勾选测试环境。")}
      </div>

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert ok">{notice}</div>}

      <section className="card">
        <div className="card-head">
          <span className="card-title">{t("自动续期")}</span>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <span className="card-hint">
              {tf("每 6 小时检查 · 到期前 {0} 天自动重签 · 凭据存放：", status?.leadDays ?? 30)}
              {status?.vaultBackend ?? "—"}
            </span>
            <button className="btn" type="button" onClick={() => void checkNow()} disabled={running}>
{t("立即检查")}
            </button>
          </div>
        </div>

        <div className="result-grid" style={{ marginBottom: 10 }}>
          <div className="cell">
            <div className="cell-k">{t("上次检查")}</div>
            <div className="cell-v mono">{fmtTime(status?.lastCheck ?? null)}</div>
          </div>
          <div className="cell">
            <div className="cell-k">{t("下次检查")}</div>
            <div className="cell-v mono">{fmtTime(status?.nextCheck ?? null)}</div>
          </div>
          <div className="cell">
            <div className="cell-k">{t("待续期")}</div>
            <div className="cell-v">{tf("{0} 张", status?.due.length ?? 0)}</div>
          </div>
        </div>

        {(status?.due.length ?? 0) > 0 && (
          <div className="alert warn" style={{ marginBottom: 10 }}>
            {status?.due.map((d) => tf("{0}（剩余 {1} 天）", d.domain, d.daysRemaining)).join(t("、"))}{" "}
{t("已进入续期窗口，等待后台执行。")}
          </div>
        )}

        <p className="card-hint">
{t("自动续期依赖本程序运行：窗口关闭后不会续期，下次启动会立即补一次检查。")}
{t("失败后 12 小时内不重试，避免打满 CA 频率额度。")}
        </p>

        {renewLogs.length > 0 && (
          <div className="pre" style={{ maxHeight: 150, overflow: "auto", marginTop: 8 }}>
            {renewLogs.map((l, i) => (
              <div
                key={`${i}-${l.stage}`}
                className="mono"
                style={{
                  fontSize: 12,
                  color: l.stage === "error" ? "var(--danger)" : undefined,
                }}
              >
                [{t(STAGE_LABEL[l.stage] ?? l.stage)}] {l.message}
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-head">
          <span className="card-title">{t("申请 ACME 证书")}</span>
          <span className="card-hint">{t("DNS-01 验证，无需公网 80/443 端口")}</span>
        </div>

        <div className="form-row">
          <div className="field" style={{ flex: "2 1 360px" }}>
            <label htmlFor="acme-domains">{t("域名（主域名在前，逗号或换行分隔，支持泛域名）")}</label>
            <input
              id="acme-domains"
              className="input mono"
              value={domainsText}
              onChange={(e) => setDomainsText(e.target.value)}
              placeholder="example.com, *.example.com"
              disabled={running}
            />
          </div>
          <div className="field" style={{ width: 180 }}>
            <label htmlFor="acme-provider">{t("DNS 服务商")}</label>
            <select
              id="acme-provider"
              className="select"
              value={provider}
              onChange={(e) => setProvider(e.target.value as DnsProviderKind)}
              disabled={running}
            >
              {(Object.keys(PROVIDER_LABEL) as DnsProviderKind[]).map((k) => (
                <option key={k} value={k}>
                  {t(PROVIDER_LABEL[k])}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="form-row" style={{ marginTop: 12 }}>
          <div className="field" style={{ flex: "1 1 260px" }}>
            <label htmlFor="acme-ak">AccessKey ID</label>
            <input
              id="acme-ak"
              className="input mono"
              value={ak}
              onChange={(e) => setAk(e.target.value)}
              placeholder={provider === "aliyun" ? "LTAI..." : "AKID..."}
              autoComplete="off"
              disabled={running}
            />
          </div>
          <div className="field" style={{ flex: "1 1 260px" }}>
            <label htmlFor="acme-sk">AccessKey Secret</label>
            <input
              id="acme-sk"
              className="input mono"
              type="password"
              value={sk}
              onChange={(e) => setSk(e.target.value)}
              placeholder={t("仅用于写入 DNS 记录，勾选自动续期时会保存")}
              autoComplete="off"
              disabled={running}
            />
          </div>
        </div>

        <div className="form-row" style={{ marginTop: 12, alignItems: "flex-end" }}>
          <div className="field" style={{ width: 170 }}>
            <label htmlFor="acme-wait">{t("DNS 等待（秒）")}</label>
            <input
              id="acme-wait"
              className="input mono"
              value={waitSecs}
              onChange={(e) => setWaitSecs(Number(e.target.value) || 20)}
              disabled={running}
            />
          </div>
          <label className="check" style={{ marginBottom: 8 }}>
            <input
              type="checkbox"
              checked={staging}
              onChange={(e) => setStaging(e.target.checked)}
              disabled={running}
            />
{t("使用测试环境（证书不受信任）")}
          </label>
          <label className="check" style={{ marginBottom: 8, marginLeft: 16 }}>
            <input
              type="checkbox"
              checked={autoRenew}
              onChange={(e) => setAutoRenew(e.target.checked)}
              disabled={running}
            />
{t("启用自动续期")}
          </label>
          <div style={{ flex: 1 }} />
          <button className="btn primary" type="button" onClick={() => void issue()} disabled={running}>
            {running ? t("签发中…") : t("申请证书")}
          </button>
        </div>

        <p className="card-hint" style={{ marginTop: 10 }}>
          {t("AccessKey 仅用于写入")}{" "}
          <span className="mono">_acme-challenge</span> TXT {t("记录；")}
          {tf("勾选自动续期后会保存到{0}，供到期前自动重签使用。", t(status?.vaultBackend ?? "系统凭据管理器"))}
        </p>

        {(running || logs.length > 0) && (
          <div style={{ marginTop: 12 }}>
            <div className="progress-line">
              {running && <span className="spin" />}
              <span>{latest ? latest.message : t("准备中…")}</span>
            </div>
            <div className="pre" style={{ maxHeight: 160, overflow: "auto", marginTop: 8 }}>
              {logs.map((l, i) => (
                <div key={`${i}-${l.stage}`} className="mono muted-cell" style={{ fontSize: 12 }}>
                  [{t(STAGE_LABEL[l.stage] ?? l.stage)}] {l.message}
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-head">
          <span className="card-title">{t("已签发证书")}</span>
          <span className="card-hint">{tf("共 {0} 张 · 到期前 30 天自动续期", certs.length)}</span>
        </div>

        {certs.length === 0 ? (
          <div className="empty">{t("还没有证书。填好域名与 AccessKey 后点「申请证书」。")}</div>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table className="table">
              <thead>
                <tr>
                  <th>{t("域名")}</th>
                  <th>{t("到期")}</th>
                  <th>{t("自动续期")}</th>
                  <th>{t("操作")}</th>
                </tr>
              </thead>
              <tbody>
                {certs.map((c) => (
                  <tr
                    key={c.id}
                    onClick={() => void openDetail(c.id)}
                    style={{ cursor: "pointer" }}
                  >
                    <td style={{ maxWidth: 240 }}>
                      <div className="mono" style={{ whiteSpace: "nowrap" }}>
                        {c.primaryDomain}
                        {c.staging && (
                          <span className="tag warn" style={{ marginLeft: 6 }}>
{t("测试")}
                          </span>
                        )}
                      </div>
                      <div
                        className="mono muted-cell"
                        title={c.domains.join(t("、"))}
                        style={{
                          fontSize: 12,
                          marginTop: 2,
                          maxWidth: 240,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {c.domains.length > 1
                          ? tf("+{0} 个：{1}", c.domains.length - 1, c.domains.slice(1).join(t("、")))
                          : t("（仅主域名）")}
                      </div>
                    </td>
                    <td>
                      <span className={`tag ${daysTone(c.daysRemaining)}`}>
                        {fmtDate(c.notAfter)}{tf("（{0} 天）", c.daysRemaining)}
                      </span>
                    </td>
                    <td onClick={(e) => e.stopPropagation()} style={{ maxWidth: 200 }}>
                      <button
                        className={`btn ${c.autoRenew ? "" : "primary"}`}
                        type="button"
                        disabled={running}
                        onClick={() =>
                          void (c.autoRenew ? disableAuto(c.id) : beginEnableAuto(c.id))
                        }
                      >
                        {c.autoRenew ? t("已开启（关闭）") : t("开启")}
                      </button>
                      {c.renewCount > 0 && (
                        <div className="card-hint" style={{ marginTop: 4 }}>
                          {tf("已续期 {0} 次", c.renewCount)}
                          {c.renewedAt ? ` · ${fmtDate(c.renewedAt)}` : ""}
                        </div>
                      )}
                      {c.lastError && (
                        <div
                          className="card-hint"
                          title={c.lastError}
                          style={{
                            marginTop: 4,
                            maxWidth: 190,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            color: "var(--danger)",
                          }}
                        >
                          {t("上次失败：")}{c.lastError}
                        </div>
                      )}
                    </td>
                    <td onClick={(e) => e.stopPropagation()} style={{ whiteSpace: "nowrap" }}>
                      <div style={{ display: "flex", gap: 4 }}>
                        <button
                          className="btn"
                          type="button"
                          disabled={running || !c.autoRenew}
                          title={c.autoRenew ? t("立即续期") : t("请先开启自动续期以保存凭据")}
                          onClick={() => void renewNow(c.id)}
                        >
{t("续期")}
                        </button>
                        <button
                          className="btn"
                          type="button"
                          onClick={() => {
                            setPfxFor(pfxFor === c.id ? "" : c.id);
                            setPfxPath("");
                          }}
                        >
                          PFX
                        </button>
                        <button className="btn" type="button" onClick={() => void openDir(c.id)}>
{t("目录")}
                        </button>
                        <button className="btn" type="button" onClick={() => void remove(c.id)}>
{t("删除")}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {autoFor && (
          <div className="form-row" style={{ marginTop: 12, alignItems: "flex-end" }}>
            <div className="field" style={{ flex: "1 1 220px" }}>
              <label htmlFor="auto-ak">{t("AccessKey ID（该证书的 DNS 服务商）")}</label>
              <input
                id="auto-ak"
                className="input mono"
                value={autoAk}
                onChange={(e) => setAutoAk(e.target.value)}
                autoComplete="off"
              />
            </div>
            <div className="field" style={{ flex: "1 1 220px" }}>
              <label htmlFor="auto-sk">AccessKey Secret</label>
              <input
                id="auto-sk"
                className="input mono"
                type="password"
                value={autoSk}
                onChange={(e) => setAutoSk(e.target.value)}
                autoComplete="off"
              />
            </div>
            <div style={{ display: "flex", gap: 6, marginBottom: 2 }}>
              <button
                className="btn primary"
                type="button"
                onClick={() => void confirmEnableAuto(autoFor)}
              >
{t("保存并开启")}
              </button>
              <button className="btn" type="button" onClick={() => setAutoFor("")}>
{t("取消")}
              </button>
            </div>
          </div>
        )}

        {pfxFor && (
          <div className="form-row" style={{ marginTop: 12, alignItems: "flex-end" }}>
            <div className="field" style={{ flex: "1 1 240px" }}>
              <label htmlFor="acme-pfx-pass">{t("PFX 口令（至少 4 位）")}</label>
              <input
                id="acme-pfx-pass"
                className="input"
                type="password"
                value={pfxPass}
                onChange={(e) => setPfxPass(e.target.value)}
                autoComplete="new-password"
              />
            </div>
            <button className="btn" type="button" onClick={() => void exportPfx(pfxFor)}>
{t("导出 PKCS#12")}
            </button>
            <p className="card-hint" style={{ marginBottom: 8 }}>
{t("用于 Windows / IIS 导入；OpenSSL 3 读取需启用 legacy provider。")}
            </p>
          </div>
        )}
        {pfxPath && (
          <p className="card-hint mono" style={{ marginTop: 6 }}>
            {t("已导出：")}{pfxPath}
          </p>
        )}
      </section>

      {detail && (
        <section className="card">
          <div className="card-head">
            <span className="card-title">{t("证书内容")}</span>
            <div style={{ display: "flex", gap: 6 }}>
              <button
                className="btn"
                type="button"
                onClick={() => void copy(detail.chainPem, t("完整链"))}
              >
{t("复制完整链")}
              </button>
              <button className="btn" type="button" onClick={() => void copy(detail.certPem, t("证书"))}>
{t("复制证书")}
              </button>
              <button className="btn" type="button" onClick={() => void copy(detail.keyPem, t("私钥"))}>
{t("复制私钥")}
              </button>
              <button className="btn" type="button" onClick={() => void openDir(detailId)}>
{t("打开目录")}
              </button>
            </div>
          </div>

          <p className="card-hint" style={{ marginBottom: 8 }}>
            {t("完整链 = 站点证书 + 中间证书，Nginx 的")}{" "}
            <span className="mono">ssl_certificate</span>{" "}
{t("直接用它；私钥为 PKCS#8 格式。")}
          </p>
          <div className="pre" style={{ maxHeight: 260, overflow: "auto" }}>
            <pre className="mono" style={{ margin: 0, fontSize: 12 }}>
              {detail.chainPem}
            </pre>
          </div>
          <p className="card-hint mono" style={{ marginTop: 8 }}>
            {detail.dir}
          </p>
        </section>
      )}
    </div>
  );
}
