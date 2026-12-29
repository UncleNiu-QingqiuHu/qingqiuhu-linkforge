import { useState } from "react";
import { subdomainEnum, webExposureCheck } from "../lib/api";
import type { SubdomainReport, WebExposureReport } from "../lib/types";
import { t, tf } from "../lib/i18n";

const INPUT_KEY = "qqhu.webexposure.target";
const PRESETS = ["https://example.com", "http://example.com"];

const SEV_LABEL: Record<string, string> = {
  high: "高危",
  medium: "中危",
  low: "低危",
  info: "信息",
};

const SEV_TONE: Record<string, string> = {
  high: "bad",
  medium: "warn",
  low: "info",
  info: "muted",
};

export default function WebExposure() {
  const [target, setTarget] = useState(() => localStorage.getItem(INPUT_KEY) ?? "");
  const [timeoutMs, setTimeoutMs] = useState(8000);
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<WebExposureReport | null>(null);
  const [error, setError] = useState("");

  const [subTarget, setSubTarget] = useState("");
  const [subBusy, setSubBusy] = useState(false);
  const [subReport, setSubReport] = useState<SubdomainReport | null>(null);
  const [subError, setSubError] = useState("");

  async function runSubdomain() {
    const d = subTarget.trim();
    if (!d) {
      setSubError(t("请填写主域名。"));
      return;
    }
    setSubBusy(true);
    setSubError("");
    setSubReport(null);
    try {
      setSubReport(await subdomainEnum(d, 8000));
    } catch (e) {
      setSubError(e instanceof Error ? e.message : String(e));
    } finally {
      setSubBusy(false);
    }
  }

  async function run(next?: string) {
    const tgt = (next ?? target).trim();
    if (!tgt) {
      setError(t("请填写检查目标（域名或 URL）。"));
      return;
    }
    if (next) setTarget(next);
    localStorage.setItem(INPUT_KEY, tgt);
    setBusy(true);
    setError("");
    setReport(null);
    try {
      setReport(await webExposureCheck(tgt, timeoutMs));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack">
      <section className="card">
        <div className="card-head">
          <span className="card-title">{t("Web 暴露面检查")}</span>
          <span className="card-hint">{t("只读 GET 探测：安全响应头、Cookie 属性、技术指纹、固定敏感路径与 TLS 摘要")}</span>
        </div>

        <div className="form-row">
          <div className="field" style={{ flex: "1 1 300px" }}>
            <label htmlFor="web-target">{t("目标域名或 URL")}</label>
            <input
              id="web-target"
              className="input mono"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && void run()}
              placeholder="https://example.com"
            />
          </div>
          <div className="field" style={{ width: 120 }}>
            <label htmlFor="web-timeout">{t("超时 (ms)")}</label>
            <input
              id="web-timeout"
              className="input mono"
              value={timeoutMs}
              onChange={(e) => setTimeoutMs(Number(e.target.value) || 8000)}
            />
          </div>
          <button className="btn primary" onClick={() => void run()} disabled={busy} type="button">
            {busy ? t("检查中…") : t("开始检查")}
          </button>
        </div>

        <div className="form-row" style={{ marginTop: 10, gap: 8 }}>
          {PRESETS.map((p) => (
            <button
              key={p}
              className="btn"
              style={{ height: 26, padding: "0 10px", fontSize: 12, fontFamily: "var(--mono)" }}
              onClick={() => void run(p)}
              disabled={busy}
              type="button"
            >
              {p}
            </button>
          ))}
        </div>

        <div className="alert info" style={{ marginTop: 12 }}>
          {t("仅对已获得书面授权或自有资产的目标执行检查；本模块只发送常规 GET 请求与固定敏感路径探测，不包含任何攻击载荷，也不做目录爆破。")}
        </div>
      </section>

      {error && <div className="alert error">{error}</div>}

      {report && (
        <>
          <section className="card">
            <div className="card-head">
              <span className="card-title">{t("概览")}</span>
              <span className="card-hint">{report.elapsedMs.toFixed(0)} ms</span>
            </div>
            <div className="result-grid">
              <div className="cell">
                <div className="cell-k">{t("最终地址")}</div>
                <div className="cell-v mono" style={{ wordBreak: "break-all" }}>
                  {report.finalUrl}
                </div>
              </div>
              <div className="cell">
                <div className="cell-k">{t("HTTP 状态")}</div>
                <div className="cell-v mono">{report.status}</div>
              </div>
              <div className="cell">
                <div className="cell-k">{t("页面标题")}</div>
                <div className="cell-v">{report.title ?? "—"}</div>
              </div>
              <div className="cell">
                <div className="cell-k">Server</div>
                <div className="cell-v mono">{report.server ?? "—"}</div>
              </div>
              <div className="cell">
                <div className="cell-k">X-Powered-By</div>
                <div className="cell-v mono">{report.poweredBy ?? "—"}</div>
              </div>
              <div className="cell">
                <div className="cell-k">{t("技术指纹")}</div>
                <div className="cell-v" style={{ display: "flex", flexWrap: "wrap", gap: 4 }}>
                  {report.tech.length === 0
                    ? "—"
                    : report.tech.map((x) => (
                        <span className="tag" key={x.name} title={x.evidence}>
                          {x.name}
                        </span>
                      ))}
                </div>
              </div>
            </div>

            {report.redirects.length > 0 && (
              <div style={{ marginTop: 12 }}>
                <div className="section-title">{t("跳转链")}</div>
                {report.redirects.map((r, i) => (
                  <div className="kv-row" key={`${r.url}-${i}`}>
                    <span className="kv-k mono">{r.status}</span>
                    <span className="kv-v mono" style={{ wordBreak: "break-all" }}>
                      {r.url} → {r.location ?? "—"}
                    </span>
                  </div>
                ))}
              </div>
            )}

            {report.warnings.length > 0 && (
              <div className="stack" style={{ marginTop: 12 }}>
                {report.warnings.map((w) => (
                  <div className="alert warn" key={w}>
                    {w}
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="card">
            <div className="card-head">
              <span className="card-title">{t("发现项")}</span>
              <span className="card-hint">{tf("共 {0} 项", report.findings.length)}</span>
            </div>
            {report.findings.length === 0 ? (
              <div className="empty">{t("未发现需要关注的问题。")}</div>
            ) : (
              <div className="stack">
                {report.findings.map((f, i) => (
                  <div className="card" key={`${f.title}-${i}`} style={{ marginBottom: 0 }}>
                    <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 6 }}>
                      <span className={`tag ${SEV_TONE[f.severity] ?? "muted"}`}>
                        {t(SEV_LABEL[f.severity] ?? f.severity)}
                      </span>
                      <strong>{f.title}</strong>
                    </div>
                    <div className="muted-cell" style={{ marginBottom: 4 }}>
                      {f.detail}
                    </div>
                    <div className="muted-cell">
                      {t("建议：")}
                      {f.advice}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="card">
            <div className="card-head">
              <span className="card-title">{t("安全响应头")}</span>
            </div>
            <table className="table">
              <thead>
                <tr>
                  <th>{t("响应头")}</th>
                  <th>{t("状态")}</th>
                  <th>{t("值")}</th>
                  <th>{t("说明")}</th>
                </tr>
              </thead>
              <tbody>
                {report.securityHeaders.map((h) => (
                  <tr key={h.name + (h.value ?? "")}>
                    <td className="mono">{h.name}</td>
                    <td>
                      <span className={`tag ${h.ok ? "ok" : SEV_TONE[h.severity] ?? "muted"}`}>
                        {h.ok ? t("正常") : h.present ? t("需关注") : t("缺失")}
                      </span>
                    </td>
                    <td className="mono" style={{ wordBreak: "break-all", maxWidth: 260 }}>
                      {h.value ?? "—"}
                    </td>
                    <td>{t(h.note)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          {report.cookies.length > 0 && (
            <section className="card">
              <div className="card-head">
                <span className="card-title">{t("Cookie 属性")}</span>
              </div>
              <table className="table">
                <thead>
                  <tr>
                    <th>{t("名称")}</th>
                    <th>Secure</th>
                    <th>HttpOnly</th>
                    <th>SameSite</th>
                    <th>{t("说明")}</th>
                  </tr>
                </thead>
                <tbody>
                  {report.cookies.map((c, i) => (
                    <tr key={`${c.name}-${i}`}>
                      <td className="mono">{c.name}</td>
                      <td>
                        <span className={`tag ${c.secure ? "ok" : "warn"}`}>{c.secure ? "✓" : "—"}</span>
                      </td>
                      <td>
                        <span className={`tag ${c.httpOnly ? "ok" : "warn"}`}>{c.httpOnly ? "✓" : "—"}</span>
                      </td>
                      <td className="mono">{c.sameSite ?? "—"}</td>
                      <td>{t(c.note)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}

          <section className="card">
            <div className="card-head">
              <span className="card-title">{t("敏感路径探测")}</span>
              <span className="card-hint">{t("固定清单，不做目录爆破")}</span>
            </div>
            <table className="table">
              <thead>
                <tr>
                  <th>{t("路径")}</th>
                  <th>{t("状态码")}</th>
                  <th>{t("大小")}</th>
                  <th>{t("说明")}</th>
                </tr>
              </thead>
              <tbody>
                {report.paths.map((p) => (
                  <tr key={p.path}>
                    <td className="mono">{p.path}</td>
                    <td className="mono">{p.status ?? "—"}</td>
                    <td className="mono">{p.size}</td>
                    <td>
                      {p.interesting && <span className="tag bad" style={{ marginRight: 6 }}>{t("需关注")}</span>}
                      {t(p.note)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          {report.tls && (
            <section className="card">
              <div className="card-head">
                <span className="card-title">TLS</span>
                <span style={{ display: "flex", gap: 6 }}>
                  <span className={`tag ${report.tls.trusted ? "ok" : "bad"}`}>
                    {report.tls.trusted ? t("证书受信任") : t("证书不受信任")}
                  </span>
                  <span className={`tag ${report.tls.hostnameMatched ? "ok" : "bad"}`}>
                    {report.tls.hostnameMatched ? t("主机名匹配") : t("主机名不匹配")}
                  </span>
                </span>
              </div>
              <div className="kv">
                <div className="kv-row">
                  <span className="kv-k">{t("协议")}</span>
                  <span className="kv-v mono">{report.tls.tlsVersion}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-k">{t("套件")}</span>
                  <span className="kv-v mono">{report.tls.cipherSuite}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-k">{t("主体")}</span>
                  <span className="kv-v">{report.tls.subject ?? "—"}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-k">{t("签发者")}</span>
                  <span className="kv-v">{report.tls.issuer ?? "—"}</span>
                </div>
                <div className="kv-row">
                  <span className="kv-k">{t("剩余天数")}</span>
                  <span className="kv-v mono">{report.tls.daysRemaining ?? "—"}</span>
                </div>
              </div>
              {report.tls.warnings.length > 0 && (
                <div className="stack" style={{ marginTop: 10 }}>
                  {report.tls.warnings.map((w) => (
                    <div className="alert warn" key={w}>
                      {w}
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}
        </>
      )}

      <section className="card">
        <div className="card-head">
          <span className="card-title">{t("子域名枚举")}</span>
          <span className="card-hint">{t("证书透明日志（crt.sh）+ 常见前缀 DNS 解析探测")}</span>
        </div>
        <div className="form-row">
          <div className="field" style={{ flex: "1 1 260px" }}>
            <label htmlFor="sub-target">{t("主域名")}</label>
            <input
              id="sub-target"
              className="input mono"
              value={subTarget}
              onChange={(e) => setSubTarget(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && void runSubdomain()}
              placeholder="example.com"
            />
          </div>
          <button className="btn primary" onClick={() => void runSubdomain()} disabled={subBusy} type="button">
            {subBusy ? t("枚举中…") : t("枚举子域名")}
          </button>
        </div>

        {subError && (
          <div className="alert error" style={{ marginTop: 12 }}>
            {subError}
          </div>
        )}

        {subReport && (
          <div style={{ marginTop: 12 }}>
            {subReport.warnings.map((w) => (
              <div className="alert warn" key={w} style={{ marginBottom: 8 }}>
                {w}
              </div>
            ))}
            <div className="muted-cell" style={{ marginBottom: 8 }}>
              {tf("共发现 {0} 个子域，DNS 探测 {1} 个常见前缀", subReport.entries.length, subReport.dnsProbed)}
            </div>
            {subReport.entries.length === 0 ? (
              <div className="empty">{t("未发现子域。")}</div>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>{t("子域名")}</th>
                    <th>{t("来源")}</th>
                    <th>{t("解析地址")}</th>
                    <th>{t("说明")}</th>
                  </tr>
                </thead>
                <tbody>
                  {subReport.entries.map((e) => (
                    <tr key={e.host}>
                      <td className="mono">{e.host}</td>
                      <td>
                        {e.sources.map((s) => (
                          <span className="tag" key={s} style={{ marginRight: 4 }}>
                            {s}
                          </span>
                        ))}
                      </td>
                      <td className="mono" style={{ wordBreak: "break-all" }}>
                        {e.addresses.length > 0 ? e.addresses.join(", ") : "—"}
                      </td>
                      <td>{t(e.note)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
