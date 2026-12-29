import { useEffect, useState } from "react";
import { dnsDiagnose, dnsRecordTypes } from "../lib/api";
import type { DnsToolReport } from "../lib/types";
import { t, tf } from "../lib/i18n";

const INPUT_KEY = "qqhu.dns.target";
const TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA"];
const PRESETS = ["example.com", "www.baidu.com", "qq.com"];

function parseResolvers(text: string): string[] | null {
  const list = text
    .split(/[\s,;，；]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  return list.length > 0 ? list : null;
}

export default function DnsTool() {
  const [target, setTarget] = useState(() => localStorage.getItem(INPUT_KEY) ?? "example.com");
  const [recordType, setRecordType] = useState("A");
  const [types, setTypes] = useState<string[]>(TYPES);
  const [resolvers, setResolvers] = useState("");
  const [timeoutMs, setTimeoutMs] = useState(3000);
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<DnsToolReport | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    dnsRecordTypes()
      .then((list) => {
        if (list.length > 0) setTypes(list);
      })
      .catch(() => undefined);
  }, []);

  async function run(nextTarget?: string, nextType?: string) {
    const host = (nextTarget ?? target).trim();
    const rtype = nextType ?? recordType;
    if (!host) {
      setError(t("请填写要查询的域名。"));
      return;
    }
    if (nextTarget) setTarget(nextTarget);
    if (nextType) setRecordType(nextType);
    localStorage.setItem(INPUT_KEY, host);
    setBusy(true);
    setError("");
    setReport(null);
    try {
      const r = await dnsDiagnose(host, rtype, parseResolvers(resolvers), timeoutMs);
      setReport(r);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const okCount = report?.results.filter((r) => r.ok).length ?? 0;

  return (
    <div className="stack">
      <section className="card">
        <div className="card-head">
          <span className="card-title">{t("DNS 记录查询与多解析器对比")}</span>
          <span className="card-hint">{t("并发查询本机 DNS 与公共解析器，核对结果一致性与耗时")}</span>
        </div>

        <div className="form-row">
          <div className="field" style={{ flex: "1 1 240px" }}>
            <label htmlFor="dns-target">{t("域名")}</label>
            <input
              id="dns-target"
              className="input mono"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && void run()}
              placeholder="example.com"
            />
          </div>
          <div className="field" style={{ flex: "1 1 220px" }}>
            <label htmlFor="dns-resolvers">{t("指定解析器（可选，留空用系统 DNS 与公共 DNS）")}</label>
            <input
              id="dns-resolvers"
              className="input mono"
              value={resolvers}
              onChange={(e) => setResolvers(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && void run()}
              placeholder="223.5.5.5, 8.8.8.8"
            />
          </div>
          <div className="field" style={{ width: 110 }}>
            <label htmlFor="dns-timeout">{t("超时 (ms)")}</label>
            <input
              id="dns-timeout"
              className="input mono"
              value={timeoutMs}
              onChange={(e) => setTimeoutMs(Number(e.target.value) || 3000)}
            />
          </div>
          <button className="btn primary" onClick={() => void run()} disabled={busy} type="button">
            {busy ? t("查询中…") : t("查询")}
          </button>
        </div>

        <div className="form-row" style={{ marginTop: 12, gap: 8 }}>
          <div className="segmented">
            {types.map((ty) => (
              <button
                key={ty}
                className={recordType === ty ? "on" : ""}
                onClick={() => void run(undefined, ty)}
                disabled={busy}
                type="button"
              >
                {ty}
              </button>
            ))}
          </div>
          <span style={{ flex: 1 }} />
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
      </section>

      {error && <div className="alert error">{error}</div>}

      {report && (
        <>
          <section className="card">
            <div className="card-head">
              <span className="card-title">
                {tf("{0} 的 {1} 记录", report.target, report.recordType)}
              </span>
              <span className="card-hint">
                {tf("{0} 个解析器，{1} 个返回成功", report.results.length, okCount)}
              </span>
            </div>

            {report.warnings.length > 0 && (
              <div className="stack" style={{ marginBottom: 12 }}>
                {report.warnings.map((w) => (
                  <div className="alert warn" key={w}>
                    {w}
                  </div>
                ))}
              </div>
            )}

            {report.results.map((r) => (
              <div className="card" key={r.resolver + r.label} style={{ marginBottom: 10 }}>
                <div className="card-head" style={{ marginBottom: 8 }}>
                  <span className="card-title mono" style={{ fontSize: 13 }}>
                    {r.resolver}
                  </span>
                  <span style={{ display: "flex", gap: 6, alignItems: "center" }}>
                    <span className="tag muted">{t(r.label)}</span>
                    <span className={`tag ${r.ok ? "ok" : "bad"}`}>{r.rcode}</span>
                    {r.dnssecAd && <span className="tag ok">{t("DNSSEC 已验证")}</span>}
                    <span className="tag muted">{r.elapsedMs.toFixed(1)} ms</span>
                  </span>
                </div>
                {r.error ? (
                  <div className="alert error">{r.error}</div>
                ) : r.answers.length === 0 ? (
                  <div className="empty">{t("解析器返回 NOERROR，但没有该类型的记录。")}</div>
                ) : (
                  <table className="table">
                    <thead>
                      <tr>
                        <th>{t("类型")}</th>
                        <th>{t("记录值")}</th>
                        <th>TTL</th>
                      </tr>
                    </thead>
                    <tbody>
                      {r.answers.map((a, i) => (
                        <tr key={`${a.recordType}-${a.value}-${i}`}>
                          <td>
                            <span className="tag">{a.recordType}</span>
                          </td>
                          <td className="mono" style={{ wordBreak: "break-all" }}>
                            {a.value}
                          </td>
                          <td className="mono">{a.ttl}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            ))}
          </section>

          {report.recordType === "TXT" && (
            <section className="card">
              <div className="card-head">
                <span className="card-title">{t("邮件认证记录（SPF / DMARC）")}</span>
              </div>
              {[report.spf, report.dmarc].map((a) => (
                <div key={a.kind} style={{ marginBottom: 12 }}>
                  <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 4 }}>
                    <span className="tag">{a.kind}</span>
                    <span className={`tag ${a.present ? "ok" : "warn"}`}>
                      {a.present ? t("已发布") : t("未发现")}
                    </span>
                    {a.policy && <span className="tag muted">{a.policy}</span>}
                  </div>
                  {a.record && (
                    <div className="pre" style={{ marginBottom: 4 }}>
                      {a.record}
                    </div>
                  )}
                  <div className="muted-cell">{t(a.note)}</div>
                </div>
              ))}
            </section>
          )}
        </>
      )}
    </div>
  );
}
