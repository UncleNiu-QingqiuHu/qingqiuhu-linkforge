import { useEffect, useState } from "react";
import { hostSystemStatus } from "../lib/api";
import type { HostSystemStatus } from "../lib/types";
import { t, tf } from "../lib/i18n";

function fmtBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
}

function fmtUptime(secs: number): string {
  if (!secs) return "—";
  const d = Math.floor(secs / 86400);
  const h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60);
  return tf("{0} 天 {1} 小时 {2} 分", d, h, m);
}

export default function HostSystemCard() {
  const [status, setStatus] = useState<HostSystemStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function load() {
    setBusy(true);
    setError("");
    try {
      setStatus(await hostSystemStatus());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const memPct =
    status && status.totalMemory > 0
      ? Math.round((status.usedMemory / status.totalMemory) * 100)
      : 0;

  return (
    <section className="card">
      <div className="card-head">
        <span className="card-title">{t("本机系统状态")}</span>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          {status && <span className="card-hint">{status.hostname} · {status.os}</span>}
          <button className="btn" onClick={() => void load()} disabled={busy} type="button">
            {busy ? t("刷新中…") : t("刷新")}
          </button>
        </div>
      </div>

      {error && <div className="alert error">{error}</div>}

      {status && (
        <>
          {status.warnings.length > 0 && (
            <div className="stack" style={{ marginBottom: 10 }}>
              {status.warnings.map((w) => (
                <div className="alert warn" key={w}>
                  {w}
                </div>
              ))}
            </div>
          )}
          <div className="result-grid">
            <div className="cell">
              <span className="cell-k">CPU</span>
              <span className="cell-v mono">
                {status.cpuCount} {t("核")} · {status.cpuUsagePercent.toFixed(1)}%
              </span>
            </div>
            <div className="cell">
              <span className="cell-k">{t("内存")}</span>
              <span className="cell-v mono">
                {fmtBytes(status.usedMemory)} / {fmtBytes(status.totalMemory)}（{memPct}%）
              </span>
            </div>
            <div className="cell">
              <span className="cell-k">{t("交换区")}</span>
              <span className="cell-v mono">
                {status.totalSwap > 0
                  ? `${fmtBytes(status.usedSwap)} / ${fmtBytes(status.totalSwap)}`
                  : "—"}
              </span>
            </div>
            <div className="cell">
              <span className="cell-k">{t("运行时间")}</span>
              <span className="cell-v">{fmtUptime(status.uptimeSecs)}</span>
            </div>
            <div className="cell">
              <span className="cell-k">{t("进程数")}</span>
              <span className="cell-v mono">{status.processCount}</span>
            </div>
          </div>

          {status.disks.length > 0 && (
            <table className="table" style={{ marginTop: 12 }}>
              <thead>
                <tr>
                  <th>{t("磁盘")}</th>
                  <th>{t("挂载点")}</th>
                  <th>{t("已用 / 总量")}</th>
                  <th>{t("可用")}</th>
                  <th>{t("使用率")}</th>
                </tr>
              </thead>
              <tbody>
                {status.disks.map((d) => {
                  const used = d.totalBytes - d.availableBytes;
                  const pct = d.totalBytes > 0 ? Math.round((used / d.totalBytes) * 100) : 0;
                  return (
                    <tr key={`${d.mount}-${d.name}`}>
                      <td className="mono">{d.name || "—"}</td>
                      <td className="mono">{d.mount}</td>
                      <td className="mono">
                        {fmtBytes(used)} / {fmtBytes(d.totalBytes)}
                      </td>
                      <td className="mono">{fmtBytes(d.availableBytes)}</td>
                      <td>
                        <span className={`tag ${pct >= 90 ? "bad" : pct >= 75 ? "warn" : "ok"}`}>
                          {pct}%
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </>
      )}
    </section>
  );
}
