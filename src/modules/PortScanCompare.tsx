import { useEffect, useState } from "react";
import { portScanCompare, portScanHistory } from "../lib/api";
import type { PortDiff, PortScanDiff, PortScanHistoryItem } from "../lib/types";
import { t, tf } from "../lib/i18n";

function label(item: PortScanHistoryItem): string {
  return `${item.startedAt} · ${item.target} · ${tf("{0} 个开放端口", item.openPortCount)}`;
}

function DiffTable({ title, rows, tone }: { title: string; rows: PortDiff[]; tone: string }) {
  if (rows.length === 0) return null;
  return (
    <div style={{ marginTop: 12 }}>
      <div className="section-title">
        {title} <span className={`tag ${tone}`}>{rows.length}</span>
      </div>
      <table className="table">
        <thead>
          <tr>
            <th>{t("主机")}</th>
            <th>{t("端口")}</th>
            <th>{t("协议")}</th>
            <th>{t("基线服务")}</th>
            <th>{t("复测服务")}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={`${r.address}-${r.port}-${r.protocol}`}>
              <td className="mono">{r.address}</td>
              <td className="mono">{r.port}</td>
              <td className="mono">{r.protocol}</td>
              <td className="mono">{r.beforeService || "—"}</td>
              <td className="mono">{r.afterService || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function PortScanCompare({ refreshKey }: { refreshKey?: string }) {
  const [history, setHistory] = useState<PortScanHistoryItem[]>([]);
  const [before, setBefore] = useState("");
  const [after, setAfter] = useState("");
  const [diff, setDiff] = useState<PortScanDiff | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function loadHistory() {
    try {
      const list = await portScanHistory();
      setHistory(list);
      if (list.length >= 2) {
        // 列表按开始时间倒序：第一条为最新，第二条为上一次
        setAfter((prev) => (prev && list.some((x) => x.taskId === prev) ? prev : list[0].taskId));
        setBefore((prev) => (prev && list.some((x) => x.taskId === prev) ? prev : list[1].taskId));
      } else if (list.length === 1) {
        setAfter(list[0].taskId);
        setBefore("");
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  useEffect(() => {
    void loadHistory();
  }, [refreshKey]);

  async function runCompare() {
    if (!before || !after) {
      setError(t("请选择基线与复测两份报告。"));
      return;
    }
    if (before === after) {
      setError(t("基线与复测不能是同一份报告。"));
      return;
    }
    setBusy(true);
    setError("");
    setDiff(null);
    try {
      setDiff(await portScanCompare(before, after));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card">
      <div className="card-head">
        <span className="card-title">{t("复测对比")}</span>
        <span className="card-hint">{t("选择基线与复测两份历史报告，比对开放端口与服务指纹变化")}</span>
      </div>

      {history.length === 0 ? (
        <div className="empty">{t("暂无历史扫描报告；完成两次扫描后可在此对比整改前后的端口变化。")}</div>
      ) : (
        <>
          <div className="form-row">
            <div className="field" style={{ flex: "1 1 260px" }}>
              <label htmlFor="ps-before">{t("基线报告（整改前）")}</label>
              <select
                id="ps-before"
                className="select"
                value={before}
                onChange={(e) => setBefore(e.target.value)}
              >
                <option value="">{t("请选择")}</option>
                {history.map((h) => (
                  <option key={h.taskId} value={h.taskId}>
                    {label(h)}
                  </option>
                ))}
              </select>
            </div>
            <div className="field" style={{ flex: "1 1 260px" }}>
              <label htmlFor="ps-after">{t("复测报告（整改后）")}</label>
              <select
                id="ps-after"
                className="select"
                value={after}
                onChange={(e) => setAfter(e.target.value)}
              >
                <option value="">{t("请选择")}</option>
                {history.map((h) => (
                  <option key={h.taskId} value={h.taskId}>
                    {label(h)}
                  </option>
                ))}
              </select>
            </div>
            <button className="btn primary" onClick={() => void runCompare()} disabled={busy} type="button">
              {busy ? t("对比中…") : t("对比")}
            </button>
            <button className="btn" onClick={() => void loadHistory()} disabled={busy} type="button">
              {t("刷新列表")}
            </button>
          </div>

          {error && (
            <div className="alert error" style={{ marginTop: 12 }}>
              {error}
            </div>
          )}

          {diff && (
            <div style={{ marginTop: 8 }}>
              <div className="alert info" style={{ marginTop: 8 }}>
                {diff.summary}
              </div>
              <div className="muted-cell" style={{ marginTop: 8 }}>
                {tf("基线：{0}（{1}） → 复测：{2}（{3}）", diff.beforeTarget, diff.beforeStartedAt, diff.afterTarget, diff.afterStartedAt)}
              </div>

              <DiffTable title={t("新增开放端口")} rows={diff.added} tone="bad" />
              <DiffTable title={t("消失的开放端口")} rows={diff.removed} tone="ok" />
              <DiffTable title={t("服务指纹变化")} rows={diff.changed} tone="warn" />

              {(diff.hostsAdded.length > 0 || diff.hostsRemoved.length > 0) && (
                <div style={{ marginTop: 12 }}>
                  <div className="section-title">{t("主机变化")}</div>
                  {diff.hostsAdded.length > 0 && (
                    <div className="muted-cell">
                      {t("新增主机：")}
                      <span className="mono">{diff.hostsAdded.join(", ")}</span>
                    </div>
                  )}
                  {diff.hostsRemoved.length > 0 && (
                    <div className="muted-cell">
                      {t("减少主机：")}
                      <span className="mono">{diff.hostsRemoved.join(", ")}</span>
                    </div>
                  )}
                </div>
              )}

              {diff.added.length === 0 &&
                diff.removed.length === 0 &&
                diff.changed.length === 0 &&
                diff.hostsAdded.length === 0 &&
                diff.hostsRemoved.length === 0 && (
                  <div className="muted-cell" style={{ marginTop: 8 }}>
                    {t("两次扫描的开放端口与服务指纹完全一致。")}
                  </div>
                )}
            </div>
          )}
        </>
      )}
    </section>
  );
}
