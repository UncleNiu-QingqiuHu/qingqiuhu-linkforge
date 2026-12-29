import { useEffect, useState } from "react";
import { baselineExport, baselineLoad, baselineSave } from "../lib/api";
import type { BaselineItem, BaselineState, BaselineStatus } from "../lib/types";
import { t, tf } from "../lib/i18n";

const STATUSES: BaselineStatus[] = ["unchecked", "pass", "fail", "na"];

const STATUS_LABEL: Record<BaselineStatus, string> = {
  unchecked: "未检查",
  pass: "符合",
  fail: "不符合",
  na: "不适用",
};

const STATUS_TONE: Record<BaselineStatus, string> = {
  unchecked: "muted",
  pass: "ok",
  fail: "bad",
  na: "info",
};

export default function BaselineCheck() {
  const [framework, setFramework] = useState("djbh");
  const [state, setState] = useState<BaselineState | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  useEffect(() => {
    let alive = true;
    setError("");
    setNotice("");
    baselineLoad(framework)
      .then((s) => {
        if (alive) setState(s);
      })
      .catch((e) => {
        if (alive) {
          setState(null);
          setError(e instanceof Error ? e.message : String(e));
        }
      });
    return () => {
      alive = false;
    };
  }, [framework]);

  function updateItem(id: string, patch: Partial<BaselineItem>) {
    setState((prev) => {
      if (!prev) return prev;
      const items = prev.items.map((it) => (it.id === id ? { ...it, ...patch } : it));
      const summary = {
        total: items.length,
        pass: items.filter((i) => i.status === "pass").length,
        fail: items.filter((i) => i.status === "fail").length,
        na: items.filter((i) => i.status === "na").length,
        unchecked: items.filter((i) => i.status === "unchecked").length,
      };
      return { ...prev, items, summary };
    });
    setNotice("");
  }

  async function save() {
    if (!state) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const next = await baselineSave(framework, state.items);
      setState(next);
      setNotice(t("核查结论已保存。"));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function exportReport() {
    if (!state) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const path = await baselineExport(framework, state.items);
      setNotice(tf("报告已导出：{0}", path));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const categories: { name: string; items: BaselineItem[] }[] = [];
  if (state) {
    for (const it of state.items) {
      const last = categories[categories.length - 1];
      if (last && last.name === it.category) last.items.push(it);
      else categories.push({ name: it.category, items: [it] });
    }
  }

  return (
    <div className="stack">
      <section className="card">
        <div className="card-head">
          <span className="card-title">{t("基线核查清单")}</span>
          <div className="segmented">
            <button
              className={framework === "djbh" ? "on" : ""}
              onClick={() => setFramework("djbh")}
              type="button"
            >
              {t("等保 2.0 三级")}
            </button>
            <button
              className={framework === "iso27001" ? "on" : ""}
              onClick={() => setFramework("iso27001")}
              type="button"
            >
              {t("ISO 27001:2022")}
            </button>
          </div>
        </div>

        <div className="muted-cell" style={{ marginBottom: 10 }}>
          {t("清单为条款摘要与核查方法提示，结论由核查人根据实测证据填写；本页不做自动判定，避免把「未检查」误当成「符合」。")}
        </div>

        {state && (
          <>
            <div className="result-grid">
              <div className="cell">
                <div className="cell-k">{t("主机")}</div>
                <div className="cell-v mono">{state.hostname}</div>
              </div>
              <div className="cell">
                <div className="cell-k">{t("系统")}</div>
                <div className="cell-v">{state.osSummary}</div>
              </div>
              <div className="cell">
                <div className="cell-k">{t("核查进度")}</div>
                <div className="cell-v mono">
                  {tf("{0} / {1} 已检查", state.summary.total - state.summary.unchecked, state.summary.total)}
                </div>
              </div>
              <div className="cell">
                <div className="cell-k">{t("结论分布")}</div>
                <div className="cell-v" style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  <span className="tag ok">{tf("符合 {0}", state.summary.pass)}</span>
                  <span className="tag bad">{tf("不符合 {0}", state.summary.fail)}</span>
                  <span className="tag info">{tf("不适用 {0}", state.summary.na)}</span>
                  <span className="tag muted">{tf("未检查 {0}", state.summary.unchecked)}</span>
                </div>
              </div>
            </div>

            <div className="form-row" style={{ marginTop: 12, gap: 8 }}>
              <button className="btn primary" onClick={() => void save()} disabled={busy} type="button">
                {t("保存核查结论")}
              </button>
              <button className="btn" onClick={() => void exportReport()} disabled={busy} type="button">
                {t("导出 Markdown 报告")}
              </button>
              {state.savedAt && (
                <span className="muted-cell" style={{ alignSelf: "center" }}>
                  {tf("上次保存：{0}", state.savedAt)}
                </span>
              )}
            </div>
          </>
        )}

        {notice && (
          <div className="alert ok" style={{ marginTop: 10 }}>
            {notice}
          </div>
        )}
        {error && (
          <div className="alert error" style={{ marginTop: 10 }}>
            {error}
          </div>
        )}
      </section>

      {state &&
        categories.map((cat) => (
          <section className="card" key={cat.name}>
            <div className="card-head">
              <span className="card-title">{t(cat.name)}</span>
              <span className="card-hint">{tf("{0} 项", cat.items.length)}</span>
            </div>
            <div className="stack">
              {cat.items.map((it) => (
                <div className="card" key={it.id} style={{ marginBottom: 0 }}>
                  <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", marginBottom: 6 }}>
                    <span className="tag muted mono">{it.id}</span>
                    <strong>{it.title}</strong>
                    <span style={{ flex: 1 }} />
                    <span className={`tag ${STATUS_TONE[it.status]}`}>{t(STATUS_LABEL[it.status])}</span>
                  </div>
                  <div className="muted-cell" style={{ marginBottom: 4 }}>
                    <strong>{t("要求：")}</strong>
                    {it.requirement}
                  </div>
                  <div className="muted-cell" style={{ marginBottom: 8 }}>
                    <strong>{t("核查方法：")}</strong>
                    {it.checkMethod}
                  </div>
                  <div className="form-row" style={{ gap: 8, alignItems: "center" }}>
                    <div className="segmented">
                      {STATUSES.map((s) => (
                        <button
                          key={s}
                          className={it.status === s ? "on" : ""}
                          onClick={() => updateItem(it.id, { status: s })}
                          type="button"
                        >
                          {t(STATUS_LABEL[s])}
                        </button>
                      ))}
                    </div>
                    <input
                      className="input"
                      style={{ flex: "1 1 240px" }}
                      value={it.note}
                      onChange={(e) => updateItem(it.id, { note: e.target.value })}
                      placeholder={t("核查记录（证据、偏差、整改负责人）")}
                    />
                  </div>
                </div>
              ))}
            </div>
          </section>
        ))}
    </div>
  );
}
