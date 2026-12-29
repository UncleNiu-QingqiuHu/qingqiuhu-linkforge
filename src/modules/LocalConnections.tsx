import { useEffect, useMemo, useRef, useState } from "react";
import { localConnections } from "../lib/api";
import type { LocalConnection, LocalConnectionsView } from "../lib/types";
import { t, tf } from "../lib/i18n";

type Tab = "listening" | "active";

const STATE_TONE: Record<string, string> = {
  LISTEN: "info",
  ESTABLISHED: "ok",
  SYN_SENT: "info",
  SYN_RCVD: "info",
  TIME_WAIT: "muted",
  CLOSE_WAIT: "warn",
  FIN_WAIT1: "muted",
  FIN_WAIT2: "muted",
  LAST_ACK: "warn",
  CLOSING: "warn",
  CLOSED: "muted",
  UDP: "muted",
};

function isListening(c: LocalConnection): boolean {
  return c.state === "LISTEN" || (c.protocol.startsWith("udp") && (c.remotePort ?? 0) === 0);
}

function endpoint(addr: string, port: number): string {
  if (addr.includes(":") && !addr.startsWith("[")) return `[${addr}]:${port}`;
  return `${addr}:${port}`;
}

function match(c: LocalConnection, q: string): boolean {
  if (!q) return true;
  const s = q.toLowerCase();
  return [
    c.protocol,
    c.localAddr,
    String(c.localPort),
    c.remoteAddr ?? "",
    c.remotePort != null ? String(c.remotePort) : "",
    c.state,
    c.processName,
    c.pid != null ? String(c.pid) : "",
    c.user,
    c.processPath,
    c.serviceName,
  ]
    .join(" ")
    .toLowerCase()
    .includes(s);
}

export default function LocalConnections() {
  const [view, setView] = useState<LocalConnectionsView | null>(null);
  const [tab, setTab] = useState<Tab>("listening");
  const [query, setQuery] = useState("");
  const [auto, setAuto] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const timer = useRef<number | null>(null);

  async function load() {
    setBusy(true);
    setError("");
    try {
      setView(await localConnections());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  useEffect(() => {
    if (timer.current !== null) {
      window.clearInterval(timer.current);
      timer.current = null;
    }
    if (auto) {
      timer.current = window.setInterval(() => {
        void load();
      }, 5000);
    }
    return () => {
      if (timer.current !== null) window.clearInterval(timer.current);
    };
  }, [auto]);

  const { listening, active, established, processCount } = useMemo(() => {
    const all = view?.connections ?? [];
    const lis = all.filter(isListening);
    const act = all.filter((c) => !isListening(c));
    const pids = new Set<number>();
    for (const c of all) if (c.pid != null) pids.add(c.pid);
    return {
      listening: lis.sort((a, b) => a.localPort - b.localPort || a.protocol.localeCompare(b.protocol)),
      active: act.sort((a, b) => {
        const rank = (s: string) => (s === "ESTABLISHED" ? 0 : s === "CLOSE_WAIT" ? 1 : 2);
        return rank(a.state) - rank(b.state) || a.localPort - b.localPort;
      }),
      established: act.filter((c) => c.state === "ESTABLISHED").length,
      processCount: pids.size,
    };
  }, [view]);

  const rows = useMemo(() => {
    const list = tab === "listening" ? listening : active;
    return list.filter((c) => match(c, query.trim()));
  }, [tab, listening, active, query]);

  return (
    <div className="stack">
      <section className="card">
        <div className="card-head">
          <span className="card-title">{t("本机端口与连接")}</span>
          <span className="card-hint">
            {view ? tf("采集时间 {0}", view.collectedAt) : t("正在采集…")}
          </span>
        </div>

        <div className="muted-cell" style={{ marginBottom: 10 }}>
          {t("数据来自本机连接表（Windows 为 GetExtendedTcpTable / GetExtendedUdpTable，Linux 为 /proc/net，macOS 为 netstat）；部分系统进程的路径与用户需要管理员权限才能读取，未提权时对应字段为空属正常现象。")}
        </div>

        <div className="form-row">
          <div className="field" style={{ flex: "1 1 240px" }}>
            <label htmlFor="conn-search">{t("筛选（端口 / 地址 / 进程 / PID / 用户）")}</label>
            <input
              id="conn-search"
              className="input mono"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="443 / chrome / 8080 / 127.0.0.1"
            />
          </div>
          <div className="segmented" style={{ alignSelf: "flex-end" }}>
            <button
              className={tab === "listening" ? "on" : ""}
              onClick={() => setTab("listening")}
              type="button"
            >
              {tf("监听端口 {0}", listening.length)}
            </button>
            <button
              className={tab === "active" ? "on" : ""}
              onClick={() => setTab("active")}
              type="button"
            >
              {tf("活动连接 {0}", active.length)}
            </button>
          </div>
          <label style={{ display: "flex", alignItems: "center", gap: 6, alignSelf: "flex-end", height: 32, fontSize: 13 }}>
            <input type="checkbox" checked={auto} onChange={(e) => setAuto(e.target.checked)} />
            {t("每 5 秒自动刷新")}
          </label>
          <button className="btn primary" onClick={() => void load()} disabled={busy} type="button" style={{ alignSelf: "flex-end" }}>
            {busy ? t("采集中…") : t("刷新")}
          </button>
        </div>

        {error && (
          <div className="alert error" style={{ marginTop: 12 }}>
            {error}
          </div>
        )}

        {view && !view.supported && (
          <div className="alert warn" style={{ marginTop: 12 }}>
            {t("当前平台暂不支持本机端口与连接采集。")}
          </div>
        )}

        {view && view.warnings.length > 0 && (
          <div className="stack" style={{ marginTop: 12 }}>
            {view.warnings.map((w) => (
              <div className="alert warn" key={w}>
                {w}
              </div>
            ))}
          </div>
        )}

        {view && (
          <div className="result-grid" style={{ marginTop: 12 }}>
            <div className="cell">
              <span className="cell-k">{t("监听端口")}</span>
              <span className="cell-v mono">{listening.length}</span>
            </div>
            <div className="cell">
              <span className="cell-k">{t("活动连接")}</span>
              <span className="cell-v mono">{active.length}</span>
            </div>
            <div className="cell">
              <span className="cell-k">{t("已建立连接")}</span>
              <span className="cell-v mono">{established}</span>
            </div>
            <div className="cell">
              <span className="cell-k">{t("涉及进程")}</span>
              <span className="cell-v mono">{processCount}</span>
            </div>
          </div>
        )}
      </section>

      {view && (
        <section className="card">
          <div className="card-head">
            <span className="card-title">
              {tab === "listening" ? t("监听端口与对应服务") : t("正在建立的连接")}
            </span>
            <span className="card-hint">{tf("显示 {0} 条", rows.length)}</span>
          </div>

          {rows.length === 0 ? (
            <div className="empty">
              {query.trim() ? t("没有匹配筛选条件的记录。") : t("暂无记录。")}
            </div>
          ) : tab === "listening" ? (
            <table className="table">
              <thead>
                <tr>
                  <th>{t("协议")}</th>
                  <th>{t("本地地址")}</th>
                  <th>{t("服务")}</th>
                  <th>{t("进程")}</th>
                  <th>PID</th>
                  <th>{t("用户")}</th>
                  <th>{t("进程路径")}</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((c, i) => (
                  <tr key={`${c.protocol}-${c.localAddr}-${c.localPort}-${c.pid ?? 0}-${i}`}>
                    <td>
                      <span className="tag">{c.protocol}</span>
                    </td>
                    <td className="mono">{endpoint(c.localAddr, c.localPort)}</td>
                    <td title={c.serviceDesc || undefined}>
                      {c.serviceName ? c.serviceName : <span className="muted-cell">—</span>}
                    </td>
                    <td className="mono">{c.processName || "—"}</td>
                    <td className="mono">{c.pid ?? "—"}</td>
                    <td>{c.user || "—"}</td>
                    <td className="mono" style={{ maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={c.processPath || undefined}>
                      {c.processPath || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>{t("协议")}</th>
                  <th>{t("本地地址")}</th>
                  <th>{t("远端地址")}</th>
                  <th>{t("状态")}</th>
                  <th>{t("远端服务")}</th>
                  <th>{t("进程")}</th>
                  <th>PID</th>
                  <th>{t("用户")}</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((c, i) => (
                  <tr key={`${c.protocol}-${c.localAddr}-${c.localPort}-${c.remoteAddr ?? ""}-${c.remotePort ?? 0}-${c.pid ?? 0}-${i}`}>
                    <td>
                      <span className="tag">{c.protocol}</span>
                    </td>
                    <td className="mono">{endpoint(c.localAddr, c.localPort)}</td>
                    <td className="mono">
                      {c.remoteAddr && c.remotePort != null
                        ? endpoint(c.remoteAddr, c.remotePort)
                        : "—"}
                    </td>
                    <td>
                      <span className={`tag ${STATE_TONE[c.state] ?? "muted"}`}>{c.state}</span>
                    </td>
                    <td title={c.serviceDesc || undefined}>
                      {c.serviceName ? c.serviceName : <span className="muted-cell">—</span>}
                    </td>
                    <td className="mono">{c.processName || "—"}</td>
                    <td className="mono">{c.pid ?? "—"}</td>
                    <td>{c.user || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      )}
    </div>
  );
}
