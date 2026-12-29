import { useState } from "react";
import { subnetCalc, subnetCalcV6, subnetFromCidr, subnetSubdivide } from "../lib/api";
import type { SubnetCalcResult, SubnetV6Result } from "../lib/types";

import { t, tf } from "../lib/i18n";
type Mode = "prefix" | "netmask";

const PRESETS = ["192.168.1.10/24", "10.20.30.40/22", "172.16.5.9/255.255.0.0", "203.0.113.7/30"];
const PRESETS_V6 = ["2001:db8::1/64", "fd00:10::1/48", "fe80::1/64", "2408:8000::1/32"];

export default function SubnetCalc() {
  const [family, setFamily] = useState<"v4" | "v6">("v4");
  const [ip, setIp] = useState("192.168.1.10");
  const [mode, setMode] = useState<Mode>("prefix");
  const [prefix, setPrefix] = useState("24");
  const [netmask, setNetmask] = useState("255.255.255.0");
  const [result, setResult] = useState<SubnetCalcResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const [v6ip, setV6ip] = useState("2001:db8::1");
  const [v6prefix, setV6prefix] = useState("64");
  const [resultV6, setResultV6] = useState<SubnetV6Result | null>(null);
  const [errorV6, setErrorV6] = useState("");
  const [busyV6, setBusyV6] = useState(false);

  const [parent, setParent] = useState("192.168.1.0/24");
  const [child, setChild] = useState("26");
  const [tree, setTree] = useState("");

  async function runV6(combo?: string) {
    setBusyV6(true);
    setErrorV6("");
    try {
      const raw = (combo ?? v6ip).trim();
      const p = raw.includes("/") ? null : Number(v6prefix);
      if (p !== null && (!Number.isInteger(p) || p < 0 || p > 128)) {
        throw new Error(t("IPv6 前缀长度须在 0–128 之间。"));
      }
      const r = await subnetCalcV6(raw, p);
      if (combo) {
        const [addr, pf] = combo.split("/");
        setV6ip(addr);
        if (pf) setV6prefix(pf);
      }
      setResultV6(r);
    } catch (e) {
      setResultV6(null);
      setErrorV6(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyV6(false);
    }
  }

  async function run() {
    setBusy(true);
    setError("");
    try {
      const p = mode === "prefix" ? Number(prefix) : null;
      if (p !== null && (!Number.isInteger(p) || p < 0 || p > 32)) {
        throw new Error(t("前缀长度须在 0–32 之间。"));
      }
      const r = await subnetCalc(ip, p, mode === "netmask" ? netmask : null);
      setResult(r);
    } catch (e) {
      setResult(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function runCombo(text: string) {
    setBusy(true);
    setError("");
    try {
      setResult(await subnetFromCidr(text));
    } catch (e) {
      setResult(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function runSubdivide() {
    setError("");
    setTree("");
    try {
      const c = Number(child);
      if (!Number.isInteger(c) || c < 0 || c > 32) throw new Error(t("子网前缀须在 0–32 之间。"));
      setTree(await subnetSubdivide(parent, c, 64));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  return (
    <div className="stack">
      <section className="card">
        <div className="card-head">
          <span className="card-title">{t("按主机地址计算所属网段")}</span>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <div className="segmented">
              <button className={family === "v4" ? "on" : ""} onClick={() => setFamily("v4")} type="button">
                IPv4
              </button>
              <button className={family === "v6" ? "on" : ""} onClick={() => setFamily("v6")} type="button">
                IPv6
              </button>
            </div>
            {family === "v4" && (
              <div className="segmented">
                <button className={mode === "prefix" ? "on" : ""} onClick={() => setMode("prefix")} type="button">
                  {t("前缀")}
                </button>
                <button className={mode === "netmask" ? "on" : ""} onClick={() => setMode("netmask")} type="button">
                  {t("点分掩码")}
                </button>
              </div>
            )}
          </div>
        </div>

        {family === "v4" ? (
          <>
            <div className="form-row">
              <div className="field" style={{ flex: "1 1 200px" }}>
                <label htmlFor="ip">{t("IPv4 地址")}</label>
                <input
                  id="ip"
                  className="input mono"
                  value={ip}
                  onChange={(e) => setIp(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && void run()}
                  placeholder="192.168.1.10"
                />
              </div>

              {mode === "prefix" ? (
                <div className="field" style={{ width: 110 }}>
                  <label htmlFor="prefix">{t("前缀长度")}</label>
                  <input
                    id="prefix"
                    className="input mono"
                    value={prefix}
                    onChange={(e) => setPrefix(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && void run()}
                    placeholder="24"
                  />
                </div>
              ) : (
                <div className="field" style={{ flex: "1 1 180px" }}>
                  <label htmlFor="mask">{t("子网掩码")}</label>
                  <input
                    id="mask"
                    className="input mono"
                    value={netmask}
                    onChange={(e) => setNetmask(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && void run()}
                    placeholder="255.255.255.0"
                  />
                </div>
              )}

              <button className="btn primary" onClick={() => void run()} disabled={busy} type="button">
                {busy ? t("计算中…") : t("计算")}
              </button>
            </div>

            <div className="form-row" style={{ marginTop: 12, gap: 8 }}>
              {PRESETS.map((p) => (
                <button
                  key={p}
                  className="btn"
                  style={{ height: 26, padding: "0 10px", fontSize: 12, fontFamily: "var(--mono)" }}
                  onClick={() => void runCombo(p)}
                  type="button"
                >
                  {p}
                </button>
              ))}
            </div>

            {error && (
              <div className="alert error" style={{ marginTop: 14 }}>
                {error}
              </div>
            )}
          </>
        ) : (
          <>
            <div className="form-row">
              <div className="field" style={{ flex: "1 1 280px" }}>
                <label htmlFor="v6ip">{t("IPv6 地址或 CIDR")}</label>
                <input
                  id="v6ip"
                  className="input mono"
                  value={v6ip}
                  onChange={(e) => setV6ip(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && void runV6()}
                  placeholder="2001:db8::1 或 2001:db8::1/64"
                />
              </div>
              <div className="field" style={{ width: 150 }}>
                <label htmlFor="v6prefix">{t("前缀长度 (0–128)")}</label>
                <input
                  id="v6prefix"
                  className="input mono"
                  value={v6prefix}
                  onChange={(e) => setV6prefix(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && void runV6()}
                  placeholder="64"
                />
              </div>
              <button className="btn primary" onClick={() => void runV6()} disabled={busyV6} type="button">
                {busyV6 ? t("计算中…") : t("计算")}
              </button>
            </div>

            <div className="form-row" style={{ marginTop: 12, gap: 8 }}>
              {PRESETS_V6.map((p) => (
                <button
                  key={p}
                  className="btn"
                  style={{ height: 26, padding: "0 10px", fontSize: 12, fontFamily: "var(--mono)" }}
                  onClick={() => void runV6(p)}
                  type="button"
                >
                  {p}
                </button>
              ))}
            </div>

            <div className="muted-cell" style={{ marginTop: 10 }}>
              {t("IPv6 没有广播地址，网络地址保留为子网路由器任播；输入带 /前缀 时以输入为准。")}
            </div>

            {errorV6 && (
              <div className="alert error" style={{ marginTop: 14 }}>
                {errorV6}
              </div>
            )}
          </>
        )}
      </section>

      {family === "v4" && result && (
        <section className="card">
          <div className="card-head">
            <span className="card-title">{t("计算结果")}</span>
            <span className="card-hint">{tf("输入 {0}", result.inputInterface)}</span>
          </div>
          <div className="result-grid">
            <Cell k={t("网络地址 (CIDR)")} v={result.networkCidr} em />
            <Cell k={t("网络地址")} v={result.networkAddress} />
            <Cell k={t("广播地址")} v={result.broadcastAddress} />
            <Cell k={t("子网掩码")} v={result.netmask} />
            <Cell k={t("反掩码 (wildcard)")} v={result.wildcardMask} />
            <Cell k={t("前缀长度")} v={`/${result.prefixLen}`} />
            <Cell k={t("地址总数")} v={result.totalAddresses.toLocaleString()} />
            <Cell k={t("可用主机数")} v={result.usableHosts.toLocaleString()} em />
            <Cell k={t("首个可用地址")} v={result.firstHost} />
            <Cell k={t("末个可用地址")} v={result.lastHost} />
            <Cell k={t("网段属性")} v={result.scopeNote} note />
            <Cell k={t("输入地址角色")} v={result.hostRoleNote} note />
          </div>
        </section>
      )}

      {family === "v6" && resultV6 && (
        <section className="card">
          <div className="card-head">
            <span className="card-title">{t("IPv6 计算结果")}</span>
            <span className="card-hint">{tf("输入 {0}", resultV6.inputInterface)}</span>
          </div>
          <div className="result-grid">
            <Cell k={t("网络地址 (CIDR)")} v={resultV6.networkCidr} em />
            <Cell k={t("网络地址")} v={resultV6.networkAddress} />
            <Cell k={t("末地址")} v={resultV6.lastAddress} />
            <Cell k={t("前缀长度")} v={`/${resultV6.prefixLen}`} />
            <Cell k={t("地址总数")} v={resultV6.totalAddresses} />
            <Cell k={t("可用地址数")} v={resultV6.usableHosts} em />
            <Cell k={t("网段属性")} v={resultV6.scopeNote} note />
            <Cell k={t("输入地址角色")} v={resultV6.hostRoleNote} note />
          </div>
        </section>
      )}

      {family === "v4" && (
      <section className="card">
        <div className="card-head">
          <span className="card-title">{t("等长子网划分")}</span>
          <span className="card-hint">{t("最多列出 64 条")}</span>
        </div>
        <div className="form-row">
          <div className="field" style={{ flex: "1 1 220px" }}>
            <label htmlFor="parent">{t("父网 CIDR")}</label>
            <input
              id="parent"
              className="input mono"
              value={parent}
              onChange={(e) => setParent(e.target.value)}
              placeholder="192.168.1.0/24"
            />
          </div>
          <div className="field" style={{ width: 130 }}>
            <label htmlFor="child">{t("子网前缀")}</label>
            <input
              id="child"
              className="input mono"
              value={child}
              onChange={(e) => setChild(e.target.value)}
              placeholder="26"
            />
          </div>
          <button className="btn" onClick={() => void runSubdivide()} type="button">
{t("划分")}
          </button>
        </div>
        <div style={{ marginTop: 14 }}>
          {tree ? <pre className="pre">{tree}</pre> : <div className="empty">{t("填写父网与目标前缀后点击「划分」")}</div>}
        </div>
      </section>
      )}
    </div>
  );
}

function Cell({ k, v, em, note }: { k: string; v: string; em?: boolean; note?: boolean }) {
  return (
    <div className="cell">
      <span className="cell-k">{k}</span>
      <span className={`cell-v${em ? " em" : ""}${note ? " cell-note" : ""}`}>{v}</span>
    </div>
  );
}
