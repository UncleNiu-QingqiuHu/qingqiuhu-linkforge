import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { hostNetworkInfo, isTauri, publicIpProbe } from "../lib/api";
import type { HostNetworkInfo, NetInterface, PublicIpSource } from "../lib/types";
import { t, tf } from "../lib/i18n";

/** 前缀长度转点分十进制掩码（与后端 netif::scope_of 一致：非法前缀按 /24 处理）。 */
function normalizePrefix(prefixLen: number): number {
  const n = Number.isFinite(prefixLen) ? Math.trunc(prefixLen) : 24;
  return n >= 1 && n <= 32 ? n : 24;
}

function maskOf(prefixLen: number): string {
  const len = normalizePrefix(prefixLen);
  const mask = (0xffffffff << (32 - len)) >>> 0;
  return [24, 16, 8, 0].map((shift) => (mask >>> shift) & 255).join(".");
}

function scopeOf(ip: string, prefixLen: number): string {
  const parts = ip.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return "—";
  }
  const len = normalizePrefix(prefixLen);
  const value = ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
  const mask = (0xffffffff << (32 - len)) >>> 0;
  const net = (value & mask) >>> 0;
  const addr = [24, 16, 8, 0].map((shift) => (net >>> shift) & 255).join(".");
  return `${addr}/${len}`;
}

/** 汇总公网多源结果：按出现次数取主地址，并列出不同出口地址。 */
function summarizePublicIps(sources: PublicIpSource[]) {
  const ok = sources.filter((s) => !!s.ip);
  const counts = new Map<string, number>();
  for (const s of ok) {
    const ip = s.ip as string;
    counts.set(ip, (counts.get(ip) ?? 0) + 1);
  }
  const ranked = [...counts.entries()].sort((a, b) => b[1] - a[1]);
  return {
    okCount: ok.length,
    total: sources.length,
    distinct: ranked,
    primary: ranked[0]?.[0] ?? null,
    multiple: ranked.length > 1,
  };
}

function buildPlainText(info: HostNetworkInfo | null, sources: PublicIpSource[] | null): string {
  const lines: string[] = ["当前主机与出口", ""];
  if (info) {
    lines.push(`主机名：${info.hostname}`);
    if (info.defaultGateway) lines.push(`默认网关：${info.defaultGateway}`);
    lines.push("");
    lines.push("【本机 IPv4 接口（每条为地址 + 掩码）】");
    if (info.interfaces.length === 0) lines.push("（未枚举到 IPv4 接口）");
    info.interfaces.forEach((it, i) => {
      const flags = [it.isLoopback ? "回环" : "", !it.isUp ? "未启用" : ""].filter(Boolean).join("，");
      lines.push(`${i + 1}. ${it.name}${flags ? `（${flags}）` : ""}`);
      lines.push(`   MAC: ${it.mac ?? "—"}`);
      lines.push(`   IPv4 / 掩码: ${it.ip} / ${maskOf(it.prefixLen)}`);
      lines.push(`   所属网段: ${scopeOf(it.ip, it.prefixLen)}`);
      lines.push(`   默认网关: ${it.gateways.length ? it.gateways.join(", ") : "—"}`);
      lines.push(`   DNS 服务器: ${it.dnsServers.length ? it.dnsServers.join(", ") : "—"}`);
    });
    lines.push("");
  }
  if (sources && sources.length > 0) {
    const sum = summarizePublicIps(sources);
    lines.push("【公网 IPv4（多源查询，仅供参考）】");
    lines.push(`地址：${sum.primary ?? "未获取到"}`);
    for (const s of sources) {
      lines.push(
        s.ip
          ? `   - ${s.name}: ${s.ip}${s.location ? `（${s.location}）` : ""}（${s.elapsedMs} ms）`
          : `   - ${s.name}: 失败 ${s.error}（${s.elapsedMs} ms）`,
      );
    }
    lines.push("");
  }
  if (info) {
    lines.push("【代理摘要（环境变量 / 系统代理）】");
    lines.push(
      `环境变量：${
        info.proxy.env.length
          ? info.proxy.env.map((e) => `${e.name}=${e.value}`).join("；")
          : "未设置代理环境变量"
      }`,
    );
    const sys = info.proxy.system;
    if (sys.available && sys.enabled) {
      lines.push(`系统代理：${sys.server || sys.pacUrl || "自动检测代理设置"}`);
      if (sys.bypass) lines.push(`绕过列表：${sys.bypass}`);
      if (sys.pacUrl && sys.server) lines.push(`PAC：${sys.pacUrl}`);
      if (sys.autoDetect) lines.push("自动检测：已启用");
    } else {
      lines.push(`系统代理：${sys.note || "直接访问（没有代理服务器）"}`);
    }
    lines.push(`来源：${sys.source}`);
    lines.push("");
    lines.push("说明：");
    for (const n of info.notes) lines.push(`- ${n}`);
  }
  return lines.join("\n");
}

export default function HostNetworkCard() {
  const [info, setInfo] = useState<HostNetworkInfo | null>(null);
  const [sources, setSources] = useState<PublicIpSource[] | null>(null);
  const [loadingInfo, setLoadingInfo] = useState(true);
  const [loadingIp, setLoadingIp] = useState(true);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const startedRef = useRef(false);

  const loadLocal = useCallback(async () => {
    setLoadingInfo(true);
    try {
      setInfo(await hostNetworkInfo());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoadingInfo(false);
    }
  }, []);

  const loadIp = useCallback(async () => {
    setLoadingIp(true);
    try {
      setSources(await publicIpProbe());
    } catch {
      setSources([]);
    } finally {
      setLoadingIp(false);
    }
  }, []);

  useEffect(() => {
    // React.StrictMode 下 effect 会执行两次，这里只允许首轮发起查询
    if (startedRef.current) return;
    startedRef.current = true;
    void loadLocal();
    void loadIp();
  }, [loadLocal, loadIp]);

  const refresh = useCallback(() => {
    setError("");
    void loadLocal();
    void loadIp();
  }, [loadLocal, loadIp]);

  const summary = useMemo(() => summarizePublicIps(sources ?? []), [sources]);

  async function copyAll() {
    try {
      await navigator.clipboard.writeText(buildPlainText(info, sources));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setError(t("复制失败，请检查剪贴板权限。"));
    }
  }

  const busy = loadingInfo || loadingIp;

  const collapsedSummary = [
    info?.hostname ?? "",
    info?.defaultGateway ? tf("默认网关 {0}", info.defaultGateway) : "",
    summary.primary ? tf("公网 {0}", summary.primary) : "",
  ]
    .filter(Boolean)
    .join(" · ");

  return (
    <section className={`card hn-card${collapsed ? " hn-collapsed" : ""}`}>
      <div className="card-head hn-head">
        <span className="card-title">{t("本机网络配置")}</span>
        <span className="card-hint">
          {collapsed && collapsedSummary
            ? collapsedSummary
            : t("主机名、IPv4 接口、网关、DNS、公网出口与代理摘要")}
        </span>
        <div className="hn-actions">
          <button
            className="btn hn-toggle"
            type="button"
            onClick={() => setCollapsed((v) => !v)}
            aria-expanded={!collapsed}
          >
            <span className="hn-caret" aria-hidden="true">
              {collapsed ? "▸" : "▾"}
            </span>
            {collapsed ? t("展开") : t("收起")}
          </button>
          <button className="btn" type="button" onClick={refresh} disabled={busy}>
            {busy ? t("刷新中…") : t("刷新")}
          </button>
          <button className="btn" type="button" onClick={() => void copyAll()} disabled={!info && !sources}>
            {copied ? t("已复制") : t("复制全部")}
          </button>
        </div>
      </div>

      {!collapsed && (
        <>
        {!isTauri && (
          <div className="hn-preview-note">
            {t("浏览器预览模式（未连接 Rust 后端）：以下为示例数据，真实内容请在桌面应用中查看。")}
          </div>
        )}

        {error && (
          <div className="alert error" style={{ marginBottom: 10 }}>
            {error}
          </div>
        )}

        <div className="hn-host">
          <span className="hn-k">{t("主机名")}</span>
          <span className="mono hn-host-v">
            {info ? info.hostname : loadingInfo ? t("读取中…") : "—"}
          </span>
          {info && (
            <span className="hn-meta">
              {[
                tf("{0} 个接口", info.interfaces.length),
                info.generatedAt ? tf("采集于 {0}", info.generatedAt) : "",
                info.defaultGateway ? tf("默认网关 {0}", info.defaultGateway) : "",
              ]
                .filter(Boolean)
                .join(" · ")}
            </span>
          )}
        </div>

        <div className="hn-sec">
          <div className="hn-sec-title">
            <span>{t("本机 IPv4 接口")}</span>
            <span className="hn-sec-sub">
              {t("地址 + 掩码 · 默认网关 · DNS（来自系统适配器配置）")}
            </span>
          </div>
          {!info ? (
            loadingInfo ? (
              <div className="hn-inline-load">
                <span className="spin" /> {t("正在读取本机接口…")}
              </div>
            ) : null
          ) : info.interfaces.length === 0 ? (
            <div className="empty">{t("未枚举到 IPv4 接口")}</div>
          ) : (
            <div className="hn-ifaces">
              {info.interfaces.map((it, i) => (
                <IfaceRow key={`${it.name}-${it.ip}-${i}`} index={i + 1} item={it} />
              ))}
            </div>
          )}
        </div>

        <div className="hn-sec">
          <div className="hn-sec-title">
            <span>{t("公网 IPv4")}</span>
            <span className="hn-sec-sub">{t("多源并发查询，仅供参考")}</span>
            {loadingIp && (
              <span className="hn-querying">
                <span className="spin" /> {t("查询中…")}
              </span>
            )}
          </div>
          {sources === null ? (
            loadingIp ? (
              <div className="hn-inline-load">
                <span className="spin" /> {t("正在查询公网地址…")}
              </div>
            ) : null
          ) : (
            <>
              <div className="hn-host">
                <span className="hn-k">{t("地址")}</span>
                <span className="mono hn-host-v">{summary.primary ?? "—"}</span>
                {summary.multiple && (
                  <span className="tag warn">
                    {tf("存在 {0} 个不同出口地址", summary.distinct.length)}
                  </span>
                )}
                {summary.okCount === 0 && (
                  <span className="hn-meta">
                    {t("所有查询源均失败，请检查外网连通性或代理设置")}
                  </span>
                )}
                {summary.okCount > 0 && (
                  <span className="hn-meta">{tf("{0}/{1} 个源查询成功", summary.okCount, summary.total)}</span>
                )}
              </div>
              <div className="hn-src-list">
                {sources.map((s) => (
                  <div className="hn-src-row" key={s.name}>
                    <span className="hn-src-name">{s.name}</span>
                    {s.ip ? (
                      <span className="mono hn-src-ip">
                        {s.ip}
                        {s.location ? `（${s.location}）` : ""}
                      </span>
                    ) : (
                      <span className="hn-src-err" title={s.url}>
                        {s.error || t("查询失败")}
                      </span>
                    )}
                    <span className="hn-src-ms mono">{s.elapsedMs} ms</span>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>

        <div className="hn-sec">
          <div className="hn-sec-title">
            <span>{t("代理摘要")}</span>
            <span className="hn-sec-sub">{t("环境变量 / 系统代理（WinHTTP）")}</span>
          </div>
          {!info ? (
            loadingInfo ? (
              <div className="hn-inline-load">
                <span className="spin" /> {t("正在读取代理配置…")}
              </div>
            ) : null
          ) : (
            <div className="hn-kv">
              <span className="k">{t("环境变量")}</span>
              <span>
                {info.proxy.env.length === 0 ? (
                  <span className="hn-none">{t("未设置代理环境变量")}</span>
                ) : (
                  info.proxy.env.map((e) => (
                    <code className="hn-env" key={e.name}>
                      {e.name}={e.value}
                    </code>
                  ))
                )}
              </span>
              <span className="k">{t("系统代理")}</span>
              <span>
                {!info.proxy.system.available ? (
                  <span className="hn-none">{info.proxy.system.note || t("未提供")}</span>
                ) : info.proxy.system.enabled ? (
                  <>
                    <span className="mono">
                      {info.proxy.system.server ||
                        info.proxy.system.pacUrl ||
                        t("自动检测代理设置")}
                    </span>
                    {info.proxy.system.pacUrl && info.proxy.system.server && (
                      <div className="hn-meta">{tf("PAC：{0}", info.proxy.system.pacUrl)}</div>
                    )}
                    {info.proxy.system.bypass && (
                      <div className="hn-meta">{tf("绕过列表：{0}", info.proxy.system.bypass)}</div>
                    )}
                    {info.proxy.system.autoDetect && (
                      <div className="hn-meta">{t("已启用自动检测设置")}</div>
                    )}
                  </>
                ) : (
                  <span>{info.proxy.system.note || t("直接访问（没有代理服务器）")}</span>
                )}
                <div className="hn-meta">
                  {tf("来源：{0}", info.proxy.system.source)}
                </div>
              </span>
            </div>
          )}
        </div>

        {info && info.notes.length > 0 && (
          <ul className="hn-notes">
            {info.notes.map((n) => (
              <li key={n}>{t(n)}</li>
            ))}
          </ul>
        )}
        </>
      )}
    </section>
  );
}

function IfaceRow({ index, item }: { index: number; item: NetInterface }) {
  const gateways = item.gateways ?? [];
  const dns = item.dnsServers ?? [];
  return (
    <div className="hn-iface">
      <div className="hn-iface-head">
        <span className="mono hn-iface-idx">{index}.</span>
        <span className="hn-iface-name">{item.name}</span>
        {item.hasGateway && <span className="tag ok">{t("默认路由")}</span>}
        {!item.isUp && <span className="tag muted">{t("未启用")}</span>}
        {item.isLoopback && <span className="tag muted">{t("回环")}</span>}
      </div>
      <div className="hn-kv">
        <span className="k">MAC</span>
        <span className="mono">{item.mac ?? "—"}</span>
        <span className="k">{t("IPv4 / 掩码")}</span>
        <span className="mono">
          {item.ip} / {maskOf(item.prefixLen)}
        </span>
        <span className="k">{t("所属网段")}</span>
        <span className="mono">{scopeOf(item.ip, item.prefixLen)}</span>
        <span className="k">{t("默认网关")}</span>
        <span className="mono">{gateways.length ? gateways.join(", ") : "—"}</span>
        <span className="k">{t("DNS 服务器")}</span>
        <span className="mono">{dns.length ? dns.join(", ") : "—"}</span>
      </div>
    </div>
  );
}
