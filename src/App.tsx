import { useEffect, useState } from "react";
import type { CSSProperties, PointerEvent as ReactPointerEvent, ReactNode } from "react";
import AiPanel from "./components/AiPanel";
import Sidebar from "./components/Sidebar";
import { appInfo, isTauri } from "./lib/api";
import type { AppInfo } from "./lib/types";
import SubnetCalc from "./modules/SubnetCalc";
import NetworkDiag from "./modules/NetworkDiag";
import PathDns from "./modules/PathDns";
import LocalConnections from "./modules/LocalConnections";
import IpMacScan from "./modules/IpMacScan";
import PortScan from "./modules/PortScan";
import CertCenter from "./modules/CertCenter";
import WebExposure from "./modules/WebExposure";
import BaselineCheck from "./modules/BaselineCheck";
import CodeSign from "./modules/CodeSign";
import About from "./modules/About";
import License from "./modules/License";
import { t, tf, setLang, useLang } from "./lib/i18n";
import { downloadPercent, useUpdaterStatus } from "./lib/updater";
import { THEMES, applyTheme, loadTheme } from "./lib/theme";
import type { Theme } from "./lib/theme";

interface ModuleView {
  /** 中文原文，渲染时再取词，避免模块加载时就把语言写死 */
  title: string;
  desc: string;
  render: () => ReactNode;
}

const VIEWS: Record<string, ModuleView> = {
  network: {
    title: "网络诊断",
    desc: "连通性、时延、丢包与端口可达性",
    render: () => <NetworkDiag />,
  },
  pathDns: {
    title: "路径与 DNS 诊断",
    desc: "逐跳路径与 MTU 探测、DNS 记录查询与多解析器对比",
    render: () => <PathDns />,
  },
  connections: {
    title: "本机连接",
    desc: "本机监听端口、活动连接与对应服务、进程详情",
    render: () => <LocalConnections />,
  },
  subnet: {
    title: "子网计算",
    desc: "IPv4 网段推导、可用主机区间与等长划分",
    render: () => <SubnetCalc />,
  },
  ipMacScan: {
    title: "IP 与 MAC 扫描",
    desc: "网段并发探活、ARP 邻居表、厂商识别与 IP-MAC 对照",
    render: () => <IpMacScan />,
  },
  portScan: {
    title: "端口扫描",
    desc: "RustScan / Nmap / fscan 组合扫描与详细说明报告",
    render: () => <PortScan />,
  },
  certCenter: {
    title: "证书管理",
    desc: "证书链检查、私有 CA 签发与 ACME 证书管理",
    render: () => <CertCenter />,
  },
  webExposure: {
    title: "Web 暴露面",
    desc: "安全响应头、Cookie 属性、技术指纹与敏感路径探测",
    render: () => <WebExposure />,
  },
  baseline: {
    title: "基线核查",
    desc: "等保 2.0 三级 / ISO 27001 结构化核查清单与报告导出",
    render: () => <BaselineCheck />,
  },
  codeSign: {
    title: "数字签名",
    desc: "Authenticode 签名、RFC 3161 时间戳与批量验签",
    render: () => <CodeSign />,
  },
  about: {
    title: "关于",
    desc: "版本、作者与运行环境",
    render: () => <About />,
  },
  license: {
    title: "许可",
    desc: "开源许可全文",
    render: () => <License />,
  },
};

/** 可拖动布局的宽度范围与本地存储键：用户拖完记在本地，下次启动沿用。 */
const SIDEBAR_DEFAULT = 236;
const SIDEBAR_MIN = 180;
const SIDEBAR_MAX = 420;
const AI_DEFAULT = 560;
const AI_MIN = 320;
const AI_MAX = 760;
const SIDEBAR_WIDTH_KEY = "qqhu.sidebarWidth";
const AI_WIDTH_KEY = "qqhu.aiWidth.v3";

function clampWidth(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, Math.round(value)));
}

function readWidth(key: string, fallback: number, min: number, max: number): number {
  try {
    const raw = localStorage.getItem(key);
    const n = raw ? Number(raw) : NaN;
    return Number.isFinite(n) ? clampWidth(n, min, max) : fallback;
  } catch {
    return fallback;
  }
}

export default function App() {
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [fatal, setFatal] = useState("");
  const [active, setActive] = useState("network");
  // 右侧 AI 面板默认收起，需要时点右上角按钮展开
  const [aiOpen, setAiOpen] = useState(false);
  const [sidebarW, setSidebarW] = useState(() =>
    readWidth(SIDEBAR_WIDTH_KEY, SIDEBAR_DEFAULT, SIDEBAR_MIN, SIDEBAR_MAX),
  );
  const [aiW, setAiW] = useState(() => readWidth(AI_WIDTH_KEY, AI_DEFAULT, AI_MIN, AI_MAX));
  const [dragging, setDragging] = useState<null | "sidebar" | "ai">(null);
  const [theme, setTheme] = useState<Theme>(() => loadTheme());
  // 订阅语言：切换语言时整棵树重渲染，所有 t() 重新取词
  const lang = useLang();
  const [update] = useUpdaterStatus();

  useEffect(() => {
    applyTheme(theme);
  }, [theme]);

  useEffect(() => {
    try {
      localStorage.setItem(SIDEBAR_WIDTH_KEY, String(sidebarW));
    } catch {
      // 存储不可用只影响下次是否记住，不影响本次宽度
    }
  }, [sidebarW]);

  useEffect(() => {
    try {
      localStorage.setItem(AI_WIDTH_KEY, String(aiW));
    } catch {
      // 同上
    }
  }, [aiW]);

  /**
   * 拖动分隔条调整列宽：侧栏向右拖变宽，AI 面板向左拖变宽；
   * 移动与抬起挂到 window 上，指针移出分隔条也不会丢事件。
   */
  function startResize(kind: "sidebar" | "ai", e: ReactPointerEvent<HTMLDivElement>) {
    if (e.button !== 0) return;
    e.preventDefault();
    const startX = e.clientX;
    const startW = kind === "sidebar" ? sidebarW : aiW;
    setDragging(kind);
    document.body.classList.add("col-resizing");
    const onMove = (ev: PointerEvent) => {
      const delta = ev.clientX - startX;
      if (kind === "sidebar") {
        setSidebarW(clampWidth(startW + delta, SIDEBAR_MIN, SIDEBAR_MAX));
      } else {
        // 给中间主区至少留 420px，窄窗口下拖动不会把主区挤没
        const viewportMax = Math.max(AI_MIN, window.innerWidth - sidebarW - 420);
        setAiW(clampWidth(startW - delta, AI_MIN, Math.min(AI_MAX, viewportMax)));
      }
    };
    const onUp = () => {
      setDragging(null);
      document.body.classList.remove("col-resizing");
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
    window.addEventListener("pointercancel", onUp);
  }

  useEffect(() => {
    appInfo()
      .then((i) => {
        setInfo(i);
        if (!i.modules.some((m) => m.key === "network")) {
          setActive(i.modules[0]?.key ?? "network");
        }
      })
      .catch((e) => setFatal(e instanceof Error ? e.message : String(e)));
  }, []);

  if (fatal) {
    return (
      <div className="loading" style={{ flexDirection: "column", gap: 8 }}>
        <div style={{ color: "var(--danger)" }}>
          {t("初始化失败：")}
          {fatal}
        </div>
      </div>
    );
  }

  if (!info) {
    return (
      <div className="loading">
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span className="spin" />
          <span>{t("正在读取运行环境…")}</span>
        </div>
      </div>
    );
  }

  const modules = info.modules;
  const view = VIEWS[active] ?? VIEWS.network;
  const currentTheme = THEMES.find((item) => item.id === theme) ?? THEMES[0];
  const cycleTheme = () => {
    const idx = THEMES.findIndex((item) => item.id === theme);
    setTheme(THEMES[(idx + 1) % THEMES.length].id);
  };
  const activeLabel = t(modules.find((m) => m.key === active)?.label ?? view.title);

  // 顶栏更新提示：发现新版本、下载中、已就绪与安装中才出现，点击跳到「关于」查看详情。
  const updateNotice = (() => {
    if (update.phase === "available" && update.version) {
      return tf("发现新版本 v{0}", update.version);
    }
    if (update.phase === "downloading") {
      const pct = downloadPercent(update);
      return pct !== null ? tf("正在下载更新 {0}%", pct) : t("正在下载更新");
    }
    if (update.phase === "ready" && update.version) {
      return tf("新版本 v{0} 已就绪", update.version);
    }
    if (update.phase === "installing") return t("正在安装更新");
    return "";
  })();

  // 列宽通过 CSS 变量下发，拖动时只改内联样式，不重算其它布局
  const layoutStyle = {
    "--sidebar-w": `${sidebarW}px`,
    "--ai-w": `${aiW}px`,
  } as CSSProperties;

  return (
    <div className={`app${aiOpen ? "" : " ai-collapsed"}`} style={layoutStyle}>
      <Sidebar info={info} modules={modules} active={active} onSelect={setActive} />
      <div
        className={`resizer resizer-sidebar${dragging === "sidebar" ? " dragging" : ""}`}
        role="separator"
        aria-orientation="vertical"
        aria-label={t("调整侧栏宽度")}
        title={t("拖动调整侧栏宽度（双击复位）")}
        onPointerDown={(e) => startResize("sidebar", e)}
        onDoubleClick={() => setSidebarW(SIDEBAR_DEFAULT)}
      />

      <main className="main">
        <header className="topbar">
          <div>
            <h1>{activeLabel}</h1>
            <p>{t(view.desc)}</p>
          </div>
          <div className="topbar-tools">
            {updateNotice && (
              <button
                type="button"
                className={`update-pill ${update.phase}`}
                title={t("查看更新详情")}
                aria-label={updateNotice}
                onClick={() => setActive("about")}
              >
                {update.phase === "downloading" || update.phase === "installing" ? (
                  <span className="spin" />
                ) : (
                  <span className="update-dot" aria-hidden="true" />
                )}
                <span>{updateNotice}</span>
              </button>
            )}
            <button
              type="button"
              className="tool-icon"
              title={`${t("主题")} · ${t(currentTheme.title)} · ${t("点击切换")}`}
              aria-label={`${t("主题")} · ${t(currentTheme.title)}`}
              onClick={cycleTheme}
            >
              <ThemeIcon id={theme} />
            </button>
            <button
              type="button"
              className="tool-icon tool-lang"
              title={`${t("语言")} · ${lang === "zh" ? t("简体中文") : t("英文")} · ${t("点击切换")}`}
              aria-label={`${t("语言")} · ${lang === "zh" ? t("简体中文") : t("英文")}`}
              onClick={() => setLang(lang === "zh" ? "en" : "zh")}
            >
              <span aria-hidden="true">{lang === "zh" ? "中" : "EN"}</span>
            </button>
            {!isTauri && <span className="badge warn">{t("浏览器预览")}</span>}
          </div>
        </header>
        <div className="content">{view.render()}</div>
      </main>

      {aiOpen && (
        <div
          className={`resizer resizer-ai${dragging === "ai" ? " dragging" : ""}`}
          role="separator"
          aria-orientation="vertical"
          aria-label={t("调整 AI 面板宽度")}
          title={t("拖动调整 AI 面板宽度（双击复位）")}
          onPointerDown={(e) => startResize("ai", e)}
          onDoubleClick={() => setAiW(AI_DEFAULT)}
        />
      )}

      <AiPanel collapsed={!aiOpen} onToggle={() => setAiOpen((v) => !v)} contextLabel={activeLabel} />
    </div>
  );
}

/** 主题图标：明色太阳、暗色月牙、青色叶片，与当前主题一一对应。 */
function ThemeIcon({ id }: { id: Theme }) {
  const common = {
    width: 15,
    height: 15,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.7,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    "aria-hidden": true,
  };
  if (id === "light") {
    return (
      <svg {...common}>
        <circle cx="12" cy="12" r="4" />
        <path d="M12 2.5v2.2M12 19.3v2.2M2.5 12h2.2M19.3 12h2.2M5.3 5.3l1.6 1.6M17.1 17.1l1.6 1.6M18.7 5.3l-1.6 1.6M6.9 17.1l-1.6 1.6" />
      </svg>
    );
  }
  if (id === "dark") {
    return (
      <svg {...common}>
        <path d="M20 14.2A8.2 8.2 0 0 1 9.8 4a8.2 8.2 0 1 0 10.2 10.2z" />
      </svg>
    );
  }
  return (
    <svg {...common}>
      <path d="M5 19c0-7 4.5-12 14-13-1 9.5-6 14-13 14H5z" />
      <path d="M5 19c3-4.5 6.5-7.5 11-9.5" />
    </svg>
  );
}
