import type { AppInfo, ModuleInfo } from "../lib/types";
import NavIcon from "./icons";

import { t } from "../lib/i18n";
interface Props {
  info: AppInfo | null;
  modules: ModuleInfo[];
  active: string;
  onSelect: (key: string) => void;
}

export default function Sidebar({ info, modules, active, onSelect }: Props) {
  return (
    <aside className="sidebar">
      <div className="brand">
        <img className="brand-mark" src="/logo.svg" alt="" aria-hidden="true" />
        <div className="brand-text">
          <div className="brand-title">{t("青丘湖Linkforge")}</div>
          <div className="brand-meta">
            <span className="brand-sub">qingqiuhu-linkforge</span>
            {info && (
              <span className="badge brand-os" title={info.osSummary}>
                {t(info.osSummary)}
              </span>
            )}
          </div>
        </div>
      </div>

      <nav className="nav">
        {modules.map((m) => (
          <button
            key={m.key}
            className={`nav-item${m.key === active ? " active" : ""}`}
            onClick={() => onSelect(m.key)}
            type="button"
            title={t(m.label)}
          >
            <NavIcon name={m.icon} />
            <span className="nav-label">{t(m.label)}</span>
          </button>
        ))}
      </nav>

      <div className="sidebar-foot">
        <div className="foot-line">
          <span>{t("版本")}</span>
          <span>{info ? `v${info.version}` : "—"}</span>
        </div>
        <div className="foot-line">
          <span>{t("平台")}</span>
          <span>{info ? info.platformDisplay : "—"}</span>
        </div>
        <div className="foot-line">
          <span>{t("权限")}</span>
          <span>{info ? (info.elevated ? t("管理员") : t("普通用户")) : "—"}</span>
        </div>
      </div>
    </aside>
  );
}
