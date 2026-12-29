import { useState } from "react";
import type { ReactNode } from "react";
import { t } from "../lib/i18n";

export interface TabItem {
  id: string;
  /** 中文原文，渲染时再取词，避免切换语言后写死 */
  label: string;
  render: () => ReactNode;
}

interface Props {
  tabs: TabItem[];
  /** 默认选中的页签 id，未指定时取第一项 */
  initial?: string;
}

/**
 * 模块内一级页签。
 *
 * 页签内容采用「隐藏而不卸载」：扫描结果、查询结果与表单输入在切换页签后仍然保留，
 * 不会因为看一眼另一个页签就丢掉正在进行的排查上下文。
 */
export default function ModuleTabs({ tabs, initial }: Props) {
  const firstId = tabs.length > 0 ? tabs[0].id : "";
  const [active, setActive] = useState(initial ?? firstId);

  return (
    <div className="module-tabs">
      <div className="tabbar" role="tablist" aria-label={t("模块视图")}>
        {tabs.map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            id={`tab-${tab.id}`}
            aria-selected={active === tab.id}
            aria-controls={`panel-${tab.id}`}
            className={active === tab.id ? "tab on" : "tab"}
            onClick={() => setActive(tab.id)}
          >
            {t(tab.label)}
          </button>
        ))}
      </div>
      {tabs.map((tab) => (
        <div
          key={tab.id}
          role="tabpanel"
          id={`panel-${tab.id}`}
          aria-labelledby={`tab-${tab.id}`}
          className="tab-panel"
          style={{ display: active === tab.id ? undefined : "none" }}
        >
          {tab.render()}
        </div>
      ))}
    </div>
  );
}
