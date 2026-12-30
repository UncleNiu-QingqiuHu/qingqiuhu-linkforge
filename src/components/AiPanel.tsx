import { useCallback, useEffect, useState } from "react";
import AiChat from "./AiChat";
import AiSettings from "./AiSettings";
import AiSkills from "./AiSkills";
import { agentConfig, agentSetActiveModel, agentSetPermission, agentSetPersona } from "../lib/agent";
import type { AgentConfigView } from "../lib/agent";

import { t } from "../lib/i18n";
type Tab = "chat" | "skills" | "settings";

interface Props {
  collapsed: boolean;
  onToggle: () => void;
  /** 当前所在模块，供 AI 感知上下文 */
  contextLabel: string;
}

const TABS: Array<{ key: Tab; label: string }> = [
  { key: "chat", label: "对话" },
  { key: "skills", label: "技能" },
  { key: "settings", label: "设置" },
];

export default function AiPanel({ collapsed, onToggle, contextLabel }: Props) {
  const [tab, setTab] = useState<Tab>("chat");
  const [config, setConfig] = useState<AgentConfigView | null>(null);
  const [error, setError] = useState("");

  const reload = useCallback(async () => {
    try {
      const c = await agentConfig();
      setConfig(c);
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  /** 对话栏切换身份：落盘后刷新，设置页与头部徽标同步更新。 */
  const changePersona = useCallback(
    async (id: string) => {
      try {
        await agentSetPersona(id);
        await reload();
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      }
    },
    [reload],
  );

  /** 对话栏切换模型：写回启用模型，顶部徽标与设置页同步。 */
  const changeModel = useCallback(
    async (id: string) => {
      try {
        await agentSetActiveModel(id);
        await reload();
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      }
    },
    [reload],
  );

  /** 对话栏切换权限档位：落盘后刷新，设置页的两项单选同步更新。 */
  const changePermission = useCallback(
    async (mode: "auto" | "ask") => {
      try {
        await agentSetPermission(mode);
        await reload();
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      }
    },
    [reload],
  );




  if (collapsed) {
    return (
      <aside className="ai collapsed">
        <div className="ai-head">
          <button className="icon-btn" onClick={onToggle} title={t("展开 AI Agent")} type="button">
            <Chevron dir="left" />
          </button>
        </div>
        <div
          style={{
            writingMode: "vertical-rl",
            color: "var(--text-faint)",
            fontSize: 12,
            marginTop: 12,
          }}
        >
          AI Agent
        </div>
      </aside>
    );
  }

  const active = config?.models.find((m) => m.id === config.activeModel);
  const badgeText = active
    ? active.hasKey
      ? active.name
      : `${active.name}${t("（缺 Key）")}`
    : t("未配置");
  const persona = config?.personas.find((p) => p.id === config.persona);

  return (
    <aside className="ai">
      <div className="ai-head">
        <div className="ai-title">
          <span className="pulse" />
          <span>AI Agent</span>
        </div>
        <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
          <span className="badge" title={t(persona?.summary ?? "")}>
            {t(persona?.label ?? "网络工程师")}
          </span>
          <span className={`badge ${active?.hasKey ? "" : "warn"}`} title={active?.model}>
            {badgeText}
          </span>
          <button className="icon-btn" onClick={onToggle} title={t("收起")} type="button">
            <Chevron dir="right" />
          </button>
        </div>
      </div>

      <div className="ai-tabs">
        {TABS.map((item) => (
          <button
            key={item.key}
            type="button"
            className={tab === item.key ? "active" : ""}
            onClick={() => setTab(item.key)}
          >
            {t(item.label)}
            {item.key === "skills" && config && config.skills.length > 0 && (
              <span className="ai-tab-count">{config.skills.length}</span>
            )}
          </button>
        ))}
      </div>

      {error && (
        <div className="alert error" style={{ margin: "0 12px 8px", fontSize: 12 }}>
          {error}
        </div>
      )}

      {/* 三个视图都保持挂载：切到设置页时对话流不会中断 */}
      <AiChat
        hidden={tab !== "chat"}
        contextLabel={contextLabel}
        persona={persona}
        personas={config?.personas ?? []}
        onPersonaChange={(id) => void changePersona(id)}
        models={config?.models ?? []}
        activeModelId={config?.activeModel ?? null}
        onModelChange={(id) => void changeModel(id)}
        permission={config?.permission ?? "ask"}
        onPermissionChange={(mode) => void changePermission(mode)}
        onOpenSettings={() => setTab("settings")}
      />
      <AiSkills hidden={tab !== "skills"} config={config} onReload={reload} onError={setError} />
      <AiSettings hidden={tab !== "settings"} config={config} onReload={reload} onError={setError} />
    </aside>
  );
}

function Chevron({ dir }: { dir: "left" | "right" }) {
  const d = dir === "left" ? "M11 3L5.5 8L11 13" : "M5 3L10.5 8L5 13";
  return (
    <svg width="13" height="13" viewBox="0 0 16 16" aria-hidden="true">
      <path
        d={d}
        fill="none"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
