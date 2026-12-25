import { useState } from "react";
import {
  agentDeleteModel,
  agentSaveModel,
  agentSetActiveModel,
  agentSetOptions,
  agentSetPersona,
} from "../lib/agent";
import type { AgentConfigView, ModelView } from "../lib/agent";

import { t, tf } from "../lib/i18n";
interface Props {
  config: AgentConfigView | null;
  onReload: () => void;
  onError: (msg: string) => void;
  hidden: boolean;
}

interface Draft {
  id: string;
  name: string;
  baseUrl: string;
  model: string;
  maxTokens: number;
  temperature: number;
  key: string;
}

const EMPTY: Draft = {
  id: "",
  name: "",
  baseUrl: "",
  model: "",
  maxTokens: 4096,
  temperature: 0.3,
  key: "",
};

/** 常见服务商的 BaseURL 快捷填充，减少填错地址。 */
const PRESETS: Array<{ label: string; baseUrl: string; model: string }> = [
  { label: "DeepSeek", baseUrl: "https://api.deepseek.com/v1", model: "deepseek-chat" },
  { label: "通义千问", baseUrl: "https://dashscope.aliyuncs.com/compatible-mode/v1", model: "qwen-plus" },
  { label: "Kimi", baseUrl: "https://api.moonshot.cn/v1", model: "moonshot-v1-8k" },
  { label: "智谱", baseUrl: "https://open.bigmodel.cn/api/paas/v4", model: "glm-4-flash" },
  { label: "OpenAI", baseUrl: "https://api.openai.com/v1", model: "gpt-4o-mini" },
  { label: "本地 Ollama", baseUrl: "http://127.0.0.1:11434/v1", model: "qwen2.5" },
];

/** 反查当前 BaseURL 属于哪个预设，用于回显下拉选中项；手填的地址返回空串（自定义）。 */
function presetLabel(baseUrl: string): string {
  const hit = PRESETS.find((p) => p.baseUrl === baseUrl.trim());
  return hit?.label ?? "";
}

export default function AiSettings({ config, onReload, onError, hidden }: Props) {
  const [draft, setDraft] = useState<Draft | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(fn: () => Promise<unknown>) {
    setBusy(true);
    try {
      await fn();
      onReload();
    } catch (e) {
      onError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  function edit(m: ModelView) {
    setDraft({
      id: m.id,
      name: m.name,
      baseUrl: m.baseUrl,
      model: m.model,
      maxTokens: m.maxTokens,
      temperature: m.temperature,
      key: "",
    });
  }

  async function save() {
    if (!draft) return;
    if (!draft.name.trim() || !draft.baseUrl.trim() || !draft.model.trim()) {
      onError(t("名称、接口地址、模型 ID 都要填。"));
      return;
    }
    await run(() =>
      agentSaveModel(
        {
          id: draft.id,
          name: draft.name.trim(),
          baseUrl: draft.baseUrl.trim(),
          model: draft.model.trim(),
          maxTokens: draft.maxTokens,
          temperature: draft.temperature,
        },
        draft.key.trim() || undefined,
      ),
    );
    setDraft(null);
  }

  const models = config?.models ?? [];

  return (
    <div className="ai-body" style={{ display: hidden ? "none" : "flex" }}>
      <div className="section-title">{t("模型")}</div>
      {models.length === 0 && (
        <p className="ai-tip">{t("还没有模型。下面新增一个，BaseURL 与模型 ID 见服务商文档。")}</p>
      )}

      {models.map((m) => (
        <div key={m.id} className="model-row">
          <div style={{ minWidth: 0 }}>
            <div className="model-name">
              {m.name}
              {config?.activeModel === m.id && <span className="tag ok">{t("当前")}</span>}
              {!m.hasKey && <span className="tag warn">{t("无 Key")}</span>}
            </div>
            <div className="ai-tip mono ellipsis" title={`${m.baseUrl} · ${m.model}`}>
              {m.model} · {m.baseUrl}
            </div>
          </div>
          <div style={{ display: "flex", gap: 4 }}>
            {config?.activeModel !== m.id && (
              <button
                className="btn"
                type="button"
                disabled={busy}
                onClick={() => void run(() => agentSetActiveModel(m.id))}
              >
{t("启用")}
              </button>
            )}
            <button className="btn" type="button" disabled={busy} onClick={() => edit(m)}>
{t("编辑")}
            </button>
            <button
              className="btn"
              type="button"
              disabled={busy}
              onClick={() => {
                if (!window.confirm(tf("删除模型「{0}」？已保存的 API Key 也会一并清除。", m.name))) return;
                void run(() => agentDeleteModel(m.id));
              }}
            >
{t("删除")}
            </button>
          </div>
        </div>
      ))}

      {draft === null ? (
        <button className="btn" type="button" onClick={() => setDraft({ ...EMPTY })}>
{t("添加模型")}
        </button>
      ) : (
        <div className="card" style={{ padding: 10, display: "grid", gap: 8 }}>
          <label className="field">
            <span>{t("服务商")}</span>
            <select
              className="select"
              value={presetLabel(draft.baseUrl)}
              onChange={(e) => {
                const label = e.target.value;
                const p = PRESETS.find((x) => x.label === label);
                setDraft((d) => {
                  if (!d) return d;
                  if (!p) {
                    // 从预设切到「自定义」时清掉预设填的地址与模型 ID。
                    // 否则界面显示「自定义」，实际仍在用上一个厂商的地址，保存出去就是错的。
                    const wasPreset = PRESETS.some((x) => x.baseUrl === d.baseUrl.trim());
                    return wasPreset ? { ...d, baseUrl: "", model: "" } : d;
                  }
                  return { ...d, name: d.name || p.label, baseUrl: p.baseUrl, model: p.model };
                });
              }}
            >
              <option value="">{t("自定义（下方手动填写）")}</option>
              {PRESETS.map((p) => (
                <option key={p.label} value={p.label}>
                  {t(p.label)}
                </option>
              ))}
            </select>
          </label>

          <label className="field">
            <span>{t("名称")}</span>
            <input
              className="input"
              value={draft.name}
              onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              placeholder={t("DeepSeek 生产")}
            />
          </label>
          <label className="field">
            <span>{t("接口地址（BaseURL）")}</span>
            <input
              className="input mono"
              value={draft.baseUrl}
              onChange={(e) => setDraft({ ...draft, baseUrl: e.target.value })}
              placeholder="https://api.deepseek.com/v1"
            />
          </label>
          <label className="field">
            <span>{t("模型 ID")}</span>
            <input
              className="input mono"
              value={draft.model}
              onChange={(e) => setDraft({ ...draft, model: e.target.value })}
              placeholder="deepseek-chat"
            />
          </label>
          <div style={{ display: "flex", gap: 8 }}>
            <label className="field" style={{ flex: 1 }}>
              <span>max_tokens</span>
              <input
                className="input mono"
                value={draft.maxTokens}
                onChange={(e) =>
                  setDraft({ ...draft, maxTokens: Number(e.target.value) || 4096 })
                }
              />
            </label>
            <label className="field" style={{ flex: 1 }}>
              <span>temperature</span>
              <input
                className="input mono"
                value={draft.temperature}
                onChange={(e) =>
                  setDraft({ ...draft, temperature: Number(e.target.value) || 0 })
                }
              />
            </label>
          </div>
          <label className="field">
            <span>API Key{draft.id ? t("（留空则不修改）") : ""}</span>
            <input
              className="input mono"
              type="password"
              value={draft.key}
              onChange={(e) => setDraft({ ...draft, key: e.target.value })}
              autoComplete="off"
              placeholder={config?.vaultBackend ?? t("系统凭据管理器")}
            />
          </label>

          <div style={{ display: "flex", gap: 6 }}>
            <button className="btn primary" type="button" disabled={busy} onClick={() => void save()}>
{t("保存")}
            </button>
            <button className="btn" type="button" onClick={() => setDraft(null)}>
{t("取消")}
            </button>
          </div>
        </div>
      )}

      <div className="section-title" style={{ marginTop: 6 }}>
{t("执业身份")}
      </div>
      <p className="ai-tip">
{t("身份决定职责范围与能力边界，三种身份共用同一批只读工具 —— 换身份不增加任何执行能力。")}
      </p>

      {(config?.personas ?? []).map((p) => (
        <label key={p.id} className="check" style={{ alignItems: "flex-start" }}>
          <input
            type="radio"
            name="agent-persona"
            checked={(config?.persona ?? "network") === p.id}
            disabled={busy}
            onChange={() => void run(() => agentSetPersona(p.id))}
          />
          <span>
            {t(p.label)}
            <span className="ai-tip">{t(p.summary)}</span>
          </span>
        </label>
      ))}

      {config?.persona === "whitehat" && (
        <p className="ai-tip">
{t("白帽子身份允许给出授权范围内的漏洞验证思路，但要求先明确目标清单、授权来源与测试窗口；")}
{t("爆破、免杀、DDoS 一类永久不做。切换对下一次提问立即生效，已有会话同样适用。")}
        </p>
      )}

      <div className="section-title" style={{ marginTop: 6 }}>
{t("能力边界")}
      </div>
      <p className="ai-tip">
        {t("Agent 被限定在「")}
        {t(config?.personas.find((p) => p.id === config.persona)?.label ?? "网络工程师")}
{t("」的职责范围内：越界请求会被告知不在范围。内置诊断工具始终可用，系统命令需单独开启。")}
      </p>

      <label className="check" style={{ alignItems: "flex-start" }}>
        <input
          type="checkbox"
          checked={config?.allowCommands ?? false}
          disabled={busy}
          onChange={(e) =>
            void run(() =>
              agentSetOptions(e.target.checked, config?.confirmCommands ?? true),
            )
          }
        />
        <span>
{t("允许执行本机命令")}
          <span className="ai-tip">
{t("仅白名单内的只读命令（ping / tracert / nslookup / arp / ipconfig / route print / netstat）。")}
          </span>
        </span>
      </label>

      <label className="check" style={{ alignItems: "flex-start" }}>
        <input
          type="checkbox"
          checked={config?.confirmCommands ?? true}
          disabled={busy || !(config?.allowCommands ?? false)}
          onChange={(e) =>
            void run(() => agentSetOptions(config?.allowCommands ?? false, e.target.checked))
          }
        />
        <span>
{t("每条命令执行前询问我")}
          <span className="ai-tip">{t("关闭后模型会在白名单范围内直接执行，风险自负。")}</span>
        </span>
      </label>

      <p className="ai-tip">
        {tf("API Key 保存在{0}，配置文件中不出现明文。", config?.vaultBackend ?? t("系统凭据管理器"))}
      </p>
    </div>
  );
}
