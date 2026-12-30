import { useState } from "react";
import {
  agentDeleteModel,
  agentFetchModels,
  agentSaveModel,
  agentSetActiveModel,
  agentSetMcpEnabled,
  agentSetPermission,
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
  /** null 表示跟随模型：请求不带 max_tokens，由服务端按模型能力决定 */
  maxTokens: number | null;
  /** 上下文窗口（token）。null 表示跟随模型 */
  contextWindow: number | null;
  /** 思考强度：low / medium / high / xhigh，默认中 */
  reasoningEffort: string;
  key: string;
}

const DEFAULT_MAX_TOKENS = 4096;
const MAX_TOKENS_LIMIT = 32768;

/** 上下文窗口档位：300k / 600k / 900k，新模型默认 600k，也可选跟随模型。 */
const CONTEXT_PRESETS: number[] = [300_000, 600_000, 900_000];
const DEFAULT_CONTEXT_WINDOW = 600_000;
const CONTEXT_WINDOW_MIN = 8_000;
const CONTEXT_WINDOW_MAX = 4_000_000;

const EMPTY: Draft = {
  id: "",
  name: "",
  baseUrl: "",
  model: "",
  maxTokens: null,
  contextWindow: DEFAULT_CONTEXT_WINDOW,
  reasoningEffort: "medium",
  key: "",
};

/** 思考强度四档：低 / 中 / 高 / 极致，取值与 OpenAI 兼容接口的 reasoning_effort 对齐。 */
const EFFORT_LEVELS: Array<{ label: string; value: string; hint: string }> = [
  { label: "低", value: "low", hint: "少量思考，响应更快。" },
  { label: "中", value: "medium", hint: "思考深度与速度兼顾，日常问答的推荐档位。" },
  { label: "高", value: "high", hint: "更深入的推理，适合复杂诊断。" },
  { label: "极致", value: "xhigh", hint: "最高思考强度，耗时与 Token 消耗更大。" },
];

/** 权限档位描述：两档都允许执行白名单命令，区别只在是否逐条确认。 */
const PERMISSIONS: Array<{ value: "ask" | "auto"; label: string; hint: string }> = [
  {
    value: "ask",
    label: "询问",
    hint: "允许执行白名单内的只读命令，但每条命令执行前都要你确认。",
  },
  {
    value: "auto",
    label: "自动",
    hint: "允许执行白名单内的只读命令，执行前不再逐条询问，风险自负。",
  },
];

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
  /** 从服务商拉回来的模型 ID 列表，切模型/改地址后清空，避免选到旧服务商的模型 */
  const [modelIds, setModelIds] = useState<string[]>([]);
  const [fetching, setFetching] = useState(false);
  /** MCP 配置片段是否刚被复制，短暂把按钮文案切成「已复制」 */
  const [copied, setCopied] = useState(false);

  const mcp = config?.mcp;
  const mcpConfig = mcp
    ? JSON.stringify(
        {
          mcpServers: {
            "qingqiuhu-linkforge": {
              command: mcp.command,
              args: mcp.args,
            },
          },
        },
        null,
        2,
      )
    : "";

  async function copyMcpConfig() {
    if (!mcpConfig) return;
    try {
      await navigator.clipboard.writeText(mcpConfig);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      onError(t("复制失败，请检查剪贴板权限。"));
    }
  }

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
    setModelIds([]);
    setDraft({
      id: m.id,
      name: m.name,
      baseUrl: m.baseUrl,
      model: m.model,
      maxTokens: m.maxTokens,
      contextWindow: m.contextWindow,
      reasoningEffort: m.reasoningEffort || "medium",
      key: "",
    });
  }

  async function refreshModels() {
    if (!draft || fetching) return;
    if (!draft.baseUrl.trim()) {
      onError(t("请先填写接口地址（BaseURL），再刷新模型列表。"));
      return;
    }
    setFetching(true);
    try {
      const ids = await agentFetchModels({
        baseUrl: draft.baseUrl.trim(),
        // 编辑已有模型且没重填 Key 时，由后端按 id 取回已保存的 Key
        modelId: draft.id || undefined,
        apiKey: draft.key.trim() || undefined,
      });
      setModelIds(ids);
      // 模型 ID 还空着时直接填入列表第一项，少点一次
      setDraft((d) => (d && !d.model.trim() && ids[0] ? { ...d, model: ids[0] } : d));
    } catch (e) {
      onError(e instanceof Error ? e.message : String(e));
    } finally {
      setFetching(false);
    }
  }

  async function save() {
    if (!draft) return;
    if (!draft.name.trim() || !draft.baseUrl.trim() || !draft.model.trim()) {
      onError(t("名称、接口地址、模型 ID 都要填。"));
      return;
    }
    if (
      draft.maxTokens !== null &&
      (draft.maxTokens < 1 || draft.maxTokens > MAX_TOKENS_LIMIT)
    ) {
      onError(tf("max_tokens 需在 1–{0} 之间，或勾选跟随模型。", MAX_TOKENS_LIMIT));
      return;
    }
    if (
      draft.contextWindow !== null &&
      (draft.contextWindow < CONTEXT_WINDOW_MIN || draft.contextWindow > CONTEXT_WINDOW_MAX)
    ) {
      onError(t("上下文窗口取值不合法，请重新选择。"));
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
          contextWindow: draft.contextWindow,
          reasoningEffort: draft.reasoningEffort,
        },
        draft.key.trim() || undefined,
      ),
    );
    setDraft(null);
    setModelIds([]);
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
        <button
          className="btn"
          type="button"
          onClick={() => {
            setModelIds([]);
            setDraft({ ...EMPTY });
          }}
        >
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
                setModelIds([]);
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
          <div className="field">
            <span>{t("模型 ID")}</span>
            <div style={{ display: "flex", gap: 6 }}>
              <input
                className="input mono"
                style={{ flex: 1, minWidth: 0 }}
                value={draft.model}
                onChange={(e) => setDraft({ ...draft, model: e.target.value })}
                placeholder="deepseek-chat"
              />
              <button
                className="btn"
                type="button"
                disabled={fetching || busy}
                title={t("使用当前 BaseURL 与 API Key 拉取服务商最新模型列表")}
                onClick={() => void refreshModels()}
              >
                {fetching ? t("刷新中…") : t("刷新列表")}
              </button>
            </div>
            {modelIds.length > 0 ? (
              <select
                className="select"
                value={modelIds.includes(draft.model) ? draft.model : ""}
                onChange={(e) => {
                  if (e.target.value) setDraft({ ...draft, model: e.target.value });
                }}
              >
                <option value="">
                  {tf("已获取 {0} 个模型，选择后填入", modelIds.length)}
                </option>
                {modelIds.map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </select>
            ) : (
              <span className="ai-tip" style={{ textAlign: "left" }}>
                {t("配好 BaseURL 与 API Key 后点「刷新列表」可拉取最新模型 ID，也可手动填写。")}
              </span>
            )}
          </div>
          <div className="field">
            <span>{t("最大输出 Token（max_tokens）")}</span>
            <label className="check" style={{ alignItems: "flex-start" }}>
              <input
                type="checkbox"
                checked={draft.maxTokens === null}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    maxTokens: e.target.checked ? null : DEFAULT_MAX_TOKENS,
                  })
                }
              />
              <span>
                {t("跟随模型")}
                <span className="ai-tip">
                  {t("请求不发送 max_tokens，由服务端按所选模型的上限决定输出长度。")}
                </span>
              </span>
            </label>
            {draft.maxTokens !== null && (
              <input
                className="input mono"
                value={draft.maxTokens}
                inputMode="numeric"
                onChange={(e) => {
                  const raw = e.target.value.replace(/[^0-9]/g, "");
                  setDraft({ ...draft, maxTokens: raw === "" ? 0 : Number(raw) });
                }}
              />
            )}
          </div>
          <div className="field">
            <span>{t("上下文窗口")}</span>
            <select
              className="select"
              value={draft.contextWindow === null ? "" : String(draft.contextWindow)}
              onChange={(e) =>
                setDraft({
                  ...draft,
                  contextWindow: e.target.value === "" ? null : Number(e.target.value),
                })
              }
            >
              <option value="">{t("跟随模型")}</option>
              {CONTEXT_PRESETS.map((n) => (
                <option key={n} value={n}>{`${n / 1000}k`}</option>
              ))}
            </select>
            <span className="ai-tip" style={{ textAlign: "left" }}>
              {t("决定历史对话可保留的长度：300k / 600k / 900k 按对应窗口裁剪；跟随模型时沿用默认保守预算。")}
            </span>
          </div>
          <div className="field">
            <span>{t("思考强度")}</span>
            <select
              className="select"
              value={draft.reasoningEffort}
              onChange={(e) => setDraft({ ...draft, reasoningEffort: e.target.value })}
            >
              {EFFORT_LEVELS.map((level) => (
                <option key={level.value} value={level.value}>
                  {t(level.label)}
                </option>
              ))}
            </select>
            <span className="ai-tip" style={{ textAlign: "left" }}>
              {t(
                EFFORT_LEVELS.find((l) => l.value === draft.reasoningEffort)?.hint ?? "",
              )}
            </span>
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
{t("」的职责范围内：越界请求会被告知不在范围。内置诊断工具始终可用，本机命令按下方权限设定执行。")}
      </p>

      <div className="section-title" style={{ marginTop: 6 }}>
{t("本机命令权限")}
      </div>
      <p className="ai-tip">
{t("仅白名单内的只读命令（ping / tracert / nslookup / arp / ipconfig / route print / netstat）。")}
      </p>
      {PERMISSIONS.map((item) => (
        <label key={item.value} className="check" style={{ alignItems: "flex-start" }}>
          <input
            type="radio"
            name="agent-permission"
            checked={(config?.permission ?? "ask") === item.value}
            disabled={busy}
            onChange={() => void run(() => agentSetPermission(item.value))}
          />
          <span>
            {t(item.label)}
            <span className="ai-tip">{t(item.hint)}</span>
          </span>
        </label>
      ))}

      <div className="section-title" style={{ marginTop: 6 }}>
{t("MCP 服务")}
      </div>
      <p className="ai-tip" style={{ textAlign: "left" }}>
        {t("把本工具的内置只读诊断能力以 MCP 协议开放给其它 Agent：把下面的配置加入支持 MCP 的客户端（Claude Code、Cursor、Cline 等），客户端需要时以 stdio 子进程方式拉起本工具，用完即退出，不监听端口也不需要令牌。")}
      </p>
      <label className="check" style={{ alignItems: "flex-start" }}>
        <input
          type="checkbox"
          checked={mcp?.enabled ?? false}
          disabled={busy}
          onChange={(e) => void run(() => agentSetMcpEnabled(e.target.checked))}
        />
        <span>
          {t("开启 MCP 服务")}
          <span className="ai-tip">
            {t("默认关闭；开启后外部 Agent 才能通过 MCP 子进程调用本工具的只读诊断能力，关闭时外部调用只会收到未开启错误。")}
          </span>
        </span>
      </label>
      {mcp && !mcp.enabled && (
        <p className="ai-tip" style={{ textAlign: "left" }}>
          {t("当前未开启：开启后这里会生成客户端配置与当前对外工具清单。")}
        </p>
      )}
      {mcp && mcp.enabled && (
        <>
          <pre className="mcp-snippet">{mcpConfig}</pre>
          <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
            <button className="btn" type="button" onClick={() => void copyMcpConfig()}>
              {copied ? t("已复制") : t("复制配置")}
            </button>
            <span className="ai-tip" style={{ textAlign: "left" }}>
              {tf("当前对外开放 {0} 个工具：", mcp.tools.length)}
            </span>
          </div>
          <div className="mcp-tools">
            {mcp.tools.map((name) => (
              <span key={name} className="tag">
                {name}
              </span>
            ))}
          </div>
          <p className="ai-tip" style={{ textAlign: "left" }}>
            {config?.permission === "auto"
              ? t("当前权限档位为「自动」：除内置诊断工具外，run_command 也在对外清单内，外部 Agent 可直接执行白名单内的只读命令。")
              : t("当前权限档位为「询问」：stdio 子进程没有界面可逐条确认命令，因此 run_command 不对外开放，仅提供内置只读诊断工具；切换为「自动」后 run_command 才会出现在清单里。")}
          </p>
          <p className="ai-tip" style={{ textAlign: "left" }}>
            {t("工具清单随执业身份与命令权限实时变化，修改后无需重启客户端，下一次调用按最新配置生效。")}
          </p>
        </>
      )}

      <p className="ai-tip">
        {tf("API Key 保存在{0}，配置文件中不出现明文。", config?.vaultBackend ?? t("系统凭据管理器"))}
      </p>
    </div>
  );
}
