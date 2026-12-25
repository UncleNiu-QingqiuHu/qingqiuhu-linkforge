import { useEffect, useRef, useState } from "react";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import { t, tf } from "../lib/i18n";
import {
  agentCancel,
  agentChat,
  agentConfirm,
  agentSessionAppend,
  agentSessionDelete,
  agentSessionExport,
  agentSessionGet,
  agentSessionNew,
  agentSessionRename,
  agentSessions,
  onAgentConfirm,
  onAgentDelta,
  onAgentTool,
} from "../lib/agent";
import type {
  ChatTurn,
  ConfirmRequest,
  Persona,
  Session,
  SessionSummary,
  ToolEvent,
} from "../lib/agent";

interface Msg {
  id: number;
  role: "user" | "agent" | "sys";
  text: string;
  tools: ToolEvent[];
  streaming?: boolean;
}

interface Props {
  /** 当前模块名，随请求送入模型 */
  contextLabel: string;
  /** 没有可用模型时引导去设置 */
  onOpenSettings: () => void;
  /** 当前执业身份：决定空状态文案与示例问题 */
  persona?: Persona;
  /** 可选身份（由后端下发，前端不硬编码） */
  personas: Persona[];
  /** 切换身份：落盘并刷新配置 */
  onPersonaChange: (id: string) => void;
  hidden: boolean;
}

/** 按身份给示例问题：问什么，直接暴露这个身份能干什么。 */
const SUGGESTIONS: Record<string, string[]> = {
  network: [
    "本机网段里有哪些设备在线？",
    "10.20.30.40/22 能放多少台主机？",
    "example.com 的证书还有多少天过期？",
  ],
  ops: [
    "生产交换机改配置前要确认哪些前置条件？",
    "告警风暴怎么快速收敛成一条可执行判断？",
    "一份能落地的服务器巡检清单包含哪些项？",
  ],
  whitehat: [
    "我有书面授权的内网段，怎么梳理对外暴露面？",
    "证书里的 SAN 能暴露哪些容易被忽略的资产？",
    "发现默认口令后，怎么给出能验收的整改建议？",
  ],
};

const TOOL_LABEL: Record<string, string> = {
  subnet_calc: "子网计算",
  ping_host: "Ping 探测",
  trace_route: "路由追踪",
  check_ssl: "证书检查",
  run_command: "系统命令",
};

/** 会话落盘的消息 → 界面气泡。 */
function toMsgs(s: Session): Msg[] {
  return s.messages.map((m, i) => ({
    id: i + 1,
    role: m.role === "user" ? "user" : "agent",
    text: m.text,
    tools: (m.tools ?? []).map((t, j) => ({
      id: `${i}-${j}`,
      name: t.name,
      status: t.status,
      preview: t.preview ?? "",
    })),
  }));
}

/** 列表里的时间：今天只显示时分，其它显示月-日。 */
function fmtWhen(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const now = new Date();
  const sameDay =
    d.getFullYear() === now.getFullYear() &&
    d.getMonth() === now.getMonth() &&
    d.getDate() === now.getDate();
  const pad = (n: number) => String(n).padStart(2, "0");
  return sameDay
    ? `${pad(d.getHours())}:${pad(d.getMinutes())}`
    : `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

export default function AiChat({
  contextLabel,
  onOpenSettings,
  persona,
  personas,
  onPersonaChange,
  hidden,
}: Props) {
  const [messages, setMessages] = useState<Msg[]>([]);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState<ConfirmRequest | null>(null);
  const [error, setError] = useState("");

  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [title, setTitle] = useState("新对话");
  const [picker, setPicker] = useState(false);
  const [renaming, setRenaming] = useState(false);
  const [titleDraft, setTitleDraft] = useState("");
  /** 导出的报告路径，非空时显示成功提示条 */
  const [exported, setExported] = useState("");
  const [exporting, setExporting] = useState(false);

  const seq = useRef(0);
  const streamingId = useRef<number | null>(null);
  /** 本轮流式累积的文本：delta 回调里同步累加，落盘时不必回头读 state */
  const streamText = useRef("");
  /** 本轮调用过的工具，随助手消息一起落盘 */
  const roundTools = useRef<ToolEvent[]>([]);
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const titleRef = useRef<HTMLInputElement | null>(null);
  const inputRef = useRef<HTMLTextAreaElement | null>(null);
  /** 发送区整体容器：点击外部时收起身份菜单 */
  const composerRef = useRef<HTMLDivElement | null>(null);
  /** 同步发送守卫：`busy` 是异步 state，快速连点或重复触发时会漏过 */
  const sendingRef = useRef(false);
  /** 输入框左下角 + 号展开的身份菜单 */
  const [roleMenu, setRoleMenu] = useState(false);

  useEffect(() => {
    if (!hidden) bodyRef.current?.scrollTo({ top: bodyRef.current.scrollHeight });
  }, [messages, hidden, confirm]);

  // 输入框随内容自增高，上限由 CSS max-height 兜底；隐藏时 scrollHeight 为 0，跳过
  useEffect(() => {
    const el = inputRef.current;
    if (!el || hidden) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 132)}px`;
  }, [draft, hidden]);

  // 身份菜单：点击输入框之外或按 Esc 收起
  useEffect(() => {
    if (!roleMenu) return;
    const onDown = (e: MouseEvent) => {
      if (!composerRef.current?.contains(e.target as Node)) setRoleMenu(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setRoleMenu(false);
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [roleMenu]);

  // 开始生成时身份不可切换，菜单同步收起，避免停在点不动的选项上
  useEffect(() => {
    if (busy) setRoleMenu(false);
  }, [busy]);

  // 页面重载后，上一次请求可能还挂在后端（例如正等命令确认）。
  // 挂载时先发一次取消，避免新消息被「上一条还在处理中」挡住。
  useEffect(() => {
    void agentCancel().catch(() => undefined);
  }, []);

  // 事件订阅：增量、工具、命令确认
  useEffect(() => {
    let alive = true;
    const unsubs: Array<() => void> = [];

    void onAgentDelta((text) => {
      streamText.current += text;
      const id = streamingId.current;
      if (id == null) return;
      setMessages((prev) =>
        prev.map((m) => (m.id === id ? { ...m, text: m.text + text } : m)),
      );
    }).then((fn) => (alive ? unsubs.push(fn) : fn()));

    void onAgentTool((e) => {
      roundTools.current = [...roundTools.current, e];
      const id = streamingId.current;
      if (id == null) return;
      setMessages((prev) =>
        prev.map((m) => (m.id === id ? { ...m, tools: [...m.tools, e] } : m)),
      );
    }).then((fn) => (alive ? unsubs.push(fn) : fn()));

    let confirmTimer: number | undefined;
    void onAgentConfirm((req) => {
      setConfirm(req);
      // 后端 120 秒超时，这里同步收起，避免留下点不动的卡片
      window.clearTimeout(confirmTimer);
      confirmTimer = window.setTimeout(() => setConfirm(null), 120_000);
    }).then((fn) => (alive ? unsubs.push(fn) : fn()));

    return () => {
      alive = false;
      unsubs.forEach((fn) => fn());
      window.clearTimeout(confirmTimer);
    };
  }, []);

  // 首次进入：拉列表并打开最近的会话
  useEffect(() => {
    let alive = true;
    void (async () => {
      try {
        const list = await agentSessions();
        if (!alive) return;
        setSessions(list);
        if (list[0]) await openSession(list[0].id);
      } catch (e) {
        if (alive) setError(e instanceof Error ? e.message : String(e));
      }
    })();
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);


  async function openSession(id: string) {
    if (busy) return;
    try {
      const s = await agentSessionGet(id);
      const list = toMsgs(s);
      seq.current = list.length;
      streamingId.current = null;
      setMessages(list);
      setSessionId(s.id);
      setTitle(s.title);
      setError("");
      setExported("");
      setPicker(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function newSession() {
    if (busy) return;
    try {
      const s = await agentSessionNew();
      seq.current = 0;
      setMessages([]);
      setSessionId(s.id);
      setTitle(s.title);
      setPicker(false);
      setError("");
      setExported("");
      setSessions(await agentSessions());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function removeSession(id: string) {
    if (busy) return;
    try {
      const rest = await agentSessionDelete(id);
      setSessions(rest);
      if (id === sessionId) {
        const next = rest[0];
        if (next) await openSession(next.id);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  function startRename() {
    setTitleDraft(title);
    setRenaming(true);
    window.setTimeout(() => titleRef.current?.select(), 0);
  }

  async function commitRename() {
    setRenaming(false);
    const next = titleDraft.trim();
    if (!sessionId || !next || next === title) return;
    try {
      const sum = await agentSessionRename(sessionId, next);
      setTitle(sum.title);
      setSessions(await agentSessions());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function exportReport() {
    if (!sessionId || exporting) return;
    setExporting(true);
    setError("");
    try {
      setExported(await agentSessionExport(sessionId));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setExported("");
    } finally {
      setExporting(false);
    }
  }

  function push(role: Msg["role"], text: string): number {
    seq.current += 1;
    const id = seq.current;
    setMessages((prev) => [...prev, { id, role, text, tools: [] }]);
    return id;
  }

  async function send(text: string) {
    const body = text.trim();
    if (!body || busy || sendingRef.current) return;
    sendingRef.current = true;

    // 首次发送时可能还没拿到会话（列表加载失败等），兜一个
    let sid = sessionId;
    if (!sid) {
      try {
        const s = await agentSessionNew();
        sid = s.id;
        setSessionId(s.id);
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
        sendingRef.current = false;
        return;
      }
    }

    const history: ChatTurn[] = messages
      .filter((m) => m.role !== "sys")
      .map((m) => ({
        role: m.role === "user" ? ("user" as const) : ("assistant" as const),
        content: m.text,
      }));

    setDraft("");
    setError("");
    push("user", body);
    const agentId = push("agent", "");
    streamingId.current = agentId;
    streamText.current = "";
    roundTools.current = [];
    setBusy(true);

    let finalText = "";
    try {
      const reply = await agentChat([...history, { role: "user", content: body }], contextLabel);
      finalText = reply.content || streamText.current || t("（模型没有返回内容）");
      setMessages((prev) =>
        prev.map((m) => (m.id === agentId ? { ...m, text: finalText, streaming: false } : m)),
      );
      if (reply.cancelled) push("sys", t("已停止生成。"));
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setError(msg);
      // 中断前已经流出的内容仍然有价值，别丢
      finalText = streamText.current;
      setMessages((prev) =>
        prev.map((m) =>
          m.id === agentId ? { ...m, text: finalText || t("（本轮没有产出）"), streaming: false } : m,
        ),
      );
    } finally {
      streamingId.current = null;
      setBusy(false);
      setConfirm(null);
      sendingRef.current = false;

      // 落盘：用户消息与助手回复各记一条，工具标签跟着助手消息走
      const tools = roundTools.current;
      try {
        await agentSessionAppend(sid, "user", body);
        if (finalText) {
          const sum = await agentSessionAppend(sid, "assistant", finalText, tools);
          setTitle(sum.title);
        }
        setSessions(await agentSessions());
      } catch (e) {
        setError(tf("对话已生成，但保存失败：{0}", e instanceof Error ? e.message : String(e)));
      }
    }
  }

  async function decide(approved: boolean) {
    if (!confirm) return;
    const id = confirm.id;
    setConfirm(null);
    await agentConfirm(id, approved).catch(() => undefined);
  }

  async function stop() {
    await agentCancel().catch(() => undefined);
  }

  return (
    <div
      style={{
        display: hidden ? "none" : "flex",
        flexDirection: "column",
        minHeight: 0,
        flex: 1,
        position: "relative",
      }}
    >
      <div className="sess-bar">
        {renaming ? (
          <input
            ref={titleRef}
            className="sess-input"
            value={titleDraft}
            maxLength={60}
            onChange={(e) => setTitleDraft(e.target.value)}
            onBlur={() => void commitRename()}
            onKeyDown={(e) => {
              if (e.key === "Enter") void commitRename();
              if (e.key === "Escape") setRenaming(false);
            }}
          />
        ) : (
          <button
            className="sess-current"
            type="button"
            onClick={() => setPicker((v) => !v)}
            title={t("切换会话")}
          >
            <span className="sess-title">{t(title)}</span>
            <span className="sess-caret">{picker ? "▲" : "▼"}</span>
          </button>
        )}
        <button className="icon-btn" type="button" title={t("重命名当前会话")} onClick={startRename}>
          <PenIcon />
        </button>
        <button
          className="icon-btn"
          type="button"
          title={t("导出为 Markdown 报告")}
          disabled={exporting || messages.length === 0}
          onClick={() => void exportReport()}
        >
          <DownloadIcon />
        </button>
        <button
          className="icon-btn"
          type="button"
          title={t("新建对话")}
          onClick={() => void newSession()}
          disabled={busy}
        >
          <PlusIcon />
        </button>
      </div>

      {exported && (
        <div className="alert ok" style={{ margin: "8px 8px 0", fontSize: 12 }}>
          <div style={{ display: "flex", gap: 6, alignItems: "flex-start" }}>
            <span style={{ flex: 1, minWidth: 0, wordBreak: "break-all" }}>
{t("已导出报告：")}
              <span className="mono">{exported}</span>
            </span>
            <button
              className="btn"
              type="button"
              onClick={() => void revealItemInDir(exported).catch(() => undefined)}
            >
{t("打开目录")}
            </button>
            <button className="icon-btn" type="button" title={t("关闭")} onClick={() => setExported("")}>
              ×
            </button>
          </div>
        </div>
      )}

      {picker && (
        <div className="sess-menu">
          <div className="sess-menu-head">{tf("最近会话（{0}）", sessions.length)}</div>
          <div className="sess-menu-list">
            {sessions.map((s) => (
              <div
                key={s.id}
                className={`sess-item ${s.id === sessionId ? "active" : ""}`}
                onClick={() => void openSession(s.id)}
              >
                <div className="sess-item-main">
                  <div className="sess-item-title">{t(s.title)}</div>
                  <div className="sess-item-sub">
                    {fmtWhen(s.updatedAt)} · {tf("{0} 条", s.messageCount)}
                    {s.lastUserText ? ` · ${s.lastUserText}` : ""}
                  </div>
                </div>
                <button
                  className="icon-btn danger"
                  type="button"
                  title={t("删除会话")}
                  onClick={(e) => {
                    e.stopPropagation();
                    void removeSession(s.id);
                  }}
                >
                  ×
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="ai-body" ref={bodyRef}>
        {messages.length === 0 ? (
          <div className="ai-empty">
            <p>
              {t(persona?.label ?? "网络工程师")}
              {t("助手 · 当前上下文：")}
              <strong>{contextLabel}</strong>
            </p>
            <p>
              {t(persona?.summary ?? "我只处理网络与 IT 运维问题，可调用本机的诊断能力获取真实数据。")}
            </p>
            <div className="suggest">
              {(SUGGESTIONS[persona?.id ?? "network"] ?? SUGGESTIONS.network).map((s) => (
                <button key={s} onClick={() => void send(s)} type="button">
                  {t(s)}
                </button>
              ))}
            </div>
            <button className="btn" type="button" onClick={onOpenSettings}>
{t("配置模型")}
            </button>
          </div>
        ) : (
          messages.map((m) => (
            <div key={m.id} className={`bubble ${m.role}`}>
              {m.tools.length > 0 && (
                <div style={{ display: "grid", gap: 4, marginBottom: 6 }}>
                  {m.tools.map((tool) => (
                    <div
                      key={tool.id}
                      className="tool-chip"
                      title={tool.preview}
                      data-status={tool.status}
                    >
                      <span className="tool-chip-name">
                        {t(TOOL_LABEL[tool.name] ?? tool.name)}
                      </span>
                      <span className="tool-chip-status">
                        {tool.status === "ok" ? t("已执行") : t("失败")}
                      </span>
                    </div>
                  ))}
                </div>
              )}
              {m.text || (m.streaming && <span className="spin" />)}
            </div>
          ))
        )}
      </div>

      {confirm && (
        <div className="confirm-card">
          <div className="confirm-head">{t("请求执行系统命令")}</div>
          <div className="confirm-cmd mono">
            {confirm.program} {confirm.args.join(" ")}
          </div>
          <div className="confirm-note">
{t("只读诊断命令才会被允许执行；确认前请核对参数。")}
          </div>
          <div style={{ display: "flex", gap: 6, marginTop: 8 }}>
            <button className="btn primary" type="button" onClick={() => void decide(true)}>
{t("允许执行")}
            </button>
            <button className="btn" type="button" onClick={() => void decide(false)}>
{t("拒绝")}
            </button>
          </div>
        </div>
      )}

      {error && <div className="alert error" style={{ margin: "0 12px 8px" }}>{error}</div>}

      <div className="ai-foot">
        <div className={`composer${roleMenu ? " open" : ""}`} ref={composerRef}>
          {roleMenu && personas.length > 0 && (
            <div className="role-menu" role="menu" aria-label={t("选择执业身份")}>
              <div className="role-menu-head">{t("切换身份 · 对下一次提问生效")}</div>
              {personas.map((p) => {
                const on = p.id === persona?.id;
                return (
                  <button
                    key={p.id}
                    type="button"
                    role="menuitemradio"
                    aria-checked={on}
                    className={`role-option${on ? " active" : ""}${p.id === "whitehat" ? " hat" : ""}`}
                    disabled={busy}
                    onClick={() => {
                      setRoleMenu(false);
                      if (!on) onPersonaChange(p.id);
                    }}
                  >
                    <PersonaAvatar id={p.id} label={t(p.label)} />
                    <span className="role-option-main">
                      <span className="role-option-label">{t(p.label)}</span>
                      <span className="role-option-summary">{t(p.summary)}</span>
                    </span>
                    {on && <CheckIcon />}
                  </button>
                );
              })}
            </div>
          )}

          <textarea
            ref={inputRef}
            rows={1}
            value={draft}
            placeholder={t("描述你的网络问题…（Enter 发送 · Shift+Enter 换行）")}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                void send(draft);
              }
            }}
          />

          <div className="composer-bar">
            <button
              className="composer-tool"
              type="button"
              title={personas.length > 0 ? t("切换身份（网络工程师 / 运维工程师 / 白帽子安全工程师）") : t("暂无可用身份")}
              aria-label={t("切换身份")}
              aria-haspopup="menu"
              aria-expanded={roleMenu}
              disabled={busy || personas.length === 0}
              onClick={() => setRoleMenu((v) => !v)}
            >
              <PlusIcon size={15} />
            </button>
            <span
              className={`role-chip${persona?.id === "whitehat" ? " hat" : ""}`}
              title={t(persona?.summary ?? "")}
            >
              <PersonaAvatar id={persona?.id ?? "network"} label={t(persona?.label ?? "网络工程师")} />
              <span className="role-chip-label">{t(persona?.label ?? "网络工程师")}</span>
            </span>

            {busy ? (
              <button
                className="send-btn stop"
                type="button"
                title={t("停止生成")}
                aria-label={t("停止生成")}
                onClick={() => void stop()}
              >
                <StopIcon />
              </button>
            ) : (
              <button
                className="send-btn"
                type="button"
                title={t("发送（Enter）")}
                aria-label={t("发送")}
                disabled={!draft.trim()}
                onClick={() => void send(draft)}
              >
                <SendIcon />
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

/** 身份头像：按身份 id 上色，没有图形资源时用中文首字兜底，不依赖后端下发图标。 */
function PersonaAvatar({ id, label }: { id: string; label: string }) {
  const tone = id === "whitehat" ? "hat" : id === "ops" ? "ops" : "net";
  return (
    <span className={`persona-avatar ${tone}`} aria-hidden="true">
      {label.slice(0, 1)}
    </span>
  );
}

function PenIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 16 16" aria-hidden="true">
      <path
        d="M11.2 2.6l2.2 2.2M3 13l.5-2.6 7-7 2.1 2.1-7 7L3 13z"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function DownloadIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 16 16" aria-hidden="true">
      <path
        d="M8 2.5v7.5M5 7.5L8 10.5l3-3M3 13h10"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function PlusIcon({ size = 13 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" aria-hidden="true">
      <path
        d="M8 3v10M3 8h10"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
    </svg>
  );
}

/** 发送：实心纸飞机箭头，与圆形按钮底色反白 */
function SendIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true">
      <path
        d="M8 2.6v9.2M4.4 6.4L8 2.8l3.6 3.6"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

/** 停止：实心方块，对应生成中的中断动作 */
function StopIcon() {
  return (
    <svg width="11" height="11" viewBox="0 0 16 16" aria-hidden="true">
      <rect x="3" y="3" width="10" height="10" rx="2" fill="currentColor" />
    </svg>
  );
}

/** 当前身份勾选标记 */
function CheckIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 16 16" aria-hidden="true">
      <path
        d="M3.2 8.4l3.1 3.1 6.5-7"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.7"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
