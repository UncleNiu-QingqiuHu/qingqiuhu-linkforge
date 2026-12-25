import { useState } from "react";
import {
  agentDeleteSkill,
  agentImportSkill,
  agentScanSkills,
  agentSetSkillEnabled,
} from "../lib/agent";
import type { AgentConfigView, Skill, SkillCandidate } from "../lib/agent";

import { t, tf } from "../lib/i18n";
interface Props {
  config: AgentConfigView | null;
  onReload: () => void;
  onError: (msg: string) => void;
  hidden: boolean;
}

export default function AiSkills({ config, onReload, onError, hidden }: Props) {
  const [candidates, setCandidates] = useState<SkillCandidate[] | null>(null);
  const [scanning, setScanning] = useState(false);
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

  async function scan() {
    setScanning(true);
    onError("");
    try {
      setCandidates(await agentScanSkills());
    } catch (e) {
      onError(e instanceof Error ? e.message : String(e));
    } finally {
      setScanning(false);
    }
  }

  const skills = config?.skills ?? [];
  const personaLabel = (id: string | null) =>
    t(config?.personas.find((p) => p.id === id)?.label ?? "通用");

  const currentBuiltin = skills.filter((s) => s.builtin && s.persona === config?.persona);
  const otherBuiltin = skills.filter((s) => s.builtin && s.persona !== config?.persona);
  const importedSkills = skills.filter((s) => !s.builtin);

  function renderRow(s: Skill) {
    return (
      <div key={s.slug} className="skill-row">
        <div style={{ minWidth: 0 }}>
          <div className="model-name">
            {s.name}
            {s.enabled ? <span className="tag ok">{t("已启用")}</span> : <span className="tag">{t("已停用")}</span>}
            {s.builtin && <span className="tag">{t(personaLabel(s.persona))}</span>}
          </div>
          <div className="ai-tip ellipsis" title={s.description}>
            {s.description || t("（无描述）")}
          </div>
          {!s.builtin && (
            <div className="ai-tip mono ellipsis" title={s.source}>
              {s.source}
            </div>
          )}
        </div>
        <div style={{ display: "flex", gap: 4 }}>
          <button
            className="btn"
            type="button"
            disabled={busy}
            onClick={() => void run(() => agentSetSkillEnabled(s.slug, !s.enabled))}
          >
            {s.enabled ? t("停用") : t("启用")}
          </button>
          {!s.builtin && (
            <button
              className="btn"
              type="button"
              disabled={busy}
              onClick={() => {
                if (!window.confirm(tf("删除技能「{0}」？只删除本应用内的副本。", s.name))) return;
                void run(() => agentDeleteSkill(s.slug));
              }}
            >
{t("删除")}
            </button>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="ai-body" style={{ display: hidden ? "none" : "flex" }}>
      <div className="section-title">
        {tf("内置技能 · {0}（{1}）", personaLabel(config?.persona ?? null), currentBuiltin.length)}
      </div>
      <p className="ai-tip">
{t("随程序提供的身份标配方法论，不可删除，可停用。与能力边界冲突时以边界为准。")}
      </p>
      {currentBuiltin.length === 0 && <p className="ai-tip">{t("该身份暂无内置技能。")}</p>}
      {currentBuiltin.map(renderRow)}

      {otherBuiltin.length > 0 && (
        <details>
          <summary className="ai-tip">{tf("其他身份的内置技能（{0}），切换身份后生效", otherBuiltin.length)}</summary>
          {otherBuiltin.map(renderRow)}
        </details>
      )}

      <div className="section-title" style={{ marginTop: 6 }}>
        {tf("导入技能（{0}）", importedSkills.length)}
      </div>
      <p className="ai-tip">
{t("从其它 Agent 导入的技能对所有身份通用；启用后注入系统提示词，与安全边界冲突时以边界为准。")}
      </p>
      {importedSkills.length === 0 && (
        <p className="ai-tip">{t("还没有导入技能。可以扫描本机其它 Agent 的技能库。")}</p>
      )}
      {importedSkills.map(renderRow)}

      <div className="section-title" style={{ marginTop: 6 }}>
{t("从本机导入")}
      </div>
      <p className="ai-tip">
{t("只读取其它 Agent 的技能目录，导入是复制一份到本应用，不会改动对方文件。")}
      </p>
      <button className="btn" type="button" disabled={scanning} onClick={() => void scan()}>
        {scanning ? t("扫描中…") : t("扫描本机 Agent 技能")}
      </button>

      {config && config.scanRoots.length > 0 && (
        <details>
          <summary className="ai-tip">{tf("扫描位置（{0}）", config.scanRoots.length)}</summary>
          {config.scanRoots.map((r) => (
            <div key={r} className="ai-tip mono ellipsis" title={r}>
              {r}
            </div>
          ))}
        </details>
      )}

      {candidates !== null &&
        (candidates.length === 0 ? (
          <p className="ai-tip">{t("没有找到技能。确认目标 Agent 已安装并存在技能目录。")}</p>
        ) : (
          candidates.map((c) => (
            <div key={c.path} className="skill-row">
              <div style={{ minWidth: 0 }}>
                <div className="model-name">
                  {c.name}
                  <span className="tag">{c.origin}</span>
                </div>
                <div className="ai-tip ellipsis" title={c.description}>
                  {c.description || t("（无描述）")}
                </div>
                <div className="ai-tip mono ellipsis" title={c.path}>
                  {c.path}
                </div>
              </div>
              <button
                className="btn"
                type="button"
                disabled={busy || c.imported}
                onClick={() => void run(() => agentImportSkill(c.path))}
              >
                {c.imported ? t("已导入") : t("导入")}
              </button>
            </div>
          ))
        ))}
    </div>
  );
}
