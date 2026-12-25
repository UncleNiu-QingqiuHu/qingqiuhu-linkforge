import { useEffect, useState } from "react";
import {
  checkUpdate,
  downloadUpdate,
  installUpdate,
  isTauri,
  updateConfigGet,
  updateConfigSet,
} from "../lib/api";
import { t, tf } from "../lib/i18n";
import { downloadPercent, formatBytes, useUpdaterStatus } from "../lib/updater";
import type { UpdateConfig, UpdatePhase } from "../lib/types";

function phaseLabel(phase: UpdatePhase): string {
  switch (phase) {
    case "idle":
      return t("等待检查");
    case "checking":
      return t("检查中");
    case "upToDate":
      return t("已是最新");
    case "available":
      return t("发现新版本");
    case "downloading":
      return t("下载中");
    case "ready":
      return t("待安装");
    case "installing":
      return t("安装中");
    case "error":
      return t("更新失败");
  }
}

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/**
 * 「关于」页的在线更新卡片：展示版本、日程、进度与更新说明，
 * 提供手动检查、重试下载、安装并重启，以及自动检查 / 自动下载偏好开关。
 */
export default function UpdaterCard() {
  const [status, setStatus] = useUpdaterStatus();
  const [config, setConfig] = useState<UpdateConfig | null>(null);
  const [actionBusy, setActionBusy] = useState(false);
  const [configBusy, setConfigBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  const [configError, setConfigError] = useState("");

  useEffect(() => {
    updateConfigGet()
      .then(setConfig)
      .catch((e) => setConfigError(errText(e)));
  }, []);

  async function runCheck() {
    if (actionBusy) return;
    setActionBusy(true);
    setActionError("");
    try {
      setStatus(await checkUpdate());
    } catch (e) {
      setActionError(errText(e));
    } finally {
      setActionBusy(false);
    }
  }

  async function runDownload() {
    if (actionBusy) return;
    setActionBusy(true);
    setActionError("");
    try {
      setStatus(await downloadUpdate());
    } catch (e) {
      setActionError(errText(e));
    } finally {
      setActionBusy(false);
    }
  }

  async function runInstall() {
    if (actionBusy) return;
    setActionBusy(true);
    setActionError("");
    try {
      // 正常情况下命令不会返回：Windows 上安装器接管并退出进程，macOS / Linux 安装后自动重启。
      await installUpdate();
    } catch (e) {
      setActionError(errText(e));
    } finally {
      setActionBusy(false);
    }
  }

  async function toggle(key: keyof UpdateConfig, value: boolean) {
    if (!config || configBusy) return;
    const previous = config;
    const next = { ...config, [key]: value };
    setConfig(next);
    setConfigError("");
    setConfigBusy(true);
    try {
      setConfig(await updateConfigSet(next));
    } catch (e) {
      setConfig(previous);
      setConfigError(errText(e));
    } finally {
      setConfigBusy(false);
    }
  }

  const phase = status.phase;
  const percent = downloadPercent(status);
  const busyPhase = phase === "checking" || phase === "downloading" || phase === "installing";
  const canCheck = isTauri && !actionBusy && !busyPhase && phase !== "ready";
  const showDownload =
    phase === "available" || (phase === "error" && status.version !== null);
  const errorText = status.error || actionError;

  return (
    <section className="card">
      <div className="card-head">
        <span className="card-title">{t("在线更新")}</span>
        <span className={`update-state ${phase}`}>{phaseLabel(phase)}</span>
      </div>

      {!isTauri && (
        <div className="alert info" style={{ marginBottom: 12 }}>
          {t("在线更新仅在桌面应用中可用，当前为浏览器预览模式。")}
        </div>
      )}

      <div className="kv">
        <div className="kv-row kv-row-pair">
          <div className="kv-pair">
            <span className="kv-k">{t("当前版本")}</span>
            <span className="kv-v">v{status.currentVersion}</span>
          </div>
          <div className="kv-pair">
            <span className="kv-k">{t("最新版本")}</span>
            <span className="kv-v">{status.version ? `v${status.version}` : "—"}</span>
          </div>
        </div>
      </div>

      {phase === "checking" && (
        <div className="update-line" style={{ marginTop: 12 }}>
          <span className="spin" />
          <span>{t("正在检查更新…")}</span>
        </div>
      )}

      {phase === "upToDate" && (
        <div className="alert ok" style={{ marginTop: 12 }}>
          {t("已是最新版本")}
        </div>
      )}

      {phase === "available" && (
        <div className="alert info" style={{ marginTop: 12 }}>
          {tf("发现新版本 v{0}，可下载并验签后安装。", status.version ?? "")}
        </div>
      )}

      {phase === "downloading" && (
        <div className="update-progress">
          <div className="scan-bar">
            <div
              className={`scan-bar-fill${percent === null ? " indeterminate" : ""}`}
              style={percent !== null ? { width: `${percent}%` } : undefined}
            />
          </div>
          <div className="update-progress-line">
            <span>{tf("正在下载新版本 v{0}", status.version ?? "")}</span>
            <span className="update-progress-num">
              {percent !== null ? `${percent}% · ` : ""}
              {status.total
                ? tf(
                    "已下载 {0} / {1}",
                    formatBytes(status.downloaded),
                    formatBytes(status.total),
                  )
                : tf("已下载 {0}", formatBytes(status.downloaded))}
            </span>
          </div>
        </div>
      )}

      {phase === "ready" && (
        <div className="alert ok" style={{ marginTop: 12 }}>
          {tf("新版本 v{0} 已下载并通过签名校验，安装后应用将重启。", status.version ?? "")}
        </div>
      )}

      {phase === "installing" && (
        <div className="update-line" style={{ marginTop: 12 }}>
          <span className="spin" />
          <span>{t("正在安装更新，应用即将退出并由安装器重启…")}</span>
        </div>
      )}

      {errorText && phase !== "idle" && (
        <div className="alert error" style={{ marginTop: 12 }}>
          {errorText}
        </div>
      )}

      {status.version && status.notes && (
        <div className="update-notes">
          <div className="update-notes-head">
            <span>{t("更新说明")}</span>
            {status.publishedAt && (
              <span className="card-hint">{tf("发布于 {0}", status.publishedAt)}</span>
            )}
          </div>
          <p className="update-notes-body">{status.notes}</p>
        </div>
      )}

      <div className="update-actions">
        <button
          className="btn"
          type="button"
          onClick={() => void runCheck()}
          disabled={!canCheck}
        >
          {phase === "checking" ? t("正在检查…") : t("检查更新")}
        </button>
        {phase === "downloading" && (
          <button className="btn" type="button" disabled>
            {t("正在下载…")}
          </button>
        )}
        {phase === "installing" && (
          <button className="btn" type="button" disabled>
            {t("正在安装…")}
          </button>
        )}
        {showDownload && (
          <button
            className="btn primary"
            type="button"
            onClick={() => void runDownload()}
            disabled={actionBusy}
          >
            {phase === "error" ? t("重试下载") : t("下载更新")}
          </button>
        )}
        {phase === "ready" && (
          <button
            className="btn primary"
            type="button"
            onClick={() => void runInstall()}
            disabled={actionBusy}
          >
            {t("立即安装并重启")}
          </button>
        )}
        <div className="update-prefs">
          <label className="check">
            <input
              type="checkbox"
              checked={config?.autoCheck ?? false}
              onChange={(e) => void toggle("autoCheck", e.target.checked)}
              disabled={!isTauri || !config || configBusy}
            />
            {t("自动检查更新")}
          </label>
          <label className="check">
            <input
              type="checkbox"
              checked={config?.autoDownload ?? false}
              onChange={(e) => void toggle("autoDownload", e.target.checked)}
              disabled={!isTauri || !config || configBusy}
            />
            {t("自动下载新版本")}
          </label>
        </div>
      </div>

      {configError && (
        <div className="alert error" style={{ marginTop: 10 }}>
          {configError}
        </div>
      )}
    </section>
  );
}
