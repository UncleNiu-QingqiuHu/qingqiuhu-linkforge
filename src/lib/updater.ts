import { useEffect, useState } from "react";
import { isTauri, onUpdateStatus, updateStatus } from "./api";
import type { UpdateStatus } from "./types";

/** 挂载瞬间的占位状态：桌面端马上用 `update_status` 的真实快照覆盖。 */
export function initialUpdateStatus(): UpdateStatus {
  return {
    phase: "idle",
    currentVersion: __APP_VERSION__,
    version: null,
    notes: null,
    publishedAt: null,
    downloaded: 0,
    total: null,
    lastCheck: null,
    nextCheck: null,
    error: null,
  };
}

/**
 * 订阅更新状态：首次拉取快照，随后由 `update-status` 事件持续刷新。
 * 顶栏提示与「关于」页卡片各自持有一份订阅，互不依赖组件层级。
 */
export function useUpdaterStatus(): [
  UpdateStatus,
  (next: UpdateStatus) => void,
] {
  const [status, setStatus] = useState<UpdateStatus>(initialUpdateStatus);

  useEffect(() => {
    if (!isTauri) return;
    let alive = true;
    let unlisten: (() => void) | undefined;

    updateStatus()
      .then((s) => {
        if (alive) setStatus(s);
      })
      .catch(() => undefined);

    onUpdateStatus((s) => {
      if (alive) setStatus(s);
    })
      .then((un) => {
        if (alive) unlisten = un;
        else un();
      })
      .catch(() => undefined);

    return () => {
      alive = false;
      unlisten?.();
    };
  }, []);

  return [status, setStatus];
}

/** 字节数转可读文本，与界面其他位置保持一致的两级单位。 */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(1)} MB`;
  return `${(mb / 1024).toFixed(2)} GB`;
}

/** 下载百分比；总长度未知时返回 null，由界面改用不确定进度展示。 */
export function downloadPercent(status: UpdateStatus): number | null {
  if (!status.total || status.total <= 0) return null;
  return Math.min(100, Math.max(0, Math.round((status.downloaded / status.total) * 100)));
}
