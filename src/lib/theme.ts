/** 主题：明 / 暗 / 青，落盘到 localStorage，启动时写入 <html data-theme>。 */
export type Theme = "light" | "dark" | "teal";

export const THEMES: Array<{ id: Theme; label: string; title: string }> = [
  { id: "light", label: "明", title: "明色主题" },
  { id: "dark", label: "暗", title: "暗色主题" },
  { id: "teal", label: "青", title: "青色主题" },
];

const KEY = "qqhu.theme";

export function loadTheme(): Theme {
  try {
    const saved = localStorage.getItem(KEY);
    if (saved === "light" || saved === "dark" || saved === "teal") return saved;
  } catch {
    // 禁用存储时退回暗色，不影响使用
  }
  return "dark";
}

export function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme;
  try {
    localStorage.setItem(KEY, theme);
  } catch {
    // 忽略存储失败：本次会话内仍然生效
  }
}
