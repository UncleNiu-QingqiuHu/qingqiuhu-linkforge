import { useSyncExternalStore } from "react";
import { EN } from "./translations";

export type Lang = "zh" | "en";

const KEY = "qqhu.lang";
const listeners = new Set<() => void>();

function read(): Lang {
  try {
    const saved = localStorage.getItem(KEY);
    if (saved === "en" || saved === "zh") return saved;
  } catch {
    // 存储不可用按中文处理
  }
  return "zh";
}

let current: Lang = read();

export function getLang(): Lang {
  return current;
}

export function setLang(next: Lang) {
  if (next === current) return;
  current = next;
  try {
    localStorage.setItem(KEY, next);
  } catch {
    // 忽略存储失败
  }
  document.documentElement.lang = next === "en" ? "en" : "zh-CN";
  listeners.forEach((fn) => fn());
}

/** 只给根组件订阅用：语言变化时触发整棵树重渲染。 */
export function useLang(): Lang {
  return useSyncExternalStore(
    (fn) => {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    getLang,
    getLang,
  );
}

/**
 * 界面取词：以中文原文为键，英文模式查词典，缺词条时原样回落中文。
 * 由模块级变量驱动而不是 Hook，这样纯工具函数、模块级常量里的调用也能直接用；
 * 切语言时根组件重渲染，所有组件重新执行 t() 即可拿到新语言。
 */
export function t(zh: string): string {
  if (current === "zh") return zh;
  return EN[zh] ?? zh;
}

/** 把模板里的 {0} {1} 占位符替换成实参，供带变量的整句翻译使用。 */
export function tf(zh: string, ...args: Array<string | number>): string {
  const template = t(zh);
  return template.replace(/\{(\d+)\}/g, (_, i: string) => String(args[Number(i)] ?? ""));
}

/** 启动时同步 <html lang>，供样式与屏幕阅读器使用。 */
export function initLang() {
  document.documentElement.lang = current === "en" ? "en" : "zh-CN";
}
