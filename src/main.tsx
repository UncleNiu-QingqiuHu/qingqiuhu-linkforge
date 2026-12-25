import React from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { initLang } from "./lib/i18n";
import { applyTheme, loadTheme } from "./lib/theme";
import "./styles.css";

// 首帧之前落定主题与语言，避免启动瞬间闪一下默认配色
applyTheme(loadTheme());
initLang();

const el = document.getElementById("root");
if (!el) throw new Error("#root 节点缺失");

createRoot(el).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
