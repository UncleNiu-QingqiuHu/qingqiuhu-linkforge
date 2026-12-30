#!/usr/bin/env node
/**
 * 青丘湖Linkforge CI 发布辅助脚本（Node 20+，零第三方依赖）。
 *
 * 子命令：
 *   check   校验 tag 版本与 Cargo.toml / package.json / tauri.conf.json / CHANGELOG 一致
 *   notes   从 CHANGELOG.md 抽取指定版本的发布说明
 *   stage   把单个平台的构建产物暂存为 ASCII 资产名并写出该平台的清单片段
 *   manifest 合并各平台清单片段生成 latest.json（要求四个平台齐全）
 *   verify  发布后在线校验 latest.json 版本、平台键与各资产下载地址可达
 *
 * 用法示例：
 *   node scripts/ci/release.mjs check --tag v4.4.9
 *   node scripts/ci/release.mjs stage --platform windows-x86_64 --version 4.4.9 --tag v4.4.9 --repo owner/repo
 *   node scripts/ci/release.mjs manifest --dir release-assets --version 4.4.9 --notes-file release-notes.md
 *   node scripts/ci/release.mjs verify --url https://github.com/owner/repo/releases/latest/download/latest.json --version 4.4.9
 */
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, "..", "..");
const PLATFORM_ARCHIVE = {
  "windows-x86_64": "x64",
  "darwin-aarch64": "aarch64",
  "darwin-x86_64": "x86_64",
  "linux-x86_64": "amd64",
};
const REQUIRED_PLATFORMS = ["windows-x86_64", "darwin-aarch64", "darwin-x86_64", "linux-x86_64"];

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith("--")) {
      throw new Error(`无法识别的参数：${token}`);
    }
    const key = token.slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith("--")) {
      args[key] = true;
    } else {
      args[key] = next;
      i += 1;
    }
  }
  return args;
}

function requireArg(args, name) {
  const value = args[name];
  if (typeof value !== "string" || value.trim() === "") {
    throw new Error(`缺少必填参数 --${name}`);
  }
  return value.trim();
}

function readVersionFromCargo(root) {
  const text = fs.readFileSync(path.join(root, "Cargo.toml"), "utf8");
  const start = text.indexOf("[workspace.package]");
  if (start < 0) throw new Error("Cargo.toml 中未找到 [workspace.package] 段");
  const rest = text.slice(start);
  const nextSection = rest.indexOf("\n[");
  const block = nextSection >= 0 ? rest.slice(0, nextSection) : rest;
  const m = block.match(/^version\s*=\s*"([^"]+)"/m);
  if (!m) throw new Error("Cargo.toml 的 [workspace.package] 中未找到 version");
  return m[1];
}

function readVersionFromJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8")).version;
}

function stripTag(tag) {
  return tag.trim().replace(/^v/, "");
}

function assertSemver(version) {
  if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`版本号不是合法语义化版本：${version}`);
  }
}

function cmdCheck(args) {
  const tag = requireArg(args, "tag");
  const version = stripTag(tag);
  assertSemver(version);

  const cargoVersion = readVersionFromCargo(REPO_ROOT);
  const pkgVersion = readVersionFromJson(path.join(REPO_ROOT, "package.json"));
  const tauriVersion = readVersionFromJson(path.join(REPO_ROOT, "src-tauri", "tauri.conf.json"));
  const changelog = fs.readFileSync(path.join(REPO_ROOT, "CHANGELOG.md"), "utf8");
  const hasChangelogEntry = new RegExp(`^## \\[${version.replace(/\./g, "\\.")}\\]`, "m").test(changelog);

  const checks = [
    ["Cargo.toml [workspace.package].version", cargoVersion, version],
    ["package.json version", pkgVersion, version],
    ["src-tauri/tauri.conf.json version", tauriVersion, version],
  ];
  const mismatches = checks.filter(([, actual]) => actual !== version);
  console.log(`tag: ${tag} -> 目标版本 ${version}`);
  for (const [label, actual] of checks) {
    console.log(`  ${label}: ${actual}${actual === version ? " [一致]" : ` [不一致，应为 ${version}]`}`);
  }
  console.log(`  CHANGELOG.md 含 [${version}] 条目: ${hasChangelogEntry ? "是" : "否"}`);
  if (mismatches.length > 0 || !hasChangelogEntry) {
    throw new Error("版本一致性校验未通过，拒绝继续发布");
  }
  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `version=${version}\n`);
  }
  console.log("版本一致性校验通过");
}

function extractChangelogSection(version) {
  const changelog = fs.readFileSync(path.join(REPO_ROOT, "CHANGELOG.md"), "utf8").replace(/\r\n/g, "\n");
  const escaped = version.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const heading = new RegExp(`^## \\[${escaped}\\][^\\n]*\\n`, "m");
  const match = heading.exec(changelog);
  if (!match) throw new Error(`CHANGELOG.md 中未找到版本 ${version} 的条目`);
  const start = match.index + match[0].length;
  const rest = changelog.slice(start);
  const nextHeading = rest.search(/^## \[/m);
  const section = (nextHeading >= 0 ? rest.slice(0, nextHeading) : rest).trim();
  if (!section) throw new Error(`CHANGELOG.md 中版本 ${version} 的条目为空`);
  return section;
}

function cmdNotes(args) {
  const version = stripTag(requireArg(args, "version"));
  const section = extractChangelogSection(version);
  if (typeof args.out === "string") {
    fs.writeFileSync(args.out, `${section}\n`, "utf8");
    console.log(`已生成发布说明：${args.out}（${section.length} 字符）`);
  } else {
    process.stdout.write(`${section}\n`);
  }
}

function listFiles(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { withFileTypes: true }).filter((e) => e.isFile()).map((e) => path.join(dir, e.name));
}

function pickSingle(dir, predicate, label) {
  const candidates = listFiles(dir)
    .filter((f) => predicate(path.basename(f)))
    .sort();
  if (candidates.length === 0) {
    throw new Error(`未找到${label}：目录 ${dir} 下没有匹配文件`);
  }
  if (candidates.length > 1) {
    throw new Error(`找到多个${label}：${candidates.map((f) => path.basename(f)).join("、")}，无法确定唯一产物`);
  }
  return candidates[0];
}

function readSig(artifactPath) {
  const sigPath = `${artifactPath}.sig`;
  if (!fs.existsSync(sigPath)) {
    throw new Error(`缺少更新签名文件：${sigPath}`);
  }
  const signature = fs.readFileSync(sigPath, "utf8").trim();
  if (!signature) throw new Error(`更新签名文件为空：${sigPath}`);
  return signature;
}

function cmdStage(args) {
  const platform = requireArg(args, "platform");
  const version = stripTag(requireArg(args, "version"));
  const tag = requireArg(args, "tag");
  const repo = requireArg(args, "repo");
  const root = typeof args.root === "string" ? path.resolve(args.root) : REPO_ROOT;
  const outDir = path.resolve(root, typeof args.out === "string" ? args.out : "release-assets");
  assertSemver(version);

  const arch = PLATFORM_ARCHIVE[platform];
  if (!arch) throw new Error(`不支持的平台键：${platform}`);
  const bundleRoot = path.join(root, "target", "release", "bundle");
  fs.mkdirSync(outDir, { recursive: true });

  const uploads = []; // { source, name }
  let updaterSource = "";
  let updaterAssetName = "";

  if (platform === "windows-x86_64") {
    const dir = path.join(bundleRoot, "nsis");
    updaterSource = pickSingle(dir, (n) => n.endsWith("-setup.exe"), "NSIS 安装包");
    if (!path.basename(updaterSource).includes(version)) {
      console.warn(`警告：安装包文件名不含版本 ${version}：${path.basename(updaterSource)}`);
    }
    updaterAssetName = `qingqiuhu-linkforge_${version}_${arch}-setup.exe`;
  } else if (platform.startsWith("darwin-")) {
    const macDir = path.join(bundleRoot, "macos");
    updaterSource = pickSingle(macDir, (n) => n.endsWith(".app.tar.gz"), "macOS 更新包");
    updaterAssetName = `qingqiuhu-linkforge_${version}_${arch}.app.tar.gz`;
    const dmgDir = path.join(bundleRoot, "dmg");
    const dmg = pickSingle(dmgDir, (n) => n.endsWith(".dmg"), "macOS DMG 安装包");
    uploads.push({ source: dmg, name: `qingqiuhu-linkforge_${version}_${arch}.dmg` });
  } else if (platform === "linux-x86_64") {
    const dir = path.join(bundleRoot, "appimage");
    updaterSource = pickSingle(dir, (n) => n.endsWith(".AppImage"), "Linux AppImage");
    updaterAssetName = `qingqiuhu-linkforge_${version}_${arch}.AppImage`;
    const debDir = path.join(bundleRoot, "deb");
    const deb = pickSingle(debDir, (n) => n.endsWith(".deb"), "Linux deb 安装包");
    uploads.push({ source: deb, name: `qingqiuhu-linkforge_${version}_${arch}.deb` });
  }

  const signature = readSig(updaterSource);
  uploads.push({ source: updaterSource, name: updaterAssetName });
  uploads.push({ source: `${updaterSource}.sig`, name: `${updaterAssetName}.sig` });

  for (const item of uploads) {
    if (!/^[\x21-\x7e]+$/.test(item.name)) {
      throw new Error(`资产名包含非 ASCII 字符：${item.name}`);
    }
    fs.copyFileSync(item.source, path.join(outDir, item.name));
    console.log(`暂存 ${path.basename(item.source)} -> ${item.name}`);
  }

  const url = `https://github.com/${repo}/releases/download/${tag}/${encodeURIComponent(updaterAssetName)}`;
  const partFile = path.join(outDir, `manifest-${platform}.json`);
  fs.writeFileSync(partFile, `${JSON.stringify({ [platform]: { signature, url } }, null, 2)}\n`, "utf8");
  console.log(`清单片段：${partFile}`);
}

function cmdManifest(args) {
  const dir = path.resolve(requireArg(args, "dir"));
  const version = stripTag(requireArg(args, "version"));
  assertSemver(version);
  const notesFile = typeof args["notes-file"] === "string" ? path.resolve(args["notes-file"]) : null;
  if (notesFile && !fs.existsSync(notesFile)) throw new Error(`发布说明文件不存在：${notesFile}`);
  const notes = notesFile ? fs.readFileSync(notesFile, "utf8").replace(/\r\n/g, "\n").trim() : "";

  const parts = listFiles(dir).filter((f) => /^manifest-.+\.json$/.test(path.basename(f)));
  if (parts.length === 0) throw new Error(`目录 ${dir} 下没有清单片段 manifest-*.json`);
  const merged = {};
  for (const part of parts) {
    const data = JSON.parse(fs.readFileSync(part, "utf8"));
    for (const [platform, entry] of Object.entries(data)) {
      if (merged[platform]) throw new Error(`平台 ${platform} 的清单片段重复`);
      if (!entry || typeof entry.signature !== "string" || !entry.signature.trim()) {
        throw new Error(`平台 ${platform} 的签名内容为空`);
      }
      if (typeof entry.url !== "string" || !/^https:\/\//.test(entry.url)) {
        throw new Error(`平台 ${platform} 的下载地址不是 HTTPS：${entry.url}`);
      }
      merged[platform] = { signature: entry.signature.trim(), url: entry.url };
    }
  }
  const missing = REQUIRED_PLATFORMS.filter((p) => !merged[p]);
  if (missing.length > 0) throw new Error(`清单缺少平台：${missing.join("、")}`);

  const platforms = {};
  for (const platform of REQUIRED_PLATFORMS) {
    platforms[platform] = merged[platform];
  }
  const manifest = {
    version,
    notes,
    pub_date: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    platforms,
  };
  const outFile = path.join(dir, "latest.json");
  fs.writeFileSync(outFile, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
  console.log(`已生成更新清单：${outFile}`);
  console.log(`  版本：${version}，平台：${Object.keys(platforms).join("、")}`);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchWithRetry(url, options, attempts = 8) {
  let lastError = null;
  for (let i = 1; i <= attempts; i += 1) {
    try {
      const response = await fetch(url, { ...options, redirect: "follow", headers: { "cache-control": "no-cache", ...(options?.headers ?? {}) } });
      if (response.ok) return response;
      lastError = new Error(`HTTP ${response.status} ${response.statusText}`);
    } catch (error) {
      lastError = error;
    }
    if (i < attempts) await sleep(4000);
  }
  throw new Error(`请求失败（已重试 ${attempts} 次）：${url}：${lastError?.message ?? lastError}`);
}

async function cmdVerify(args) {
  const url = requireArg(args, "url");
  const version = stripTag(requireArg(args, "version"));
  const response = await fetchWithRetry(url, { method: "GET" });
  const manifest = await response.json();
  if (manifest.version !== version) {
    throw new Error(`线上清单版本 ${manifest.version} 与期望 ${version} 不一致`);
  }
  if (!manifest.platforms || typeof manifest.platforms !== "object") {
    throw new Error("线上清单缺少 platforms 字段");
  }
  for (const platform of REQUIRED_PLATFORMS) {
    const entry = manifest.platforms[platform];
    if (!entry || !entry.signature || !entry.url) {
      throw new Error(`线上清单缺少平台 ${platform} 或字段不完整`);
    }
    const artifact = await fetchWithRetry(entry.url, { method: "HEAD" });
    console.log(`  ${platform}: HTTP ${artifact.status} ${entry.url}`);
  }
  console.log("线上清单与四平台资产可达性校验通过");
}

const COMMANDS = {
  check: cmdCheck,
  notes: cmdNotes,
  stage: cmdStage,
  manifest: cmdManifest,
  verify: cmdVerify,
};

const [command, ...rest] = process.argv.slice(2);
if (!command || !COMMANDS[command]) {
  console.error(`用法：node scripts/ci/release.mjs <${Object.keys(COMMANDS).join("|")}> [参数]`);
  process.exit(2);
}
try {
  await COMMANDS[command](parseArgs(rest));
} catch (error) {
  console.error(`错误：${error.message}`);
  process.exit(1);
}
