import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import { t, tf } from "../lib/i18n";
import {
  isTauri,
  codesignCollectFiles,
  codesignCreateCa,
  codesignDeleteCa,
  codesignDeleteIdentity,
  codesignDirOf,
  codesignExportPfx,
  codesignExportRoot,
  codesignImportPfx,
  codesignIssueIdentity,
  codesignOverview,
  codesignSaveManifest,
  codesignSignBatch,
  codesignVerifyFiles,
  onCodeSignProgress,
} from "../lib/api";
import type {
  CodeSignBatchResult,
  CodeSignCertMeta,
  CodeSignFileResult,
  CodeSignOutputMode,
  CodeSignOverview,
  CodeSignVerifyReport,
} from "../lib/types";

type Tab = "certs" | "sign" | "verify";

const TAB_LABEL: Record<Tab, string> = {
  certs: "证书身份",
  sign: "批量签名",
  verify: "验签",
};

const SOURCE_LABEL: Record<string, string> = {
  generated: "本工具生成",
  imported: "外部导入",
};

const SIGN_STATUS_TONE: Record<string, string> = {
  signed: "ok",
  skipped: "muted",
  failed: "bad",
};

const SIGN_STATUS_LABEL: Record<string, string> = {
  signed: "已签名",
  skipped: "已跳过",
  failed: "失败",
};

const VERIFY_TONE: Record<string, string> = {
  valid: "ok",
  untrusted: "warn",
  invalid: "bad",
  unsigned: "muted",
};

const VERIFY_LABEL: Record<string, string> = {
  valid: "有效",
  untrusted: "未受信任",
  invalid: "无效",
  unsigned: "未签名",
};

const OUT_MODE_LABEL: Record<CodeSignOutputMode, string> = {
  inPlace: "覆盖原文件",
  backup: "备份 .bak",
  outDir: "输出到目录",
};

/** 签发数字签名证书的默认身份信息：直接作为输入框初值与签发后的回落值，避免空表单无法直接签发。 */
const DEFAULT_ID_CN = "Qingqiuhu Digital Signature";
const DEFAULT_ID_ORG = "Qingqiuhu Technology Co., Ltd.";

function fmtDate(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString("zh-CN");
}

function fmtTime(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString("zh-CN");
}

function daysTone(days: number): string {
  if (days < 0) return "bad";
  if (days < 30) return "warn";
  return "ok";
}

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

function sizeDelta(r: CodeSignFileResult): string {
  if (r.sizeBefore === 0 && r.sizeAfter === 0) return "—";
  if (r.sizeBefore === r.sizeAfter) return fmtBytes(r.sizeAfter);
  return `${fmtBytes(r.sizeBefore)} → ${fmtBytes(r.sizeAfter)}`;
}

/** 路径按行拆分（路径里可能含空格或逗号，只认换行）。 */
function splitLines(text: string): string[] {
  return text
    .split(/[\r\n]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** 扩展名 / 时间戳地址按逗号、空白或分号拆分。 */
function splitCsv(text: string): string[] {
  return text
    .split(/[\s,，;；]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** 目录 / 文件浏览结果统一为数组；取消返回空数组。 */
function toPaths(picked: string | string[] | null): string[] {
  if (!picked) return [];
  return Array.isArray(picked) ? picked : [picked];
}

/** 把新选择的路径按行并入文本框，去重且不覆盖用户已填内容。 */
function appendPaths(current: string, picked: string[]): string {
  const lines = splitLines(current);
  const seen = new Set(lines);
  for (const p of picked) {
    if (!seen.has(p)) {
      lines.push(p);
      seen.add(p);
    }
  }
  return lines.join("\n");
}

function boolText(v: boolean): string {
  return v ? t("是") : t("否");
}

function Kv({ k, v }: { k: string; v: string }) {
  return (
    <div className="kv-row">
      <span className="kv-k" style={{ width: 104 }}>
        {k}
      </span>
      <span className="kv-v">{v}</span>
    </div>
  );
}

export default function CodeSign() {
  const [overview, setOverview] = useState<CodeSignOverview | null>(null);
  const [tab, setTab] = useState<Tab>("certs");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  // ---- 证书身份：新建根 CA ----
  const [showCaForm, setShowCaForm] = useState(false);
  const [caCn, setCaCn] = useState("Qingqiuhu Digital Signature Root CA");
  const [caOrg, setCaOrg] = useState("Qingqiuhu Technology Co., Ltd.");
  const [caOu, setCaOu] = useState("");
  const [caCountry, setCaCountry] = useState("CN");
  const [caDays, setCaDays] = useState(3650);
  const [caKeyBits, setCaKeyBits] = useState(2048);
  const [activeCa, setActiveCa] = useState("");

  // ---- 证书身份：签发签名证书 ----
  const [idCn, setIdCn] = useState(DEFAULT_ID_CN);
  const [idOrg, setIdOrg] = useState(DEFAULT_ID_ORG);
  const [idDays, setIdDays] = useState(730);

  // ---- 证书身份：导入 PFX ----
  const [importPath, setImportPath] = useState("");
  const [importPass, setImportPass] = useState("");

  // ---- 证书身份：导出 PFX ----
  const [pfxFor, setPfxFor] = useState("");
  const [pfxPass, setPfxPass] = useState("");
  const [lastExport, setLastExport] = useState("");

  // ---- 批量签名 ----
  const [identityId, setIdentityId] = useState("");
  const [signPathsText, setSignPathsText] = useState("");
  const [recursive, setRecursive] = useState(false);
  const [extensionsText, setExtensionsText] = useState("exe,dll");
  const [tsaText, setTsaText] = useState("");
  const [allowNoTimestamp, setAllowNoTimestamp] = useState(false);
  const [skipThirdParty, setSkipThirdParty] = useState(true);
  const [outputMode, setOutputMode] = useState<CodeSignOutputMode>("inPlace");
  const [outDir, setOutDir] = useState("");
  const [concurrency, setConcurrency] = useState(3);
  const [collected, setCollected] = useState<string[] | null>(null);
  const [signing, setSigning] = useState(false);
  const [batch, setBatch] = useState<CodeSignBatchResult | null>(null);
  const [liveResults, setLiveResults] = useState<CodeSignFileResult[]>([]);
  const [manifestPath, setManifestPath] = useState("");

  // ---- 验签 ----
  const [verifyPathsText, setVerifyPathsText] = useState("");
  const [reports, setReports] = useState<CodeSignVerifyReport[] | null>(null);

  const unlistenRef = useRef<(() => void) | null>(null);
  const signingRef = useRef(false);
  const tsaInitRef = useRef(false);

  const refresh = useCallback(async () => {
    try {
      const data = await codesignOverview();
      setOverview(data);
      setActiveCa((cur) => (data.cas.some((c) => c.id === cur) ? cur : (data.cas[0]?.id ?? "")));
      setIdentityId((cur) =>
        data.identities.some((c) => c.id === cur) ? cur : (data.identities[0]?.id ?? ""),
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // 默认时间戳地址只灌一次，之后尊重用户的修改
  useEffect(() => {
    if (overview && !tsaInitRef.current) {
      tsaInitRef.current = true;
      setTsaText(overview.defaultTsa.join(", "));
    }
  }, [overview]);

  // 订阅逐文件签名进度；组件卸载时取消订阅
  useEffect(() => {
    let cancelled = false;
    void onCodeSignProgress((r) => {
      if (signingRef.current) setLiveResults((cur) => [...cur, r]);
    }).then((fn) => {
      if (cancelled) fn();
      else unlistenRef.current = fn;
    });
    return () => {
      cancelled = true;
      unlistenRef.current?.();
      unlistenRef.current = null;
    };
  }, []);

  async function run<T>(fn: () => Promise<T>, okMsg?: string): Promise<T | null> {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const r = await fn();
      if (okMsg) setNotice(okMsg);
      return r;
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return null;
    } finally {
      setBusy(false);
    }
  }

  // ---------------------------------------------------------------- 证书身份

  async function createCa() {
    if (!caCn.trim()) {
      setError(t("请填写 CA 名称（CN）。"));
      return;
    }
    const created = await run(
      () =>
        codesignCreateCa({
          commonName: caCn.trim(),
          organization: caOrg.trim() || null,
          organizationalUnit: caOu.trim() || null,
          country: caCountry.trim() || null,
          validityDays: caDays,
          keyBits: caKeyBits,
        }),
      t("根 CA 创建成功。"),
    );
    if (created) {
      setShowCaForm(false);
      setActiveCa(created.id);
      await refresh();
    }
  }

  async function issueIdentity() {
    if (!activeCa) {
      setError(t("请先创建或选择一个根 CA。"));
      return;
    }
    if (!idCn.trim()) {
      setError(t("请填写签名身份名称（CN）。"));
      return;
    }
    const created = await run(
      () =>
        codesignIssueIdentity({
          caId: activeCa,
          commonName: idCn.trim(),
          organization: idOrg.trim() || null,
          validityDays: idDays,
        }),
      t("数字签名证书已签发。"),
    );
    if (created) {
      setIdCn(DEFAULT_ID_CN);
      setIdOrg(DEFAULT_ID_ORG);
      await refresh();
    }
  }

  async function pickPaths(directory: boolean, multiple: boolean, title: string): Promise<string[]> {
    if (!isTauri) {
      setError(t("浏览选择需要在桌面应用中使用。"));
      return [];
    }
    try {
      const picked = await open({ directory, multiple, title });
      return toPaths(picked);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return [];
    }
  }

  async function pickSignPaths(directory: boolean) {
    const picked = await pickPaths(
      directory,
      true,
      directory ? t("选择要签名的目录") : t("选择要签名的文件"),
    );
    if (picked.length === 0) return;
    setSignPathsText((cur) => appendPaths(cur, picked));
  }

  async function pickOutDir() {
    const picked = await pickPaths(true, false, t("选择输出目录"));
    if (picked.length > 0) setOutDir(picked[0]);
  }

  async function importPfx() {
    if (!importPath.trim()) {
      setError(t("请填写 PFX 文件路径。"));
      return;
    }
    const created = await run(
      () => codesignImportPfx(importPath.trim(), importPass),
      t("PFX 已导入为签名身份。"),
    );
    if (created) {
      setImportPath("");
      setImportPass("");
      await refresh();
    }
  }

  async function exportRoot(ca: CodeSignCertMeta) {
    const path = await run(() => codesignExportRoot(ca.id));
    if (path) {
      setLastExport(path);
      await revealItemInDir(path).catch(() => undefined);
    }
  }

  async function exportPfx(id: string) {
    if (pfxPass.length < 4) {
      setError(t("导出 PFX 的口令至少 4 位。"));
      return;
    }
    const path = await run(() => codesignExportPfx(id, pfxPass));
    if (path) {
      setLastExport(path);
      setPfxFor("");
      setPfxPass("");
      await revealItemInDir(path).catch(() => undefined);
    }
  }

  async function openDir(kind: "ca" | "identity", id: string) {
    setError("");
    try {
      const dir = await codesignDirOf(kind, id);
      await revealItemInDir(dir);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function removeCa(id: string) {
    if (!window.confirm(t("确定删除该根 CA？其证书文件会一并保留在磁盘上。"))) return;
    await run(() => codesignDeleteCa(id), t("根 CA 已删除。"));
    await refresh();
  }

  async function removeIdentity(id: string) {
    if (!window.confirm(t("确定删除该签名身份？私钥与证书文件会被一并删除，无法恢复。"))) return;
    if (pfxFor === id) setPfxFor("");
    await run(() => codesignDeleteIdentity(id), t("签名身份已删除。"));
    await refresh();
  }

  // ---------------------------------------------------------------- 批量签名

  function buildOptions() {
    return {
      paths: splitLines(signPathsText),
      recursive,
      extensions: splitCsv(extensionsText),
      tsaUrls: splitCsv(tsaText),
      allowNoTimestamp,
      skipThirdParty,
      outputMode,
      outDir: outputMode === "outDir" ? outDir.trim() : null,
      concurrency,
    };
  }

  async function scanFiles() {
    if (splitLines(signPathsText).length === 0) {
      setError(t("请填写至少一个文件或目录路径。"));
      return;
    }
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const list = await codesignCollectFiles(
        splitLines(signPathsText),
        recursive,
        splitCsv(extensionsText),
      );
      setCollected(list);
      setNotice(tf("共找到 {0} 个待签名文件。", list.length));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function startSign() {
    if (!identityId) {
      setError(t("请先选择签名身份。"));
      return;
    }
    if (splitLines(signPathsText).length === 0) {
      setError(t("请填写至少一个文件或目录路径。"));
      return;
    }
    if (outputMode === "outDir" && !outDir.trim()) {
      setError(t("请填写输出目录。"));
      return;
    }
    setBusy(true);
    setError("");
    setNotice("");
    setBatch(null);
    setLiveResults([]);
    setManifestPath("");
    signingRef.current = true;
    setSigning(true);
    try {
      const res = await codesignSignBatch(identityId, buildOptions());
      setBatch(res);
      setNotice(tf("签名完成：成功 {0}，跳过 {1}，失败 {2}。", res.signed, res.skipped, res.failed));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      signingRef.current = false;
      setSigning(false);
      setBusy(false);
    }
  }

  async function exportManifest() {
    if (!batch) return;
    const path = await run(() => codesignSaveManifest(batch), t("签名清单已导出。"));
    if (path) setManifestPath(path);
  }

  // ---------------------------------------------------------------- 验签

  async function verifyFiles() {
    if (splitLines(verifyPathsText).length === 0) {
      setError(t("请填写至少一个待验签文件路径。"));
      return;
    }
    const list = await run(() => codesignVerifyFiles(splitLines(verifyPathsText)));
    if (list) setReports(list);
  }

  const cas = overview?.cas ?? [];
  const identities = overview?.identities ?? [];
  const activeCaMeta = cas.find((c) => c.id === activeCa);
  const shownResults = batch ? batch.results : liveResults;

  return (
    <div className="stack">
      {overview && (
        <div className="alert info">
          {t("私钥以加密 PKCS#12 保存在")}
          <span className="mono">{overview.rootDir}</span>
          {t("，保护口令保存在系统凭据管理器（")}
          <span className="mono">{overview.secretBackend}</span>
          {t("）。将导出的根证书通过组策略（GPO）部署到「受信任的根证书颁发机构」，客户端才会信任签名。")}
        </div>
      )}

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert ok">{notice}</div>}

      <div className="segmented" style={{ justifySelf: "start" }}>
        {(Object.keys(TAB_LABEL) as Tab[]).map((k) => (
          <button
            key={k}
            type="button"
            className={tab === k ? "on" : ""}
            onClick={() => setTab(k)}
          >
            {t(TAB_LABEL[k])}
          </button>
        ))}
      </div>

      {/* ---------------------------------------------------------------- 证书身份 */}
      {tab === "certs" && (
        <>
          {lastExport && (
            <div
              className="alert ok"
              style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}
            >
              <span>{t("已导出：")}</span>
              <span className="mono" style={{ overflowWrap: "anywhere" }}>
                {lastExport}
              </span>
              <button
                className="btn"
                type="button"
                onClick={() => void revealItemInDir(lastExport).catch(() => undefined)}
              >
                {t("在文件夹中显示")}
              </button>
            </div>
          )}

          <section className="card">
            <div className="card-head">
              <span className="card-title">{t("根证书（CA）")}</span>
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <span className="card-hint">{tf("共 {0} 个", cas.length)}</span>
                <button
                  className="btn"
                  type="button"
                  onClick={() => setShowCaForm((v) => !v)}
                >
                  {showCaForm ? t("收起") : t("新建根 CA")}
                </button>
              </div>
            </div>

            {showCaForm && (
              <>
                <div className="form-row">
                  <div className="field" style={{ flex: "1 1 240px" }}>
                    <label htmlFor="cs-ca-cn">{t("CA 名称 (CN)")}</label>
                    <input
                      id="cs-ca-cn"
                      className="input mono"
                      value={caCn}
                      onChange={(e) => setCaCn(e.target.value)}
                    />
                  </div>
                  <div className="field" style={{ flex: "1 1 200px" }}>
                    <label htmlFor="cs-ca-org">{t("组织 (O)")}</label>
                    <input
                      id="cs-ca-org"
                      className="input"
                      value={caOrg}
                      onChange={(e) => setCaOrg(e.target.value)}
                    />
                  </div>
                  <div className="field" style={{ flex: "1 1 160px" }}>
                    <label htmlFor="cs-ca-ou">{t("部门 (OU)")}</label>
                    <input
                      id="cs-ca-ou"
                      className="input"
                      value={caOu}
                      onChange={(e) => setCaOu(e.target.value)}
                      placeholder={t("可留空")}
                    />
                  </div>
                </div>

                <div className="form-row" style={{ marginTop: 12 }}>
                  <div className="field" style={{ width: 100 }}>
                    <label htmlFor="cs-ca-country">{t("国家")}</label>
                    <input
                      id="cs-ca-country"
                      className="input mono"
                      value={caCountry}
                      onChange={(e) => setCaCountry(e.target.value)}
                      placeholder="CN"
                    />
                  </div>
                  <div className="field" style={{ width: 140 }}>
                    <label htmlFor="cs-ca-days">{t("有效期（天）")}</label>
                    <input
                      id="cs-ca-days"
                      className="input mono"
                      value={caDays}
                      onChange={(e) => setCaDays(Number(e.target.value) || 3650)}
                    />
                  </div>
                  <div className="field" style={{ width: 140 }}>
                    <label htmlFor="cs-ca-bits">{t("密钥位数")}</label>
                    <select
                      id="cs-ca-bits"
                      className="select"
                      value={caKeyBits}
                      onChange={(e) => setCaKeyBits(Number(e.target.value))}
                    >
                      <option value={2048}>RSA 2048</option>
                      <option value={3072}>RSA 3072</option>
                    </select>
                  </div>
                  <button
                    className="btn primary"
                    type="button"
                    disabled={busy}
                    onClick={() => void createCa()}
                  >
                    {t("创建根 CA")}
                  </button>
                </div>
              </>
            )}

            {cas.length === 0 ? (
              <div className="empty" style={{ marginTop: 12 }}>
                {t("还没有数字签名根 CA。先创建一个根证书，再用它签发数字签名证书。")}
              </div>
            ) : (
              <table className="table" style={{ marginTop: 12 }}>
                <thead>
                  <tr>
                    <th style={{ width: 36 }} />
                    <th>{t("名称")}</th>
                    <th>{t("主体 (Subject)")}</th>
                    <th>{t("指纹 (SHA-256)")}</th>
                    <th style={{ width: 110 }}>{t("到期")}</th>
                    <th style={{ width: 96 }}>{t("来源")}</th>
                    <th style={{ width: 230 }}>{t("操作")}</th>
                  </tr>
                </thead>
                <tbody>
                  {cas.map((ca) => (
                    <tr
                      key={ca.id}
                      onClick={() => setActiveCa(ca.id)}
                      style={{ cursor: "pointer" }}
                    >
                      <td>
                        <input type="radio" checked={activeCa === ca.id} readOnly />
                      </td>
                      <td>{ca.commonName}</td>
                      <td className="mono muted-cell" style={{ fontSize: 12 }}>
                        {ca.subject}
                      </td>
                      <td
                        className="mono muted-cell"
                        style={{ fontSize: 11, maxWidth: 220 }}
                        title={ca.fingerprint}
                      >
                        {ca.fingerprint}
                      </td>
                      <td>
                        <span className={`tag ${daysTone(ca.daysRemaining)}`}>
                          {fmtDate(ca.notAfter)}
                        </span>
                        <div className="card-hint" style={{ marginTop: 2 }}>
                          {tf("剩余 {0} 天", ca.daysRemaining)}
                        </div>
                      </td>
                      <td className="muted-cell">{t(SOURCE_LABEL[ca.source] ?? ca.source)}</td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          <button
                            className="btn"
                            type="button"
                            disabled={busy}
                            onClick={() => void exportRoot(ca)}
                          >
                            {t("导出根证书")}
                          </button>
                          <button
                            className="btn"
                            type="button"
                            onClick={() => void openDir("ca", ca.id)}
                          >
                            {t("目录")}
                          </button>
                          <button
                            className="btn"
                            type="button"
                            disabled={busy}
                            onClick={() => void removeCa(ca.id)}
                          >
                            {t("删除")}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>

          <section className="card">
            <div className="card-head">
              <span className="card-title">{t("签发数字签名证书")}</span>
              <span className="card-hint">
                {activeCaMeta
                  ? tf("签发者：{0}", activeCaMeta.commonName)
                  : t("请先创建或选择一个根 CA")}
              </span>
            </div>

            <div className="form-row">
              <div className="field" style={{ flex: "1 1 240px" }}>
                <label htmlFor="cs-id-cn">{t("名称 (CN)")}</label>
                <input
                  id="cs-id-cn"
                  className="input mono"
                  value={idCn}
                  onChange={(e) => setIdCn(e.target.value)}
                  placeholder={DEFAULT_ID_CN}
                />
              </div>
              <div className="field" style={{ flex: "1 1 240px" }}>
                <label htmlFor="cs-id-org">{t("组织 (O)")}</label>
                <input
                  id="cs-id-org"
                  className="input"
                  value={idOrg}
                  onChange={(e) => setIdOrg(e.target.value)}
                  placeholder={DEFAULT_ID_ORG}
                />
              </div>
              <div className="field" style={{ width: 140 }}>
                <label htmlFor="cs-id-days">{t("有效期（天）")}</label>
                <input
                  id="cs-id-days"
                  className="input mono"
                  value={idDays}
                  onChange={(e) => setIdDays(Number(e.target.value) || 730)}
                />
              </div>
              <button
                className="btn primary"
                type="button"
                disabled={busy || !activeCa}
                onClick={() => void issueIdentity()}
              >
                {t("签发")}
              </button>
            </div>

            <div className="card-hint" style={{ marginTop: 10 }}>
              {t("证书有效期会被 CA 的剩余有效期截断；更长期限请重建 CA。")}
            </div>
          </section>

          <section className="card">
            <div className="card-head">
              <span className="card-title">{t("签名身份")}</span>
              <span className="card-hint">{tf("共 {0} 个", identities.length)}</span>
            </div>

            {identities.length === 0 ? (
              <div className="empty" style={{ marginTop: 8 }}>
                {t("还没有签名身份。用选中的根 CA 签发一个，或导入现有的 PFX。")}
              </div>
            ) : (
              <table className="table" style={{ marginTop: 8 }}>
                <thead>
                  <tr>
                    <th>{t("名称")}</th>
                    <th>{t("所属 CA")}</th>
                    <th>{t("指纹 (SHA-256)")}</th>
                    <th style={{ width: 110 }}>{t("到期")}</th>
                    <th style={{ width: 96 }}>{t("来源")}</th>
                    <th style={{ width: 240 }}>{t("操作")}</th>
                  </tr>
                </thead>
                <tbody>
                  {identities.map((ident) => {
                    const caName = cas.find((c) => c.id === ident.caId)?.commonName;
                    return (
                      <Fragment key={ident.id}>
                        <tr>
                          <td className="mono">{ident.commonName}</td>
                          <td className="muted-cell">{caName || "—"}</td>
                          <td
                            className="mono muted-cell"
                            style={{ fontSize: 11, maxWidth: 220 }}
                            title={ident.fingerprint}
                          >
                            {ident.fingerprint}
                          </td>
                          <td>
                            <span className={`tag ${daysTone(ident.daysRemaining)}`}>
                              {fmtDate(ident.notAfter)}
                            </span>
                            <div className="card-hint" style={{ marginTop: 2 }}>
                              {tf("剩余 {0} 天", ident.daysRemaining)}
                            </div>
                          </td>
                          <td className="muted-cell">
                            {t(SOURCE_LABEL[ident.source] ?? ident.source)}
                          </td>
                          <td>
                            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                              <button
                                className="btn"
                                type="button"
                                onClick={() => {
                                  setPfxFor(pfxFor === ident.id ? "" : ident.id);
                                  setPfxPass("");
                                }}
                              >
                                {t("导出 PFX")}
                              </button>
                              <button
                                className="btn"
                                type="button"
                                onClick={() => void openDir("identity", ident.id)}
                              >
                                {t("目录")}
                              </button>
                              <button
                                className="btn"
                                type="button"
                                disabled={busy}
                                onClick={() => void removeIdentity(ident.id)}
                              >
                                {t("删除")}
                              </button>
                            </div>
                          </td>
                        </tr>

                        {pfxFor === ident.id && (
                          <tr>
                            <td colSpan={6}>
                              <div className="form-row" style={{ marginTop: 4 }}>
                                <div className="field" style={{ flex: "1 1 260px" }}>
                                  <label htmlFor={`cs-pfx-pass-${ident.id}`}>
                                    {t("PFX 口令（用于保护导出的私钥）")}
                                  </label>
                                  <input
                                    id={`cs-pfx-pass-${ident.id}`}
                                    className="input mono"
                                    type="password"
                                    value={pfxPass}
                                    onChange={(e) => setPfxPass(e.target.value)}
                                    onKeyDown={(e) => e.key === "Enter" && void exportPfx(ident.id)}
                                    placeholder={t("至少 4 位")}
                                  />
                                </div>
                                <button
                                  className="btn primary"
                                  type="button"
                                  disabled={busy}
                                  onClick={() => void exportPfx(ident.id)}
                                >
                                  {t("生成 .pfx")}
                                </button>
                              </div>
                              <div className="card-hint" style={{ marginTop: 8 }}>
                                {t("导出的 PFX 含私钥与证书链，请妥善保管并只在可信机器上导入。")}
                              </div>
                            </td>
                          </tr>
                        )}
                    </Fragment>
                  );
                })}
              </tbody>
              </table>
            )}
          </section>

          <section className="card">
            <div className="card-head">
              <span className="card-title">{t("导入 PFX")}</span>
              <span className="card-hint">
                {t("导入公网 CA 或其它工具签发的数字签名证书（PFX/P12）")}
              </span>
            </div>
            <div className="form-row">
              <div className="field" style={{ flex: "1 1 300px" }}>
                <label htmlFor="cs-import-path">{t("PFX 文件路径")}</label>
                <input
                  id="cs-import-path"
                  className="input mono"
                  value={importPath}
                  onChange={(e) => setImportPath(e.target.value)}
                  placeholder="C:\\certs\\codesign.pfx"
                />
              </div>
              <div className="field" style={{ width: 200 }}>
                <label htmlFor="cs-import-pass">{t("口令")}</label>
                <input
                  id="cs-import-pass"
                  className="input mono"
                  type="password"
                  value={importPass}
                  onChange={(e) => setImportPass(e.target.value)}
                  placeholder={t("PFX 口令")}
                />
              </div>
              <button
                className="btn primary"
                type="button"
                disabled={busy}
                onClick={() => void importPfx()}
              >
                {t("导入 PFX")}
              </button>
            </div>
          </section>
        </>
      )}

      {/* ---------------------------------------------------------------- 批量签名 */}
      {tab === "sign" && (
        <>
          <section className="card">
            <div className="card-head">
              <span className="card-title">{t("签名参数")}</span>
              <span className="card-hint">{tf("共 {0} 个签名身份", identities.length)}</span>
            </div>

            <div className="form-row">
              <div className="field" style={{ flex: "1 1 300px" }}>
                <label htmlFor="cs-identity">{t("签名身份")}</label>
                <select
                  id="cs-identity"
                  className="select"
                  value={identityId}
                  onChange={(e) => setIdentityId(e.target.value)}
                  disabled={signing}
                >
                  {identities.length === 0 && (
                    <option value="">{t("暂无签名身份，请先在「证书身份」中创建")}</option>
                  )}
                  {identities.map((ident) => (
                    <option key={ident.id} value={ident.id}>
                      {ident.commonName}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field" style={{ width: 150 }}>
                <label htmlFor="cs-ext">{t("扩展名（逗号分隔）")}</label>
                <input
                  id="cs-ext"
                  className="input mono"
                  value={extensionsText}
                  onChange={(e) => setExtensionsText(e.target.value)}
                  placeholder="exe,dll"
                  disabled={signing}
                />
              </div>
              <div className="field" style={{ width: 110 }}>
                <label htmlFor="cs-conc">{t("并发数（1-8）")}</label>
                <input
                  id="cs-conc"
                  className="input mono"
                  type="number"
                  min={1}
                  max={8}
                  value={concurrency}
                  onChange={(e) =>
                    setConcurrency(Math.min(8, Math.max(1, Number(e.target.value) || 3)))
                  }
                  disabled={signing}
                />
              </div>
            </div>

            <div className="field" style={{ marginTop: 12 }}>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 8,
                  marginBottom: 6,
                  flexWrap: "wrap",
                }}
              >
                <label htmlFor="cs-paths">{t("文件或目录路径（每行一个）")}</label>
                <span style={{ display: "flex", gap: 6 }}>
                  <button
                    className="btn"
                    type="button"
                    disabled={signing}
                    onClick={() => void pickSignPaths(true)}
                  >
                    {t("选择目录")}
                  </button>
                  <button
                    className="btn"
                    type="button"
                    disabled={signing}
                    onClick={() => void pickSignPaths(false)}
                  >
                    {t("选择文件")}
                  </button>
                </span>
              </div>
              <textarea
                id="cs-paths"
                className="textarea mono"
                value={signPathsText}
                onChange={(e) => setSignPathsText(e.target.value)}
                placeholder={"C:////build////app.exe//nC:////build////dist"}
                disabled={signing}
              />
            </div>

            <div className="field" style={{ marginTop: 12 }}>
              <label htmlFor="cs-tsa">{t("时间戳地址（逗号分隔，留空使用默认）")}</label>
              <input
                id="cs-tsa"
                className="input mono"
                value={tsaText}
                onChange={(e) => setTsaText(e.target.value)}
                placeholder="http://timestamp.digicert.com, http://timestamp.sectigo.com"
                disabled={signing}
              />
            </div>

            <div className="check-row" style={{ marginTop: 12 }}>
              <label className="check">
                <input
                  type="checkbox"
                  checked={recursive}
                  onChange={(e) => setRecursive(e.target.checked)}
                  disabled={signing}
                />
                {t("递归子目录")}
              </label>
              <label className="check">
                <input
                  type="checkbox"
                  checked={skipThirdParty}
                  onChange={(e) => setSkipThirdParty(e.target.checked)}
                  disabled={signing}
                />
                {t("跳过第三方已签文件")}
              </label>
              <label className="check">
                <input
                  type="checkbox"
                  checked={allowNoTimestamp}
                  onChange={(e) => setAllowNoTimestamp(e.target.checked)}
                  disabled={signing}
                />
                {t("允许无时间戳（不推荐）")}
              </label>
            </div>

            <div className="check-row" style={{ marginTop: 12 }}>
              <span className="card-hint">{t("输出方式")}</span>
              {(Object.keys(OUT_MODE_LABEL) as CodeSignOutputMode[]).map((m) => (
                <label className="check" key={m}>
                  <input
                    type="radio"
                    name="cs-out-mode"
                    checked={outputMode === m}
                    onChange={() => setOutputMode(m)}
                    disabled={signing}
                  />
                  {t(OUT_MODE_LABEL[m])}
                </label>
              ))}
            </div>

            {outputMode === "outDir" && (
              <div className="field" style={{ marginTop: 10 }}>
                <label htmlFor="cs-outdir">{t("输出目录")}</label>
                <div style={{ display: "flex", gap: 8 }}>
                  <input
                    id="cs-outdir"
                    className="input mono"
                    style={{ flex: 1 }}
                    value={outDir}
                    onChange={(e) => setOutDir(e.target.value)}
                    placeholder="C:////signed"
                    disabled={signing}
                  />
                  <button
                    className="btn"
                    type="button"
                    disabled={signing}
                    onClick={() => void pickOutDir()}
                  >
                    {t("选择目录")}
                  </button>
                </div>
              </div>
            )}

            <div className="form-row" style={{ marginTop: 14 }}>
              <button
                className="btn"
                type="button"
                disabled={busy}
                onClick={() => void scanFiles()}
              >
                {t("扫描文件")}
              </button>
              <button
                className="btn primary"
                type="button"
                disabled={busy || identities.length === 0}
                onClick={() => void startSign()}
              >
                {signing ? t("签名中…") : t("开始签名")}
              </button>
              {signing && (
                <span
                  className="card-hint"
                  style={{ display: "inline-flex", alignItems: "center", gap: 8 }}
                >
                  <span className="spin" />
                  {tf("正在签名… 已完成 {0} 个", liveResults.length)}
                </span>
              )}
            </div>

            {outputMode === "outDir" && (
              <div className="card-hint" style={{ marginTop: 10 }}>
                {t("输出目录模式下原文件保持不变，签名后的文件写到指定目录。")}
              </div>
            )}
          </section>

          {collected && (
            <section className="card">
              <div className="card-head">
                <span className="card-title">{t("待签名文件")}</span>
                <span className="card-hint">
                  {collected.length > 200
                    ? tf("共 {0} 个，以下仅展示前 200 个", collected.length)
                    : tf("共 {0} 个", collected.length)}
                </span>
              </div>
              {collected.length === 0 ? (
                <div className="empty">{t("没有找到符合扩展名的文件。")}</div>
              ) : (
                <div className="pre mono" style={{ maxHeight: 180, overflow: "auto" }}>
                  {collected.slice(0, 200).join("\n")}
                </div>
              )}
            </section>
          )}

          {(batch || liveResults.length > 0 || signing) && (
            <section className="card">
              <div className="card-head">
                <span className="card-title">{t("签名结果")}</span>
                <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                  {batch && (
                    <span className="card-hint">
                      {tf("成功 {0} · 跳过 {1} · 失败 {2}", batch.signed, batch.skipped, batch.failed)}
                    </span>
                  )}
                  <button
                    className="btn"
                    type="button"
                    disabled={busy || !batch}
                    onClick={() => void exportManifest()}
                  >
                    {t("导出 manifest")}
                  </button>
                </div>
              </div>

              {batch && (
                <div className="card-hint" style={{ marginBottom: 8 }}>
                  {tf(
                    "共 {0} 个文件 · 开始 {1} · 结束 {2}",
                    batch.total,
                    fmtTime(batch.startedAt),
                    fmtTime(batch.finishedAt),
                  )}
                </div>
              )}

              {manifestPath && (
                <div
                  className="alert ok"
                  style={{
                    marginBottom: 10,
                    display: "flex",
                    alignItems: "center",
                    gap: 10,
                    flexWrap: "wrap",
                  }}
                >
                  <span>{t("签名清单已保存：")}</span>
                  <span className="mono" style={{ overflowWrap: "anywhere" }}>
                    {manifestPath}
                  </span>
                  <button
                    className="btn"
                    type="button"
                    onClick={() => void revealItemInDir(manifestPath).catch(() => undefined)}
                  >
                    {t("在文件夹中显示")}
                  </button>
                </div>
              )}

              {shownResults.length === 0 ? (
                signing ? (
                  <div className="progress-line">
                    <span className="spin" />
                    <span>{t("正在等待第一个文件的结果…")}</span>
                  </div>
                ) : (
                  <div className="empty">{t("还没有签名结果。")}</div>
                )
              ) : (
                <table className="table">
                  <thead>
                    <tr>
                      <th style={{ width: 84 }}>{t("状态")}</th>
                      <th>{t("文件名")}</th>
                      <th style={{ width: 150 }}>{t("大小变化")}</th>
                      <th style={{ width: 160 }}>{t("时间戳时间")}</th>
                      <th>{t("消息")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shownResults.map((r, idx) => (
                      <tr key={`${r.path}-${idx}`}>
                        <td>
                          <span className={`tag ${SIGN_STATUS_TONE[r.status] ?? "muted"}`}>
                            {t(SIGN_STATUS_LABEL[r.status] ?? r.status)}
                          </span>
                        </td>
                        <td>
                          <div className="mono">{r.fileName}</div>
                          <div className="muted-cell mono" style={{ fontSize: 11 }}>
                            {r.path}
                          </div>
                        </td>
                        <td className="mono">{sizeDelta(r)}</td>
                        <td className="mono">
                          {r.timestampTime
                            ? fmtTime(r.timestampTime)
                            : r.status === "signed" && !r.timestamped
                              ? t("未加时间戳")
                              : "—"}
                        </td>
                        <td
                          className="muted-cell"
                          style={r.status === "failed" ? { color: "var(--danger)" } : undefined}
                        >
                          {r.message || "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </section>
          )}
        </>
      )}

      {/* ---------------------------------------------------------------- 验签 */}
      {tab === "verify" && (
        <>
          <section className="card">
            <div className="card-head">
              <span className="card-title">{t("批量验签")}</span>
              <span className="card-hint">
                {t("untrusted 表示签名完整但本机未信任根证书")}
              </span>
            </div>

            <div className="field">
              <label htmlFor="cs-verify-paths">{t("待验签文件路径（每行一个 exe/dll）")}</label>
              <textarea
                id="cs-verify-paths"
                className="textarea mono"
                value={verifyPathsText}
                onChange={(e) => setVerifyPathsText(e.target.value)}
                placeholder={"C:\\build\\app.exe\nC:\\build\\app.dll"}
              />
            </div>

            <div className="form-row" style={{ marginTop: 12 }}>
              <button
                className="btn primary"
                type="button"
                disabled={busy}
                onClick={() => void verifyFiles()}
              >
                {t("验签")}
              </button>
            </div>

            <div className="card-hint" style={{ marginTop: 10 }}>
              {t("验签会校验 PE 摘要与签名值，并在本机信任链下判断是否可信；untrusted 时把根证书部署到「受信任的根证书颁发机构」后重新验签即可。")}
            </div>
          </section>

          {reports && (
            <section className="card">
              <div className="card-head">
                <span className="card-title">{t("验签结果")}</span>
                <span className="card-hint">{tf("共 {0} 个文件", reports.length)}</span>
              </div>

              {reports.length === 0 ? (
                <div className="empty">{t("还没有验签结果。")}</div>
              ) : (
                <div style={{ display: "grid", gap: 12 }}>
                  {reports.map((r, idx) => (
                    <div
                      key={`${r.path}-${idx}`}
                      style={{
                        padding: "12px 14px",
                        background: "var(--bg)",
                        border: "1px solid var(--border)",
                        borderRadius: "var(--radius)",
                      }}
                    >
                      <div
                        style={{
                          display: "flex",
                          alignItems: "center",
                          gap: 10,
                          flexWrap: "wrap",
                        }}
                      >
                        <span className={`tag ${VERIFY_TONE[r.status] ?? "muted"}`}>
                          {t(VERIFY_LABEL[r.status] ?? r.status)}
                        </span>
                        <strong style={{ fontWeight: 500 }}>{r.fileName}</strong>
                        <span
                          className="card-hint mono"
                          style={{ flex: "1 1 100%", overflowWrap: "anywhere" }}
                        >
                          {r.path}
                        </span>
                      </div>

                      {r.message && (
                        <div style={{ marginTop: 6, fontSize: 13, color: "var(--text-dim)" }}>
                          {r.message}
                        </div>
                      )}

                      <div className="kv" style={{ marginTop: 10 }}>
                        <Kv k={t("签名者")} v={r.signerSubject || "—"} />
                        <Kv k={t("颁发者")} v={r.signerIssuer || "—"} />
                        <Kv k={t("指纹")} v={r.signerFingerprint || "—"} />
                        <Kv k={t("序列号")} v={r.serial || "—"} />
                        <Kv
                          k={t("有效期")}
                          v={
                            r.notBefore || r.notAfter
                              ? `${fmtDate(r.notBefore)} ~ ${fmtDate(r.notAfter)}`
                              : "—"
                          }
                        />
                        <Kv k={t("摘要算法")} v={r.digestAlgorithm || "—"} />
                        <Kv
                          k={t("校验")}
                          v={`${t("PE 摘要")}：${boolText(r.peDigestOk)} · ${t("签名值")}：${boolText(r.signatureOk)}`}
                        />
                        <Kv
                          k={t("时间戳")}
                          v={
                            r.timestamp?.present
                              ? `${r.timestamp.kind || "—"} · ${fmtTime(r.timestamp.genTime)} · ${
                                  r.timestamp.tsaSubject || "—"
                                } · ${t("摘要匹配")}：${boolText(r.timestamp.messageImprintMatches)}`
                              : t("无")
                          }
                        />
                        <Kv
                          k={t("Windows 信任码")}
                          v={
                            r.windowsTrustCode === null || r.windowsTrustCode === undefined
                              ? "—"
                              : String(r.windowsTrustCode)
                          }
                        />
                        <Kv
                          k={t("系统信任")}
                          v={
                            r.systemTrusted
                              ? t("已信任")
                              : r.status === "untrusted"
                                ? t("未信任（签名完整，根证书未部署）")
                                : t("未信任")
                          }
                        />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}
        </>
      )}
    </div>
  );
}
