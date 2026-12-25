# 数字签名（Windows Authenticode）设计

> 状态：已定稿并进入实施（2026-12-25）
> 适用版本：4.0.0-alpha.x 起
> 关联待办：安装包签名与自动更新链路

## 1. 背景与定位

青丘湖Linkforge 面向 Windows / macOS / Linux 提供网络工作台能力，自身发布包含 NSIS 安装包与主程序 exe；同时企业内部也存在给自研 exe / dll 批量签名的需求。本功能为 Linkforge 增加独立的「数字签名」模块，同时服务内部分发与对外发版两类场景：

- 内部分发：使用工具自签的根 CA 与数字签名叶证书，通过域内 GPO 将根证书部署到"受信任的根证书颁发机构"，域内机器显示发布者可信，UAC 显示发布者名称。
- 对外发版：自签证书无法消除公网 SmartScreen 警告（没有公信链与声誉积累），因此签名引擎必须支持导入 PFX 公网证书（含中间证书链），将来换成 OV / EV 证书时只需更换签名身份，不改动签名代码。
- 三项边界已确认：证书同时支持自签生成与导入 PFX；签名引擎用纯 Rust 实现，不调用 signtool.exe 等外部工具；批量链路按"签载荷 → 打包 → 签安装包"全链路实现，MSI 与独立文件 RFC 3161 时间戳（非签名内嵌）不在本期范围。

## 2. 总体结构

新增独立 crate `qqhu-codesign`，不并入 `qqhu-pki`（后者负责 TLS 证书签发，领域、依赖与风险模型均不同）。引擎只做纯字节操作，不依赖 Windows API，三平台均可编译，便于将来在 CI 上直接签署 Windows 产物；仅在 Windows 上验签的权威结论会额外调用系统 WinVerifyTrust，其余平台用纯 Rust 校验降级。

| 模块 | 职责 | 方式 |
|---|---|---|
| `model.rs` | 证书、签名、验签、批量结果的数据模型与输入校验 | 纯逻辑，可单测 |
| `der.rs` | 最小 DER 编码器与解析器 | 自研，避免引入过重 ASN.1 依赖 |
| `cert.rs` | RSA 根 CA 与数字签名叶证书生成、PFX 导入、根证书导出 | `rsa`、`p12`、`x509-parser` |
| `pe.rs` | PE32 / PE32+ 解析、Authenticode 摘要、校验和、尾部证书表读写 | 自研，只读必要偏移 |
| `pkcs7.rs` | Authenticode SignedData 组装与解析（SpcIndirectDataContent、签名属性） | 自研 + `rsa` |
| `timestamp.rs` | RFC 3161 客户端：TimeStampReq 构造、TSP 响应解析、token 嵌入 | `reqwest`(已有) |
| `sign.rs` | 单文件签名与批量调度：过滤、并发、原子替换、manifest | `tokio`(已有) |
| `verify.rs` | 签名解析、摘要复算、证书链信息展示、时间戳信息；Windows 下 WinVerifyTrust 终判 | 自研 + 系统 API |
| `store.rs` | `<数据根>/codesign/` 目录布局与元信息持久化 | 加密 PFX + `qqhu-secret` |

前端在现有导航中新增 Windows 专属模块「数字签名」（按现有 `cfg(target_os = "windows")` 模式隐藏），页内分证书身份、批量签名、验签三块。签名属于高权限动作，不开放给右侧 AI Agent 自动调用。

## 3. 证书层设计

- 两级结构：根 CA 自签（BasicConstraints CA=true，keyUsage keyCertSign + cRLSign）→ 数字签名叶证书（CA=false，EKU 必须为 Code Signing `1.3.6.1.5.5.7.3.3`，keyUsage digitalSignature）。GPO 只部署一次根证书，叶证书 1–2 年到期后就地换发，无需重新部署信任。
- 不复用 `qqhu-pki` 的 TLS 根 CA，两类用途与两种密钥的风险隔离。
- 算法固定 RSA-2048 / 3072 + SHA-256：现有 `qqhu-pki` 依赖 rcgen 的 ring 后端只能出 ECDSA P-256 / Ed25519，而 Authenticode 对 ECDSA 在旧版系统与部分校验链路上支持并不可靠、Ed25519 基本不被支持，因此数字签名侧单独引入纯 Rust 的 `rsa` crate 生成密钥并签名。
- 导入路径：支持带口令的 `.pfx / .p12`，同时导入叶证书、中间证书链与私钥；签名时把叶证书与中间证书一并放进 PKCS#7 证书袋。
- 私钥保护：不沿用现有 pki 的明文 PEM 做法；统一以随机口令加密的 PKCS#12 存储，口令写入 `qqhu-secret`（系统凭据管理器），导入 PFX 时原口令不落盘。
- 根证书导出 `.cer` 供 GPO 部署；界面给出 GPO 路径提示（计算机配置 → Windows 设置 → 安全设置 → 公钥策略 → 受信任的根证书颁发机构），不以"受信任的发布者"替代根证书。

## 4. 签名引擎关键实现

- 摘要：SHA-256，按 Authenticode 规则排除 CheckSum 4 字节、安全目录项 8 字节与尾部证书表；页哈希（`/ph`）不在本期范围。
- 写回：追加 8 字节对齐的 `WIN_CERTIFICATE`（类型 0x0002，revision 0x0200），回填安全目录表项并重算 PE 校验和；先写临时文件，验签通过后原子替换，失败保留原件。
- 重签：已有签名默认整段替换并记录旧签名信息；第三方已签文件（如 Microsoft 的 dll）默认跳过，不覆盖。
- 结构：按 signtool 实际产物对齐——`SpcIndirectDataContent` 的 `SpcPeImageData` 采用固定编码模板，`SignerInfo` 的已认证属性包含 contentType / messageDigest / signingTime，`digestEncryptionAlgorithm` 为 `rsaEncryption`，签名值为对 SET OF 编码后的已认证属性做 RSA PKCS#1 v1.5 + SHA-256。
- 时间戳：对签名值做 SHA-256 作为 messageImprint 发往 TSA，拿到 RFC 3161 TimeStampToken 后校验其 messageImprint 与 genTime，再作为 unsigned attribute（OID `1.3.6.1.4.1.311.3.3.1`）嵌入；TSA 列表可配置，默认 DigiCert 与 Sectigo 双备选，带超时与重试；时间戳失败默认整体签名失败，不静默产出无时间戳签名。
- 验签：本地解析给出签名者、指纹、摘要算法、时间戳时间与 TSA、证书链状态；Windows 上额外调用 WinVerifyTrust 给出与系统一致的结论；篡改任一字节必须判失败。

## 5. 批量签名与发布链路

- 正确顺序：构建 → 写入 bundle 类型标记（`__TAURI_BUNDLE_TYPE_VAR_UNK` → `__TAURI_BUNDLE_TYPE_VAR_NSS`）→ 签 `target/release` 下自家 exe / dll（跳过第三方已签）→ `pnpm tauri bundle --bundles nsis --no-binary-patching` 打包 → 签安装包 → 重算 updater `.sig`。Tauri 打包阶段默认会就地改写主程序的 bundle 类型标记，若发生在签名之后会让 Authenticode 摘要立刻失配，因此必须先写入标记，并在打包阶段禁止再次改写；安装包签名不会传递给安装后的文件，必须先签载荷；安装包经 Authenticode 签名后内容变化，所以最后还要用 `pnpm tauri signer sign` 重算更新器签名。
- 批量规则：支持多选文件与目录递归，按扩展名过滤（`.exe`、`.dll`，以及 NSIS 安装包 `.exe`）；并发 2–4，每个文件独立请求时间戳；单文件失败不中断批次；被占用 / 只读文件明确报错且不改动原件。
- 结果留痕：每批输出 manifest JSON（路径、签名前后 SHA-256、证书指纹、时间戳时间、TSA、结果），界面逐行展示并支持导出。
- 发布集成：`scripts/sign-release.ps1` 调用 `qqhu-codesign` 命令行按上述顺序完成「构建 `--no-bundle` → 写 bundle 标记 → 签载荷 → `tauri bundle --no-binary-patching` → 签安装包 → `tauri signer sign` 刷新 `.sig`」；签名身份从本机证书库读取（默认 `%LOCALAPPDATA%\QingqiuhuNetworkWorkbench\codesign`），不在仓库中保存任何私钥或口令。
- 根证书分发：`qqhu-codesign ca export` 导出的根证书（随 Release 提供的 `QingqiuhuCodeSignRootCA.cer`）需通过 GPO 部署到域内机器的「受信任的根证书颁发机构」；未部署前 Windows 验签会报 `CERT_E_UNTRUSTEDROOT`，签名链停在自签根证书而无法显示发布者。

## 6. 实施阶段

| 阶段 | 内容 | 完成标志 |
|---|---|---|
| 阶段 0 | 引擎打通验证 | 纯 Rust 签出的 exe 被 Windows `signtool verify /pa /v` 与 `Get-AuthenticodeSignature` 判为有效；自研验签能识别 signtool 签出的文件 |
| 阶段 1 | 证书生成、PFX 导入、加密存储与证书管理界面 | 可创建根 CA 与叶证书、导入 PFX、导出根证书并查看指纹 |
| 阶段 2 | 单文件签名、时间戳、验签与结果展示 | 带时间戳签名单文件并正确显示验签明细 |
| 阶段 3 | 批量调度、原子写入、manifest 与界面 | 50+ 文件批量成功，失败项不影响原件，manifest 与文件 SHA-256 一致 |
| 阶段 4 | CLI 子命令、Tauri 打包链接入、发布脚本与文档 | 构建链路可按顺序签载荷与安装包，文档可照做 |

## 7. 验收硬证据

- Windows `signtool verify /pa /v` 与 PowerShell `Get-AuthenticodeSignature` 判 Valid。
- 故意用已过期的叶证书签名并附加时间戳，验签仍通过（证明时间戳真正生效）。
- 未部署根证书的干净环境判不可信，导入根证书后变 Valid。
- 签过名的 NSIS 安装包静默安装后，安装目录下每个 exe / dll 均 Valid。
- 批量样本覆盖只读、被占用、已签名、32 / 64 位 PE，失败项不影响原件且 manifest 与文件实际 SHA-256 一致。
- 篡改签名后的任一字节，验签必失败。

## 8. 风险与边界

- Authenticode 的 DER 编码细节（SpcIndirectDataContent、时间戳 unsigned attribute）是最容易出错的地方，通过 signtool 双向交叉验证兜底。
- 独立 crate 中所有与系统相关的调用仅限 Windows 验签，其余逻辑保持跨平台可测。
- MSI 签名与独立文件 RFC 3161 时间戳已明确排除；页哈希、双签名（SHA-1 / SHA-256）同样不在本期范围。

## 9. 实施记录与使用方式

### 已落地内容

- `crates/qqhu-codesign`：纯 Rust 实现 DER 编解码、RSA 密钥与 X.509 证书、PE32 / PE32+ 解析与 Authenticode 摘要、PKCS#7 SignedData 组装与解析、RFC 3161 客户端与 token 校验、批量签名调度、验签与 WinVerifyTrust 封装；库单测覆盖证书、PE、PKCS#7、时间戳、签名与验签闭环。
- `src-tauri/src/codesign.rs`：`codesign_*` 系列命令（总览、建 CA、签发、导入 PFX、删除、导出根证书 / PFX、收集文件、批量签名（`codesign-progress` 事件）、批量验签、保存 manifest）。
- 前端模块「数字签名」（Windows 专属导航项）：证书身份、批量签名、验签三块。
- `qqhu-codesign` 命令行：`ca create / ca export / cert issue / cert import / cert list / cert export-pfx / sign / verify`，并支持 Tauri `signCommand` 的快捷模式（首参为待签文件，配置从环境变量读取）。
- `scripts/sign-release.ps1`：按「签载荷 → 打包 → 签安装包」顺序执行发布签名。

### 阶段 0 对照验证（2026-12-25，Windows）

- 自签根 CA + 数字签名叶证书（RSA-2048 / SHA-256）签真实 exe 并附加 DigiCert RFC 3161 时间戳，产物被 `signtool verify /pa /v` 判为通过（退出码 0），Windows PowerShell `Get-AuthenticodeSignature` 状态为 `Valid`，时间戳与签名证书链均正确显示。
- 用同一套证书由 `signtool sign` 签出的文件反向喂给自研验签，密码学校验与系统信任判定均为 `valid`。
- 关键实现细节：Authenticode 的 `messageDigest` 已认证属性哈希对象是 `SpcIndirectDataContent` 的内容（去掉外层 SEQUENCE 标签与长度字段），而非完整 TLV；该结论已用微软 signtool.exe 自身签名与 signtool 现场签名双向核对。

### 命令行用法

```bash
# 建根 CA、签发数字签名证书、导出根证书（.cer 用于 GPO 部署）
qqhu-codesign ca create --store <证书库目录> --cn "Qingqiuhu Digital Signature Root CA" --org Qingqiuhu
qqhu-codesign cert issue --store <证书库目录> --ca <ca-id> --cn "qingqiuhu-linkforge Digital Signature"
qqhu-codesign ca export --store <证书库目录> --id <ca-id> --out root.cer

# 批量签名（带时间戳，默认跳过第三方已签文件）
qqhu-codesign sign --store <证书库目录> --cert <身份 id> --recursive --manifest batch.json <文件或目录>...

# 导入公网 CA 的 PFX（将来对外发版）
qqhu-codesign cert import --store <证书库目录> --pfx cert.pfx --password <口令>

# 验签
qqhu-codesign verify <文件>...
```

### Tauri `signCommand` 接入

在打包环境设置 `QQHU_CODESIGN_STORE`（证书库目录）、`QQHU_CODESIGN_ID`（签名身份 id）、可选 `QQHU_CODESIGN_TSA`（逗号分隔，默认 DigiCert + Sectigo），然后可在 `tauri.conf.json` 中配置：

```json
{
  "bundle": {
    "windows": {
      "signCommand": "qqhu-codesign %1"
    }
  }
}
```

`%1` 由 Tauri 替换为待签文件路径；`qqhu-codesign` 需在 PATH 中或写成绝对路径。默认要求时间戳成功，失败即整个签名失败；只有显式设置 `QQHU_CODESIGN_NO_TIMESTAMP=1` 才允许无时间戳产物。若打包链对载荷的调用点与预期不符，直接使用 `scripts/sign-release.ps1` 的固定顺序（先 `pnpm tauri build --no-bundle` → 签 `target/release` 载荷 → `pnpm tauri bundle --bundles nsis` → 签安装包）。
