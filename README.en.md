# 青丘湖 Linkforge

[简体中文](README.md) | **English**

A desktop network workbench for Windows / macOS / Linux, built with Rust + Tauri 2 + React.

It integrates network connectivity diagnostics, subnet calculation, IP / MAC scanning, SSL certificate management and more, with a persistent AI Agent sidebar that works with the current module as context.

> **Branch notes**
> - `main` — current Rust implementation (main product line)
> - `legacy/python-v3` — previous Python + tkinter implementation (v3.4.2, archived, kept for reference only)
>
> The full snapshot before migration is preserved at tag `pre-migration-backup`.

## Status

| Item | Status |
|---|---|
| Three-column layout (navigation / module / AI Agent side panel) | Done |
| Platform abstraction layer + capability matrix | Done |
| Subnet calculator | Done |
| Network diagnostics (ICMP / TCP / DNS / quality grading) | Done |
| Diagnostic reports (Markdown archive + history compare) | Done |
| IP scan (concurrent probing / TCP fallback / CSV export) | Done |
| MAC scan (ARP neighbor table / OUI vendor lookup / CSV export) | Done |
| SSL certificate check (chain of trust / validity / SAN / fingerprint) | Done |
| Route trace (traceroute) and path MTU discovery | Done |
| Private CA and certificate issuing (PEM / PFX export) | Done |
| ACME certificates (Let's Encrypt DNS-01, Aliyun / Tencent Cloud) | Done |
| Digital signature (self-signed cert / PFX import / RFC 3161 timestamp / batch signing / verification) | Done |
| Automatic certificate renewal (30 days before expiry, credentials in system keychain) | Done |
| AI Agent (model access / skill import / persona boundaries / tool calling) | Done |
| Conversation history persistence and multi-session management | Done |
| Export conversation as Markdown report | Done |
| Data directory (cross-platform writable / portable mode / legacy data migration) | Done |
| Light / Dark / Teal themes | Done |
| Chinese / English UI | Done |
| System tray (close to tray / restore from tray) | Done |
| About / License | Done |
| Bandwidth test | TBD (requires a cooperating peer, not planned for now) |

## Requirements

- Rust 1.82+
- Node.js 20.19+ / 22.12+, pnpm 10+
- Windows requires WebView2 (bundled with Windows 11; usually installed with Edge on Windows 10)
- macOS requires Xcode Command Line Tools
- Linux requires `libwebkit2gtk-4.1-dev`, `libssl-dev`, `libayatana-appindicator3-dev`

## Development

```bash
pnpm install
pnpm app:dev      # start the desktop app (spawns the vite dev server automatically)
pnpm app:build    # package the app
pnpm build        # front-end check only
cargo test        # run Rust unit tests
```

For UI-only work, run `pnpm dev` and open `http://localhost:1420` in a browser; the backend is not connected and the UI shows a "browser preview" badge.

## Data directory

Reports, the certificate store (including private keys), Agent configuration and conversations all live under the same **data root**, so backing up is a single directory copy. Where it lands depends on how the app is installed:

| Scenario | Location |
|---|---|
| Development (`cargo tauri dev`) | Repository root |
| Portable build | Next to the executable (`portable.flag`, or an existing `pki/` `reports/` `agent/` `config/` directory) |
| Installed build (NSIS / MSI / .app / AppImage) | User data directory: `%LOCALAPPDATA%\QingqiuhuNetworkWorkbench`, `~/Library/Application Support/…`, `$XDG_DATA_HOME/…` |

The About page shows the actual path and offers an "Open folder" button.

- **To keep data next to the executable**: place an empty `portable.flag` beside the executable.
- **Portable build placed in a protected directory** (e.g. `Program Files`): on first launch the existing data is copied to the user data directory and a `MIGRATED.txt` file explaining the origin is left in the target directory. The original directory is not deleted; remove it yourself once verified.
- The `QQHU_DATA_DIR` environment variable forces a data root (for testing and special deployments).

## Layout

```text
.
├── Cargo.toml              # workspace root
├── crates/
│   ├── qqhu-core/          # domain model / subnet math / quality grading / scan-scope parsing (no platform deps)
│   ├── qqhu-sys/           # platform abstraction: HostPlatform trait + capability matrix + ARP collection
│   ├── qqhu-probe/         # native probes: ICMP / TCP / DNS / IP scan / diagnostics orchestration
│   ├── qqhu-report/        # Markdown report rendering / history index and comparison
│   ├── qqhu-pki/           # private CA and certificate issuing (PEM / PFX)
│   ├── qqhu-codesign/      # Windows digital signature (Authenticode / RFC 3161, pure Rust)
│   ├── qqhu-acme/          # ACME DNS-01 issuing and renewal
│   ├── qqhu-secret/        # secret storage (system keychain)
│   └── qqhu-agent/         # AI Agent: providers, streaming, tools, skills, personas
├── src-tauri/              # Tauri app layer: IPC commands, tray, renewal scheduler
├── src/                    # front-end React + TS
│   ├── components/         # Sidebar / AiPanel / AiChat / AiSettings / AiSkills
│   ├── modules/            # feature pages
│   └── lib/                # type contracts, IPC wrappers, i18n, theme
├── ThirdParty/             # third-party tools shipped with the app (iperf3 etc.)
└── skills/                 # skill definitions loadable by the AI Agent
```

## Versioning

Versions follow the `4.0.0-alpha.x` sequence to mark the "next-generation rewrite" and keep it clearly apart from the archived Python `v3.x`. Each completed feature gets a tag (e.g. `v4.0.0-alpha.2`); `v4.0.0` will be released once it is ready to replace the old version.

The single source of truth for the version is `[workspace.package].version` in `Cargo.toml`; `src-tauri/tauri.conf.json` and `package.json` must stay in sync because packaging metadata reads those two places.

## Key design decisions

**1. The navigation list comes from Rust; the front-end does not hard-code it**

The `app_info` command returns the modules available in the current build. Windows-only modules are compiled behind `cfg(target_os = "windows")`, so those entries simply do not exist in macOS/Linux builds — no runtime checks needed.

Each module also returns a semantic `icon` name (`wave` / `split` / `radar` / `chip` / `shield` / `info` / `doc`); the front-end `src/components/icons.tsx` maps names to SVG. Adding a module is one line on the backend and no navigation slot is ever blank; unknown names fall back to the default icon, covered by a unit test.

**2. Capability matrix instead of scattered cfg checks**

`CapabilitySet` reports `full / partial / unavailable` for every module in one place; the UI shows, annotates or greys out entries accordingly. Platform differences are changed in a single spot.

**3. Front-end/back-end contracts use serde camelCase**

`crates/qqhu-core/src/model.rs` and `src/lib/types.ts` must change together. Adopting `ts-rs` code generation later will remove manual drift.

**4. The AI Agent is a persistent side column, not a navigation page**

The side panel stays above any module and passes the current module name (`contextLabel`) as context to the model with each request. It supports OpenAI-compatible streaming, tool calling, skill import and three personas (network engineer / operations engineer / white-hat security engineer); persona boundaries are enforced by the tool surface, not just prompt wording.

**5. Probes do not rely on external executables**

ICMP uses raw sockets, TCP probing connects directly and DNS uses `hickory-resolver`; all three platforms share the same implementation, with no `tcping.exe` or parsing of system `ping` output.

**6. IP scan shares one ICMP client and offers TCP fallback**

`surge-ping` routes replies by `(host, ident, seq)`, so multiple pingers can share a single socket; creating one client per address would create one raw socket per IP (254 for a /24). Many corporate networks block ICMP at the edge, and "no ping reply" does not mean "host is down": configurable TCP fallback ports make a second connect attempt for non-responsive addresses and mark the discovery method, so every verdict states how it was reached.

**7. MAC scan trusts the ARP table and does not actively ARP-scan**

Active ARP requests need a raw socket or `CAP_NET_RAW`, i.e. administrator privileges, which conflicts with "install and use". Instead, ICMP probing of the local subnet warms the neighbor table because the kernel must resolve MAC addresses before sending at layer 2.

Results therefore come from the neighbor table; probing only annotates liveness. Cross-subnet probing never adds neighbor entries, and the UI states this explicitly so "0 online entries" is not mistaken for a failed scan.

**8. Vendor lookup prefers blank over guesses**

The built-in OUI table is short (22 entries) and only contains certain prefixes. Wrong vendor attribution sends troubleshooting down the wrong path and is worse than "unknown"; unmatched entries show the full 6-digit prefix for manual verification. Drop IEEE's `oui.csv` into `config/` for the full table; it takes effect on the next scan.

## Roadmap

- [x] `AppPaths`: cross-platform writable directory resolution (macOS/Linux cannot write inside the app bundle)
- [ ] CI matrix across three platforms (windows / macos / ubuntu running `cargo check` + `cargo test`)
- [ ] Installer signing and auto-update pipeline
- [ ] `qqhu-cli`: report diffing and batch diagnostics entry point

## License

MIT, see [LICENSE](LICENSE).
