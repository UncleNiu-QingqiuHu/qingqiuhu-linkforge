//! 技能（Skill）：内置身份技能 + 外部导入技能。
//!
//! 两类技能，来源与生命周期完全不同：
//!
//! 1. **内置技能**：`builtin/<persona>/*.md`，编译期 `include_str!` 进二进制。
//!    每个身份一套标配方法论，随程序提供、用户不可删除，只能停用
//!    （停用状态落在 `config.disabled_builtin`，不另建状态文件）。
//! 2. **导入技能**：从本机其它 Agent 目录扫描并复制进来，对所有身份通用。
//!
//! 这里刻意**只读取**其它 Agent 的目录，导入时是「复制一份到本应用」，
//! 不会改动对方的文件 —— 用户的 Claude Code / WorkBuddy 配置不该被我们动。

use crate::config::AgentStore;
use crate::persona::Persona;
use crate::AgentError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// 单个技能最多注入多少字符，避免一篇长文把上下文吃干净。
pub const MAX_SKILL_CHARS: usize = 6000;

/// 内置技能占注入预算的比例分母：无导入技能时全给内置，
/// 有导入技能时内置占 2/3、导入占 1/3 —— 身份标配优先于外来的。
const BUILTIN_BUDGET_SHARE: usize = 3;
/// 扫描时单个文件的大小上限。
const MAX_FILE_BYTES: u64 = 200 * 1024;
/// 扫描目录深度上限。
const MAX_DEPTH: usize = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Skill {
    pub slug: String,
    pub name: String,
    pub description: String,
    /// 导入来源路径，界面展示给用户判断可信度；内置技能为「内置」
    pub source: String,
    pub imported_at: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 是否内置（编译在二进制里：不可删除，只能停用）
    #[serde(default)]
    pub builtin: bool,
    /// 归属身份 id。内置技能必有；导入技能为空，表示所有身份通用
    #[serde(default)]
    pub persona: Option<String>,
}

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------- 内置技能

/// 编译期内嵌的内置技能：(slug, 归属身份, 原文)。
///
/// 原文含 frontmatter，名称与描述交给 [`parse`] 从文件里读 —— 单一真值，
/// 不在代码里再写一遍标题，避免改了 md 忘了改代码。
const BUILTIN_RAW: &[(&str, Persona, &str)] = &[
    (
        "network-layered-triage",
        Persona::Network,
        include_str!("../builtin/network/layered-triage.md"),
    ),
    (
        "network-ip-planning",
        Persona::Network,
        include_str!("../builtin/network/ip-planning.md"),
    ),
    (
        "network-tls-cert-triage",
        Persona::Network,
        include_str!("../builtin/network/tls-cert-triage.md"),
    ),
    (
        "ops-change-safety",
        Persona::Ops,
        include_str!("../builtin/ops/change-safety.md"),
    ),
    (
        "ops-incident-triage",
        Persona::Ops,
        include_str!("../builtin/ops/incident-triage.md"),
    ),
    (
        "ops-script-review",
        Persona::Ops,
        include_str!("../builtin/ops/script-review.md"),
    ),
    (
        "whitehat-authorization-gate",
        Persona::WhiteHat,
        include_str!("../builtin/whitehat/authorization-gate.md"),
    ),
    (
        "whitehat-exposure-review",
        Persona::WhiteHat,
        include_str!("../builtin/whitehat/exposure-review.md"),
    ),
    (
        "whitehat-vuln-verification",
        Persona::WhiteHat,
        include_str!("../builtin/whitehat/vuln-verification.md"),
    ),
    (
        "whitehat-remediation-mapping",
        Persona::WhiteHat,
        include_str!("../builtin/whitehat/remediation-mapping.md"),
    ),
];

/// 一个已解析的内置技能。
#[derive(Debug, Clone)]
pub struct BuiltinSkill {
    pub slug: &'static str,
    pub persona: Persona,
    pub name: String,
    pub description: String,
    pub body: String,
}

/// 全部内置技能。
pub fn builtin_skills() -> Vec<BuiltinSkill> {
    BUILTIN_RAW
        .iter()
        .map(|(slug, persona, raw)| {
            let parsed = parse(raw, slug);
            BuiltinSkill {
                slug,
                persona: *persona,
                name: parsed.name,
                description: parsed.description,
                body: parsed.body,
            }
        })
        .collect()
}

/// 某身份的内置技能（按声明顺序）。
pub fn builtin_for(persona: Persona) -> Vec<BuiltinSkill> {
    builtin_skills()
        .into_iter()
        .filter(|b| b.persona == persona)
        .collect()
}

/// 内置技能转成界面用的 [`Skill`]。
fn builtin_view(b: &BuiltinSkill, enabled: bool) -> Skill {
    Skill {
        slug: b.slug.to_string(),
        name: b.name.clone(),
        description: b.description.clone(),
        source: "内置".to_string(),
        imported_at: String::new(),
        enabled,
        builtin: true,
        persona: Some(b.persona.id().to_string()),
    }
}

/// 扫描到的候选技能（尚未导入）。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillCandidate {
    pub name: String,
    pub description: String,
    pub path: String,
    /// 所属 Agent 目录，如「Claude Code」「WorkBuddy」
    pub origin: String,
    pub bytes: u64,
    /// 已经导入过（按来源路径判断）
    pub imported: bool,
}

/// 已知的其它 Agent 技能目录。
///
/// 只收录有明确约定的位置；不做全盘搜索 —— 全盘扫描既慢又容易把无关 Markdown
/// 当技能塞进来。
pub fn known_roots(project_root: Option<&Path>) -> Vec<(PathBuf, &'static str)> {
    let mut out: Vec<(PathBuf, &'static str)> = Vec::new();
    if let Some(home) = dirs::home_dir() {
        out.push((home.join(".claude").join("skills"), "Claude Code"));
        out.push((home.join(".workbuddy").join("skills"), "WorkBuddy"));
        out.push((home.join(".codex").join("skills"), "Codex"));
        out.push((home.join(".cursor").join("rules"), "Cursor"));
        out.push((home.join(".qoder").join("skills"), "Qoder"));
    }
    if let Some(root) = project_root {
        out.push((root.join(".claude").join("skills"), "Claude Code（项目）"));
        out.push((root.join(".workbuddy").join("skills"), "WorkBuddy（项目）"));
        out.push((root.join(".cursor").join("rules"), "Cursor（项目）"));
    }
    out
}

/// 列出实际存在、且非空的扫描根，供界面显示「从哪里找」。
pub fn existing_roots(project_root: Option<&Path>) -> Vec<(PathBuf, String)> {
    known_roots(project_root)
        .into_iter()
        .filter(|(p, _)| p.is_dir())
        .map(|(p, label)| (p, label.to_string()))
        .collect()
}

/// 扫描一个目录下的候选技能。
pub fn scan(root: &Path, origin: &str, imported_sources: &[String]) -> Vec<SkillCandidate> {
    let mut out = Vec::new();
    if !root.is_dir() {
        return out;
    }
    for entry in walk(root, 0) {
        let name = entry
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let is_skill_file = name == "skill.md";
        let is_rule_file = entry
            .extension()
            .map(|e| e.eq_ignore_ascii_case("md") || e.eq_ignore_ascii_case("mdc"))
            .unwrap_or(false);
        // 只认 SKILL.md，或扫描根下一层的 .md/.mdc（Cursor 规则就是这样放的）
        if !is_skill_file && !(is_rule_file && depth_of(root, &entry) <= 1) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&entry) else {
            continue;
        };
        if meta.len() > MAX_FILE_BYTES {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&entry) else {
            continue;
        };
        // SKILL.md 用所在目录名当标题；散落的 .md/.mdc 用自己的文件名
        let fallback = if is_skill_file {
            entry
                .parent()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| origin.to_string())
        } else {
            entry
                .file_stem()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| origin.to_string())
        };
        let parsed = parse(&text, &fallback);
        let path = entry.to_string_lossy().to_string();
        out.push(SkillCandidate {
            name: parsed.name,
            description: parsed.description,
            imported: imported_sources.iter().any(|s| s == &path),
            path,
            origin: origin.to_string(),
            bytes: meta.len(),
        });
        if out.len() >= 200 {
            break;
        }
    }
    out
}

/// 扫描全部已知目录。
pub fn scan_all(project_root: Option<&Path>, imported_sources: &[String]) -> Vec<SkillCandidate> {
    let mut out = Vec::new();
    for (dir, origin) in known_roots(project_root) {
        out.extend(scan(&dir, origin, imported_sources));
    }
    // 同一文件可能被多个根扫到（软链接），按路径去重
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out.dedup_by(|a, b| a.path == b.path);
    out
}

/// 深度受限的目录遍历（不跟随符号链接，避免环路）。
fn walk(dir: &Path, depth: usize) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if depth > MAX_DEPTH {
        return files;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return files;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            files.extend(walk(&path, depth + 1));
        } else if ft.is_file() {
            files.push(path);
        }
    }
    files
}

fn depth_of(root: &Path, file: &Path) -> usize {
    file.strip_prefix(root)
        .map(|p| p.components().count())
        .unwrap_or(99)
}

/// 解析出的技能文本。
pub struct ParsedSkill {
    pub name: String,
    pub description: String,
    pub body: String,
}

/// 解析 frontmatter + 正文。
///
/// 不引入 YAML 依赖：技能头部只需要 `name` 与 `description` 两个字段，
/// 逐行解析足够，也避免半吊子 YAML 兼容问题。
pub fn parse(text: &str, fallback_name: &str) -> ParsedSkill {
    let mut name = fallback_name.to_string();
    let mut description = String::new();
    let mut body_start = 0usize;

    let trimmed = text.trim_start_matches('\u{feff}');
    if let Some(rest) = trimmed.strip_prefix("---") {
        if let Some(end) = rest.find("\n---") {
            let header = &rest[..end];
            read_header(header, &mut name, &mut description);
            // 跳过结束标记那一行的换行
            let consumed = 3 + end + 4;
            body_start = consumed.min(trimmed.len());
        }
    }

    let body = trimmed[body_start..].trim_start_matches('-').trim().to_string();
    if description.is_empty() {
        // 没有 description 就取正文第一段，避免列表里全是空白
        description = body
            .lines()
            .find(|l| !l.trim().is_empty())
            .map(|l| l.trim().trim_start_matches('#').trim().to_string())
            .unwrap_or_default();
        if description.chars().count() > 80 {
            description = description.chars().take(80).collect::<String>() + "…";
        }
    }
    ParsedSkill {
        name,
        description,
        body,
    }
}

/// 解析 frontmatter 头部。
///
/// 支持两种写法：单行 `description: 文本`，以及 YAML 块标量
/// `description: |` + 缩进的多行内容。后者在 Claude 系技能里非常常见，
/// 只按行取冒号右边会把 `|` 当成描述，之前就踩过。
fn read_header(header: &str, name: &mut String, description: &mut String) {
    let lines: Vec<&str> = header.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim_start();
        // 缩进行属于上一个 key 的块内容，单独跳过
        let Some((key, raw_value)) = trimmed.split_once(':') else {
            i += 1;
            continue;
        };
        if line.starts_with(char::is_whitespace) {
            i += 1;
            continue;
        }
        let key = key.trim().to_ascii_lowercase();
        let value = raw_value.trim();
        let is_block = matches!(value, "|" | ">" | "|-" | ">-" | "|+" | ">+");

        if is_block {
            let folded = value.starts_with('>');
            let mut collected: Vec<String> = Vec::new();
            i += 1;
            while i < lines.len() {
                let next = lines[i];
                if next.trim().is_empty() {
                    collected.push(String::new());
                    i += 1;
                    continue;
                }
                if !next.starts_with(char::is_whitespace) {
                    break;
                }
                collected.push(next.trim().to_string());
                i += 1;
            }
            let joined = if folded {
                collected.join(" ").trim().to_string()
            } else {
                collected.join("\n").trim().to_string()
            };
            match key.as_str() {
                "name" if !joined.is_empty() => *name = joined,
                "description" if !joined.is_empty() => *description = joined,
                _ => {}
            }
            continue;
        }

        let cleaned = value.trim_matches('"').trim_matches('\'');
        match key.as_str() {
            "name" if !cleaned.is_empty() => *name = cleaned.to_string(),
            "description" if !cleaned.is_empty() => *description = cleaned.to_string(),
            _ => {}
        }
        i += 1;
    }
}

/// 从磁盘导入一个技能（复制到应用目录）。
pub fn import(store: &AgentStore, path: &Path) -> Result<Skill, AgentError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| AgentError::Skill(format!("读取 {} 失败：{e}", path.display())))?;
    if text.len() as u64 > MAX_FILE_BYTES {
        return Err(AgentError::Skill("技能文件超过 200 KB，已拒绝导入。".into()));
    }
    let fallback = path
        .parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "skill".to_string());
    let parsed = parse(&text, &fallback);

    let slug = unique_slug(store, &parsed.name, path);
    let dir = store.skills_dir().join(&slug);
    std::fs::create_dir_all(&dir).map_err(|e| AgentError::Skill(format!("创建目录失败：{e}")))?;

    // 原样保存，保留 frontmatter，便于以后导出/再导入
    std::fs::write(dir.join("SKILL.md"), &text)
        .map_err(|e| AgentError::Skill(format!("写入技能失败：{e}")))?;

    let skill = Skill {
        slug,
        name: parsed.name,
        description: parsed.description,
        source: path.to_string_lossy().to_string(),
        imported_at: chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
        enabled: true,
        builtin: false,
        // 导入的技能不属于任何单一身份，三种身份都可用
        persona: None,
    };
    write_meta(store, &skill)?;
    Ok(skill)
}

fn unique_slug(store: &AgentStore, name: &str, path: &Path) -> String {
    let base: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    let mut base = if base.len() < 2 {
        // 纯中文名转出来的 slug 是空的，用路径哈希兜底
        format!("skill-{:x}", hash(path.to_string_lossy().as_ref()))
    } else {
        base.chars().take(40).collect::<String>()
    };

    let mut candidate = base.clone();
    let mut n = 2;
    while store.skills_dir().join(&candidate).exists() {
        candidate = format!("{base}-{n}");
        n += 1;
        if n > 99 {
            break;
        }
    }
    if candidate != base {
        base = candidate;
    }
    base
}

fn hash(s: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    s.hash(&mut h);
    h.finish() & 0xffffff
}

fn write_meta(store: &AgentStore, skill: &Skill) -> Result<(), AgentError> {
    let dir = store.skills_dir().join(&skill.slug);
    std::fs::create_dir_all(&dir).map_err(|e| AgentError::Skill(format!("创建目录失败：{e}")))?;
    let text = serde_json::to_string_pretty(skill)
        .map_err(|e| AgentError::Skill(format!("序列化技能元信息失败：{e}")))?;
    std::fs::write(dir.join("meta.json"), text)
        .map_err(|e| AgentError::Skill(format!("写入技能元信息失败：{e}")))
}

/// 只列导入的技能（不含内置）。
pub fn imported(store: &AgentStore) -> Vec<Skill> {
    let dir = store.skills_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out: Vec<Skill> = entries
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| {
            let meta = std::fs::read_to_string(e.path().join("meta.json")).ok()?;
            serde_json::from_str::<Skill>(&meta).ok()
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// 列出全部技能：内置技能 + 导入技能。
///
/// 排序规则是「内置按身份顺序排在前面，导入按名称排在后面」，
/// 界面直接按这个顺序分组展示，不用再排一次。
pub fn list(store: &AgentStore) -> Vec<Skill> {
    let cfg = store.load();
    let mut out: Vec<Skill> = builtin_skills()
        .iter()
        .map(|b| builtin_view(b, !cfg.builtin_disabled(b.slug)))
        .collect();
    out.extend(imported(store));
    out.sort_by(|a, b| sort_rank(a).cmp(&sort_rank(b)).then_with(|| a.name.cmp(&b.name)));
    out
}

fn sort_rank(s: &Skill) -> (u8, u8) {
    match s.persona.as_deref() {
        Some(id) if s.builtin => {
            let idx = Persona::ALL
                .iter()
                .position(|p| p.id() == id)
                .unwrap_or(9) as u8;
            (0, idx)
        }
        _ => (1, 0),
    }
}

/// 启停技能。内置技能改配置里的停用名单，导入技能改写 meta.json。
pub fn set_enabled(store: &AgentStore, slug: &str, enabled: bool) -> Result<Skill, AgentError> {
    if let Some(b) = builtin_skills().into_iter().find(|b| b.slug == slug) {
        let mut cfg = store.load();
        cfg.set_builtin_enabled(slug, enabled);
        store.save(&cfg).map_err(AgentError::Config)?;
        return Ok(builtin_view(&b, enabled));
    }

    let mut skill = imported(store)
        .into_iter()
        .find(|s| s.slug == slug)
        .ok_or_else(|| AgentError::Skill(format!("找不到技能 {slug}")))?;
    skill.enabled = enabled;
    write_meta(store, &skill)?;
    Ok(skill)
}

pub fn delete(store: &AgentStore, slug: &str) -> Result<(), AgentError> {
    // 内置技能在二进制里，删不掉；允许删除只会让界面和实际状态不一致
    if builtin_skills().iter().any(|b| b.slug == slug) {
        return Err(AgentError::Skill("内置技能不能删除，只能停用。".into()));
    }
    let dir = store.skills_dir().join(slug);
    if !dir.is_dir() {
        return Err(AgentError::Skill(format!("找不到技能 {slug}")));
    }
    std::fs::remove_dir_all(&dir).map_err(|e| AgentError::Skill(format!("删除失败：{e}")))
}

/// 一次注入的技能内容，按来源分开。
///
/// 提示词里两类的措辞不同（内置是「本身份标配」，导入是「用户自备方法论」），
/// 所以必须分开返回，不能提前拼成一个列表。
#[derive(Debug, Default)]
pub struct Injection {
    pub builtin: Vec<(String, String)>,
    pub imported: Vec<(String, String)>,
}

impl Injection {
    pub fn is_empty(&self) -> bool {
        self.builtin.is_empty() && self.imported.is_empty()
    }

    /// 扁平视图，便于统计与测试。
    pub fn flat(self) -> Vec<(String, String)> {
        let mut out = self.builtin;
        out.extend(self.imported);
        out
    }
}

/// 读取当前身份要注入的技能内容。
///
/// 组成：该身份的内置技能（按声明顺序，过滤掉被停用的）+ 全部启用的导入技能。
/// 预算分配：没有导入技能时全给内置；两者都有时内置占 2/3、导入占 1/3 ——
/// 身份标配方法论优先级高于外来的。单篇超出额度则截断并注明，
/// 宁可少给一点，也不要把模型上下文挤爆导致回答质量整体下降。
pub fn injection(store: &AgentStore, persona: Persona, budget: usize) -> Injection {
    let cfg = store.load();
    let builtin: Vec<BuiltinSkill> = builtin_for(persona)
        .into_iter()
        .filter(|b| !cfg.builtin_disabled(b.slug))
        .collect();
    let imported: Vec<Skill> = imported(store).into_iter().filter(|s| s.enabled).collect();
    if builtin.is_empty() && imported.is_empty() {
        return Injection::default();
    }

    let (builtin_budget, imported_budget) = if imported.is_empty() {
        (budget, 0)
    } else if builtin.is_empty() {
        (0, budget)
    } else {
        let b = budget * (BUILTIN_BUDGET_SHARE - 1) / BUILTIN_BUDGET_SHARE;
        (b, budget - b)
    };

    let mut out = Injection::default();
    if !builtin.is_empty() {
        let per = (builtin_budget / builtin.len()).max(400);
        for b in &builtin {
            out.builtin.push((b.name.clone(), clamp_body(&b.body, per)));
        }
    }
    if !imported.is_empty() {
        let per = (imported_budget / imported.len()).max(400);
        for skill in &imported {
            let path = store.skills_dir().join(&skill.slug).join("SKILL.md");
            let Ok(text) = std::fs::read_to_string(path) else {
                continue;
            };
            let body = parse(&text, &skill.name).body;
            out.imported
                .push((skill.name.clone(), clamp_body(&body, per)));
        }
    }
    out
}

/// [`injection`] 的扁平视图。
pub fn enabled_contents(
    store: &AgentStore,
    persona: Persona,
    budget: usize,
) -> Vec<(String, String)> {
    injection(store, persona, budget).flat()
}

fn clamp_body(body: &str, limit: usize) -> String {
    if body.chars().count() > limit {
        let cut: String = body.chars().take(limit).collect();
        format!("{cut}\n…（已截断，完整内容见技能原文）")
    } else {
        body.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn parses_frontmatter() {
        let text = "---\nname: 网络排障\ndescription: 分层定位断点\n---\n\n# 步骤\n1. 先 ping";
        let p = parse(text, "fallback");
        assert_eq!(p.name, "网络排障");
        assert_eq!(p.description, "分层定位断点");
        assert!(p.body.starts_with("# 步骤"));
    }

    #[test]
    fn parses_yaml_block_scalar_description() {
        let text = "---\nname: readme-craft\ndescription: |\n  用规范写 README。\n  第二行。\n---\n\n正文";
        let p = parse(text, "x");
        assert_eq!(p.name, "readme-craft");
        assert!(p.description.contains("用规范写 README"));
        assert!(p.description.contains("第二行"));
        assert!(!p.description.starts_with('|'));
        assert!(p.body.starts_with("正文"));
    }

    #[test]
    fn parses_folded_block_scalar() {
        let text = "---\nname: a\ndescription: >-\n  第一段\n  第二段\n---\nbody";
        let p = parse(text, "x");
        assert_eq!(p.description, "第一段 第二段");
    }

    #[test]
    fn block_scalar_stops_at_next_key() {
        let text = "---\nname: n\ndescription: |\n  描述\nallowed-tools: Bash\n---\nbody";
        let p = parse(text, "x");
        assert_eq!(p.description, "描述");
        assert_eq!(p.name, "n");
    }

    #[test]
    fn parses_without_frontmatter() {
        let text = "# 标题\n正文内容";
        let p = parse(text, "目录名");
        assert_eq!(p.name, "目录名");
        assert_eq!(p.description, "标题");
        assert!(p.body.contains("正文内容"));
    }

    #[test]
    fn handles_windows_line_endings_and_quotes() {
        let text = "---\r\nname: \"Quoted Name\"\r\ndescription: 'd'\r\n---\r\nbody";
        let p = parse(text, "x");
        assert_eq!(p.name, "Quoted Name");
        assert_eq!(p.description, "d");
        assert_eq!(p.body, "body");
    }

    #[test]
    fn scans_skill_files_and_root_rules() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("skills");
        write(&root.join("a").join("SKILL.md"), "---\nname: A\n---\nbody");
        write(&root.join("b").join("SKILL.md"), "---\nname: B\n---\nbody");
        write(&root.join("rule.mdc"), "# 规则\n内容");
        // 深层目录里的普通 md 不算技能
        write(&root.join("c").join("deep").join("notes.md"), "x");

        let mut found = scan(&root, "Test", &[]);
        found.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(found.len(), 3, "实际：{:?}", found.iter().map(|c| &c.name).collect::<Vec<_>>());
        assert!(found.iter().any(|c| c.name == "rule"));
    }

    #[test]
    fn scan_marks_imported_sources() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("skills");
        let file = root.join("a").join("SKILL.md");
        write(&file, "---\nname: A\n---\nbody");
        let src = file.to_string_lossy().to_string();
        let found = scan(&root, "Test", &[src]);
        assert!(found[0].imported);
    }

    #[test]
    fn imports_lists_toggles_and_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentStore::new(dir.path().join("agent"));
        let src = dir.path().join("src").join("SKILL.md");
        write(&src, "---\nname: 排障手册\ndescription: 分层排查\n---\n## 内容");

        let skill = import(&store, &src).unwrap();
        assert!(skill.enabled);
        assert!(store
            .skills_dir()
            .join(&skill.slug)
            .join("SKILL.md")
            .exists());

        let listed = imported(&store);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "排障手册");

        let off = set_enabled(&store, &skill.slug, false).unwrap();
        assert!(!off.enabled);
        // 内置技能仍在注入，但停用的导入技能必须消失
        let names: Vec<String> = enabled_contents(&store, Persona::Network, 6000)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert!(!names.iter().any(|n| n == "排障手册"));

        set_enabled(&store, &skill.slug, true).unwrap();
        let contents = enabled_contents(&store, Persona::Network, 6000);
        let mine = contents
            .iter()
            .find(|(n, _)| n == "排障手册")
            .expect("启用的导入技能应被注入");
        assert!(mine.1.contains("## 内容"));

        delete(&store, &skill.slug).unwrap();
        assert!(imported(&store).is_empty());
    }

    #[test]
    fn duplicate_names_get_distinct_slugs() {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentStore::new(dir.path().join("agent"));
        let a = dir.path().join("a").join("SKILL.md");
        let b = dir.path().join("b").join("SKILL.md");
        write(&a, "---\nname: Same\n---\nx");
        write(&b, "---\nname: Same\n---\ny");
        let s1 = import(&store, &a).unwrap();
        let s2 = import(&store, &b).unwrap();
        assert_ne!(s1.slug, s2.slug);
        assert_eq!(imported(&store).len(), 2);
    }

    #[test]
    fn long_skill_is_truncated_to_budget() {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentStore::new(dir.path().join("agent"));
        let src = dir.path().join("big").join("SKILL.md");
        let body = "字".repeat(3000);
        write(&src, &format!("---\nname: Big\n---\n{body}"));
        import(&store, &src).unwrap();

        let contents = enabled_contents(&store, Persona::Network, 800);
        let big = contents
            .iter()
            .find(|(n, _)| n == "Big")
            .expect("导入技能应被注入");
        assert!(big.1.contains("已截断"));
        assert!(big.1.chars().count() < 1200);
    }

    #[test]
    fn every_persona_has_builtin_skills() {
        for persona in Persona::ALL {
            let list = builtin_for(persona);
            assert!(!list.is_empty(), "{} 身份缺少内置技能", persona.id());
            for b in &list {
                assert!(!b.name.trim().is_empty(), "{} 缺名称", b.slug);
                assert!(!b.description.trim().is_empty(), "{} 缺描述", b.slug);
                assert!(b.body.chars().count() > 200, "{} 正文过短，像是占位", b.slug);
                // frontmatter 必须被剥掉，注入的是正文
                assert!(!b.body.starts_with("---"), "{} 正文残留 frontmatter", b.slug);
            }
        }
    }

    #[test]
    fn builtin_slugs_are_unique() {
        let all = builtin_skills();
        let mut slugs: Vec<&str> = all.iter().map(|b| b.slug).collect();
        let total = slugs.len();
        slugs.sort_unstable();
        slugs.dedup();
        assert_eq!(slugs.len(), total, "内置技能 slug 重复");
    }

    #[test]
    fn builtin_skills_are_isolated_by_persona() {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentStore::new(dir.path().join("agent"));

        let net: Vec<String> = enabled_contents(&store, Persona::Network, MAX_SKILL_CHARS)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        let hat: Vec<String> = enabled_contents(&store, Persona::WhiteHat, MAX_SKILL_CHARS)
            .into_iter()
            .map(|(n, _)| n)
            .collect();

        assert!(net.contains(&"分层排障".to_string()));
        assert!(!net.contains(&"授权确认清单".to_string()), "网络管理不该注入白帽子技能");
        assert!(hat.contains(&"授权确认清单".to_string()));
        assert!(!hat.contains(&"分层排障".to_string()), "白帽子不该注入网络管理技能");
    }

    #[test]
    fn disabled_builtin_skill_is_not_injected() {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentStore::new(dir.path().join("agent"));

        let before = enabled_contents(&store, Persona::Ops, MAX_SKILL_CHARS);
        assert!(before.iter().any(|(n, _)| n == "变更安全五问"));

        let off = set_enabled(&store, "ops-change-safety", false).unwrap();
        assert!(off.builtin && !off.enabled);

        let after = enabled_contents(&store, Persona::Ops, MAX_SKILL_CHARS);
        assert!(!after.iter().any(|(n, _)| n == "变更安全五问"));
        assert!(after.len() < before.len());

        // 停用状态要落盘，重开 store 依然生效
        let reloaded = AgentStore::new(dir.path().join("agent"));
        let again = enabled_contents(&reloaded, Persona::Ops, MAX_SKILL_CHARS);
        assert!(!again.iter().any(|(n, _)| n == "变更安全五问"));

        set_enabled(&store, "ops-change-safety", true).unwrap();
        let back = enabled_contents(&store, Persona::Ops, MAX_SKILL_CHARS);
        assert!(back.iter().any(|(n, _)| n == "变更安全五问"));
    }

    #[test]
    fn builtin_skill_cannot_be_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentStore::new(dir.path().join("agent"));
        assert!(delete(&store, "whitehat-authorization-gate").is_err());
    }

    #[test]
    fn list_includes_builtin_before_imported() {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentStore::new(dir.path().join("agent"));
        let src = dir.path().join("s").join("SKILL.md");
        write(&src, "---\nname: 外部技能\n---\n正文");
        import(&store, &src).unwrap();

        let all = list(&store);
        assert!(all.len() > 1);
        assert!(all.iter().any(|s| s.builtin && s.name == "分层排障"));
        assert!(all.iter().any(|s| !s.builtin && s.name == "外部技能"));
        // 内置全部排在导入之前
        let first_imported = all.iter().position(|s| !s.builtin).unwrap();
        let last_builtin = all.iter().rposition(|s| s.builtin).unwrap();
        assert!(last_builtin < first_imported);
    }

    #[test]
    fn missing_source_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let store = AgentStore::new(dir.path().join("agent"));
        assert!(import(&store, &dir.path().join("nope.md")).is_err());
    }
}
