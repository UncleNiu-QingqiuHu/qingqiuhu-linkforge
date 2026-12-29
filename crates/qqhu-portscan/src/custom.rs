//! 进阶模式：自定义命令行解析与输出参数规范化。
//!
//! 进阶模式只允许执行已解析到的 RustScan / Nmap / fscan 三个可执行文件本身，
//! 用户填写的命令只作为参数传递，不经过 shell，因此管道、重定向、`&&` 等不会被解释；
//! 为保证报告能结构化解析输出，会按工具追加固定的输出参数（实际执行命令会写入报告与
//! `raw/commands.txt`）。

use std::path::Path;

use crate::tools::{TOOL_FSCAN, TOOL_NMAP, TOOL_RUSTSCAN};

pub const MAX_COMMAND_CHARS: usize = 4096;
pub const MAX_COMMAND_ARGS: usize = 256;

/// 校验用户选择的工具列表，并返回按固定执行顺序排列的工具与命令。
///
/// 规则：至少勾选一个工具、不允许重复、工具只能是 rustscan / nmap / fscan，
/// 每个工具的命令去掉首尾空白后不能为空。执行顺序固定为 RustScan → Nmap → fscan。
pub fn normalize_selection(
    commands: &[(String, String)],
) -> Result<Vec<(String, String)>, String> {
    if commands.is_empty() {
        return Err("请至少勾选一个工具并填写命令。".into());
    }
    let mut picked: Vec<(String, String)> = Vec::new();
    for (tool, command) in commands {
        let key = tool.trim().to_ascii_lowercase();
        if !matches!(key.as_str(), TOOL_RUSTSCAN | TOOL_NMAP | TOOL_FSCAN) {
            return Err(format!("不支持的工具：{tool}（仅支持 RustScan、Nmap、fscan）。"));
        }
        if picked.iter().any(|(k, _)| k == &key) {
            return Err(format!("工具 {} 被重复勾选，每个工具只能填写一条命令。", tool_name(&key)));
        }
        let cmd = command.trim();
        if cmd.is_empty() {
            return Err(format!("已勾选 {}，请填写对应的命令或取消勾选。", tool_name(&key)));
        }
        picked.push((key, cmd.to_string()));
    }
    Ok(order_tools(picked))
}

fn order_tools(mut picked: Vec<(String, String)>) -> Vec<(String, String)> {
    let rank = |k: &str| match k {
        TOOL_RUSTSCAN => 0,
        TOOL_NMAP => 1,
        TOOL_FSCAN => 2,
        _ => 3,
    };
    picked.sort_by_key(|(k, _)| rank(k));
    picked
}

pub fn tool_name(key: &str) -> &str {
    match key {
        TOOL_RUSTSCAN => "RustScan",
        TOOL_NMAP => "Nmap",
        TOOL_FSCAN => "fscan",
        _ => key,
    }
}

/// 将用户输入的命令行拆分为参数列表。
///
/// 支持以空白分隔的单引号 / 双引号包裹参数；双引号内的 `\"` 还原为 `"`，
/// 其余反斜杠保持字面量以兼容 Windows 路径（如 `C:\Tools\nmap.exe`）。
/// 命令必须是单行且不含控制字符，长度与参数个数设有上限。
pub fn tokenize_command(input: &str) -> Result<Vec<String>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("命令不能为空。".into());
    }
    if trimmed.chars().count() > MAX_COMMAND_CHARS {
        return Err(format!("命令过长（上限 {MAX_COMMAND_CHARS} 个字符）。"));
    }
    if trimmed.chars().any(|c| c == '\n' || c == '\r' || c == '\0' || c.is_control()) {
        return Err("命令中不能包含换行或其他控制字符，请填写单行命令。".into());
    }
    let mut args: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut has_token = false;
    let mut quote: Option<char> = None;
    let mut chars = trimmed.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == '\\' && q == '"' {
                    if let Some(&next) = chars.peek() {
                        if next == '"' {
                            cur.push('"');
                            chars.next();
                            continue;
                        }
                    }
                    cur.push('\\');
                } else if c == q {
                    quote = None;
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                    has_token = true;
                } else if c.is_whitespace() {
                    if has_token {
                        args.push(std::mem::take(&mut cur));
                        has_token = false;
                    }
                } else {
                    cur.push(c);
                    has_token = true;
                }
            }
        }
    }
    if quote.is_some() {
        return Err("命令中的引号未闭合，请检查双引号或单引号是否成对。".into());
    }
    if has_token {
        args.push(cur);
    }
    if args.is_empty() {
        return Err("命令不能为空。".into());
    }
    if args.len() > MAX_COMMAND_ARGS {
        return Err(format!("命令参数过多（上限 {MAX_COMMAND_ARGS} 项）。"));
    }
    Ok(args)
}

/// 解析某个工具的自定义命令为传给该工具的实参列表。
///
/// 如果首词是工具名（`rustscan` / `nmap` / `fscan`，含 `.exe` 或完整路径），
/// 自动剥离，从而同时支持「完整命令行」与「只填参数」两种写法；否则首词按参数原样保留。
/// 任何情况下都不会把用户输入的首词当作要执行的程序。
pub fn parse_tool_args(tool: &str, input: &str, resolved: &Path) -> Result<Vec<String>, String> {
    let mut args = tokenize_command(input)?;
    let resolved_str = resolved.to_string_lossy().to_string();
    if let Some(first) = args.first() {
        if token_is_tool_program(first, tool, &resolved_str) {
            args.remove(0);
        }
    }
    if args.is_empty() {
        return Err(format!(
            "请为 {} 填写命令参数，仅填写工具名不会产生任何扫描。",
            tool_name(tool)
        ));
    }
    Ok(args)
}

fn token_is_tool_program(token: &str, tool: &str, resolved: &str) -> bool {
    let t = token.trim().trim_matches('"');
    if t.is_empty() {
        return false;
    }
    if t.eq_ignore_ascii_case(resolved) {
        return true;
    }
    let norm = t.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(norm.as_str()).to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    stem.eq_ignore_ascii_case(tool)
}

/// RustScan：缺少 greppable / 去 banner 参数时补齐，保证 `host -> [ports]` 可解析。
pub fn ensure_rustscan_output_flags(args: &mut Vec<String>) {
    let has = |args: &[String], names: &[&str]| {
        args.iter().any(|a| {
            let a = a.trim();
            names.iter().any(|n| a == *n || a.starts_with(&format!("{n}=")))
        })
    };
    if !has(args, &["-g", "--greppable"]) {
        args.push("-g".into());
    }
    if !has(args, &["--no-banner"]) {
        args.push("--no-banner".into());
    }
}

/// Nmap：始终追加 `-oX <路径>`，同一参数重复出现时以最后出现的为准，保证能拿到 XML 输出。
pub fn ensure_nmap_xml_output(args: &mut Vec<String>, xml_path: &Path) {
    args.push("-oX".into());
    args.push(xml_path.to_string_lossy().to_string());
}

/// fscan：始终追加 `-f json -o <路径>`，输出结构化 JSON 供报告解析。
pub fn ensure_fscan_json_output(args: &mut Vec<String>, json_path: &Path) {
    args.push("-f".into());
    args.push("json".into());
    args.push("-o".into());
    args.push(json_path.to_string_lossy().to_string());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn selection_allows_one_two_or_three_tools_and_orders_them() {
        let one = normalize_selection(&[("nmap".into(), "nmap -Pn 127.0.0.1".into())]).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].0, "nmap");

        let three = normalize_selection(&[
            ("fscan".into(), "-h 127.0.0.1".into()),
            ("RustScan".into(), "-a 127.0.0.1".into()),
            ("nmap".into(), "-Pn 127.0.0.1".into()),
        ])
        .unwrap();
        assert_eq!(three.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), vec!["rustscan", "nmap", "fscan"]);

        let two = normalize_selection(&[
            ("rustscan".into(), "-a 127.0.0.1".into()),
            ("fscan".into(), "-h 127.0.0.1".into()),
        ])
        .unwrap();
        assert_eq!(two.len(), 2);
    }

    #[test]
    fn selection_rejects_empty_duplicate_unknown_and_blank_commands() {
        assert!(normalize_selection(&[]).unwrap_err().contains("至少勾选"));
        let dup = normalize_selection(&[
            ("nmap".into(), "-Pn 127.0.0.1".into()),
            ("nmap".into(), "-sV 127.0.0.1".into()),
        ])
        .unwrap_err();
        assert!(dup.contains("重复"), "{dup}");
        let unknown = normalize_selection(&[("sqlmap".into(), "--help".into())]).unwrap_err();
        assert!(unknown.contains("不支持的工具"), "{unknown}");
        let blank = normalize_selection(&[("rustscan".into(), "   ".into())]).unwrap_err();
        assert!(blank.contains("请填写对应的命令"), "{blank}");
    }

    #[test]
    fn tokenizer_handles_quotes_windows_paths_and_rejects_bad_input() {
        let args = tokenize_command(r#"-Pn -sV -p "80,443" "C:\Program Files\Nmap""#).unwrap();
        assert_eq!(args, vec!["-Pn", "-sV", "-p", "80,443", r"C:\Program Files\Nmap"]);

        // 反斜杠保持字面量，双引号内 \" 还原为引号
        let args = tokenize_command(r#"C:\Tools\nmap.exe -sV --reason "say \"hi\"""#).unwrap();
        assert_eq!(
            args,
            vec![r"C:\Tools\nmap.exe", "-sV", "--reason", r#"say "hi""#]
        );

        let args = tokenize_command("-oN 'out file.txt' 127.0.0.1").unwrap();
        assert_eq!(args, vec!["-oN", "out file.txt", "127.0.0.1"]);

        for bad in ["", "   ", "-p \"80", "-p '80", "nmap -sV\n127.0.0.1"] {
            assert!(tokenize_command(bad).is_err(), "{bad:?} 应被拒绝");
        }
        let too_long = "a".repeat(MAX_COMMAND_CHARS + 1);
        assert!(tokenize_command(&too_long).is_err());
    }

    #[test]
    fn parse_args_strips_tool_name_but_never_executes_arbitrary_program() {
        let resolved = PathBuf::from(r"D:\Tools\nmap.exe");
        // 完整命令行（含不同盘符路径的 nmap）会剥离首词
        assert_eq!(
            parse_tool_args("nmap", r#"nmap -Pn -sV 127.0.0.1"#, &resolved).unwrap(),
            vec!["-Pn", "-sV", "127.0.0.1"]
        );
        assert_eq!(
            parse_tool_args("nmap", r#""C:\Program Files (x86)\Nmap\nmap.exe" -Pn 127.0.0.1"#, &resolved).unwrap(),
            vec!["-Pn", "127.0.0.1"]
        );
        // 只填参数时原样保留
        assert_eq!(
            parse_tool_args("nmap", "-Pn -sV 127.0.0.1", &resolved).unwrap(),
            vec!["-Pn", "-sV", "127.0.0.1"]
        );
        // 其他程序名不会被剥离，只会成为当前工具的参数
        assert_eq!(
            parse_tool_args("nmap", "cmd /c calc", &resolved).unwrap(),
            vec!["cmd", "/c", "calc"]
        );
        // 只有工具名没有参数时报错
        let err = parse_tool_args("nmap", "nmap", &resolved).unwrap_err();
        assert!(err.contains("填写命令参数"), "{err}");
    }

    #[test]
    fn output_flags_are_appended_without_duplicating_rustscan_switches() {
        let mut args = vec!["-a".into(), "127.0.0.1".into()];
        ensure_rustscan_output_flags(&mut args);
        assert!(args.contains(&"-g".into()));
        assert!(args.contains(&"--no-banner".into()));
        let len = args.len();
        ensure_rustscan_output_flags(&mut args);
        assert_eq!(args.len(), len, "已有输出开关时不应重复追加");

        let mut args = vec!["-a".into(), "127.0.0.1".into(), "--greppable".into(), "--no-banner".into()];
        ensure_rustscan_output_flags(&mut args);
        assert_eq!(args.iter().filter(|a| a.as_str() == "-g").count(), 0);

        let mut nmap = vec!["-Pn".into(), "127.0.0.1".into()];
        ensure_nmap_xml_output(&mut nmap, Path::new("C:/tmp/raw/nmap_custom.xml"));
        let n = nmap.len();
        assert_eq!(&nmap[n - 2..], &["-oX".to_string(), "C:/tmp/raw/nmap_custom.xml".into()]);

        let mut fscan = vec!["-h".into(), "127.0.0.1".into()];
        ensure_fscan_json_output(&mut fscan, Path::new("C:/tmp/raw/fscan_custom.json"));
        assert_eq!(
            &fscan[fscan.len() - 4..],
            &[
                "-f".to_string(),
                "json".into(),
                "-o".into(),
                "C:/tmp/raw/fscan_custom.json".into()
            ]
        );
    }
}
