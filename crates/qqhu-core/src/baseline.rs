//! 结构化基线核查清单：等保 2.0 三级（安全计算环境/区域边界/管理中心摘要）与 ISO 27001:2022 附录 A。
//!
//! 清单本身是静态数据，结论由核查人填写或由本机自动检查给出建议；本模块负责清单定义、
//! 结论汇总与 Markdown 报告渲染。自动检查结果单独存放在 `auto_*` 字段，
//! 不覆盖人工核查记录，也不把「未判定」当成「符合」。

use serde::{Deserialize, Serialize};

pub const FRAMEWORKS: [&str; 2] = ["djbh", "iso27001"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BaselineItem {
    pub id: String,
    pub framework: String,
    pub category: String,
    pub title: String,
    pub requirement: String,
    pub check_method: String,
    /// unchecked / pass / fail / na
    pub status: String,
    pub note: String,
    /// 本机自动检查结论：pass / fail / unchecked，空串表示未参与自动检查
    #[serde(default)]
    pub auto_result: String,
    /// 本机自动检查证据（读取到的实际值与覆盖范围）
    #[serde(default)]
    pub auto_evidence: String,
    /// 本机自动检查时间
    #[serde(default)]
    pub auto_checked_at: String,
}

fn item(
    id: &str,
    framework: &str,
    category: &str,
    title: &str,
    requirement: &str,
    check_method: &str,
) -> BaselineItem {
    BaselineItem {
        id: id.to_string(),
        framework: framework.to_string(),
        category: category.to_string(),
        title: title.to_string(),
        requirement: requirement.to_string(),
        check_method: check_method.to_string(),
        status: "unchecked".to_string(),
        note: String::new(),
        auto_result: String::new(),
        auto_evidence: String::new(),
        auto_checked_at: String::new(),
    }
}

/// 等保 2.0 三级（GB/T 22239-2019）核查项摘录。
fn djbh_items() -> Vec<BaselineItem> {
    let fw = "djbh";
    vec![
        item("DJBH-8.1.4.1-01", fw, "安全计算环境 / 身份鉴别", "口令复杂度与更换周期", "应对登录用户进行身份标识和鉴别，口令满足复杂度要求并定期更换。", "抽查本机与业务系统账号口令策略：长度、字符组合、有效期、历史口令限制。"),
        item("DJBH-8.1.4.1-02", fw, "安全计算环境 / 身份鉴别", "登录失败处理与超时退出", "应具有登录失败处理功能，并启用超时退出机制。", "查看系统与应用的锁定阈值、锁定时间及会话超时配置。"),
        item("DJBH-8.1.4.1-03", fw, "安全计算环境 / 身份鉴别", "远程管理防窃听", "远程管理时应采用加密协议，防止鉴别信息被窃听。", "确认 SSH/RDP/Web 管理均走加密通道，禁用 Telnet 与明文 HTTP 管理。"),
        item("DJBH-8.1.4.2-01", fw, "安全计算环境 / 访问控制", "最小权限与账号清理", "应授予管理用户所需最小权限，及时删除多余、过期账号。", "导出账号清单核对角色权限，检查离职与共享账号。"),
        item("DJBH-8.1.4.2-02", fw, "安全计算环境 / 访问控制", "默认账号与默认口令", "应重命名或删除默认账号，修改默认口令。", "核查设备与系统默认账号（admin/root/guest 等）状态与口令。"),
        item("DJBH-8.1.4.3-01", fw, "安全计算环境 / 安全审计", "审计日志启用与留存", "应启用安全审计功能，审计记录覆盖重要用户行为与安全事件，留存不少于六个月。", "确认审计策略、日志留存周期与防篡改措施。"),
        item("DJBH-8.1.4.3-02", fw, "安全计算环境 / 安全审计", "审计记录保护", "应对审计记录进行保护，定期备份，避免受到未预期的删除、修改或覆盖。", "检查日志服务器或集中审计平台的备份与访问控制。"),
        item("DJBH-8.1.4.4-01", fw, "安全计算环境 / 入侵防范", "最小化安装与服务端口", "应遵循最小安装原则，仅安装必需组件，关闭非必需端口与服务。", "结合端口扫描结果核对开放端口清单与业务必要性。"),
        item("DJBH-8.1.4.4-02", fw, "安全计算环境 / 入侵防范", "漏洞与补丁管理", "应及时修补已知漏洞，定期开展漏洞扫描与验证。", "核对补丁记录、漏洞扫描报告与整改闭环记录。"),
        item("DJBH-8.1.4.5-01", fw, "安全计算环境 / 恶意代码防范", "恶意代码防护与特征更新", "应安装防恶意代码软件或采取等效措施，并及时更新特征库。", "确认终端与服务器防护软件覆盖范围与特征库更新时间。"),
        item("DJBH-8.1.4.6-01", fw, "安全计算环境 / 可信验证", "启动链可信验证", "可基于可信根对系统引导、程序与配置进行可信验证。", "确认是否启用安全启动、内核完整性或等效验证机制。"),
        item("DJBH-8.1.4.7-01", fw, "安全计算环境 / 数据完整性", "重要数据传输完整性", "应采用校验技术或密码技术保证重要数据在传输过程中的完整性。", "确认业务通信启用 TLS 或等效完整性保护。"),
        item("DJBH-8.1.4.8-01", fw, "安全计算环境 / 数据保密性", "重要数据存储与传输保密性", "重要数据存储与传输应采用密码技术保证保密性。", "核查敏感字段加密存储、备份加密与传输加密配置。"),
        item("DJBH-8.1.4.9-01", fw, "安全计算环境 / 数据备份恢复", "备份策略与恢复演练", "应提供重要数据的本地或异地备份与恢复能力。", "检查备份任务、保留周期、异地副本与恢复演练记录。"),
        item("DJBH-8.1.4.10-01", fw, "安全计算环境 / 剩余信息保护", "鉴别信息与敏感数据清除", "应保证鉴别信息与敏感数据所在存储空间被释放或重新分配前得到完全清除。", "核查临时文件、缓存与磁盘回收策略。"),
        item("DJBH-8.1.4.11-01", fw, "安全计算环境 / 个人信息保护", "个人信息最小化收集与访问控制", "应仅采集和保存业务必需的个人信息，并限制访问。", "核对个人信息字段清单、授权范围与脱敏措施。"),
        item("DJBH-8.1.3-01", fw, "安全区域边界 / 边界防护", "边界访问控制策略", "应在网络边界部署访问控制设备并配置最小化访问控制策略。", "导出防火墙/安全组策略核对默认拒绝与开放范围。"),
        item("DJBH-8.1.3-02", fw, "安全区域边界 / 入侵防范", "边界入侵检测与阻断", "应在关键网络节点检测、防止或限制从外部与内部发起的网络攻击行为。", "确认 IDS/IPS 部署位置、规则更新与告警处置记录。"),
        item("DJBH-8.1.3-03", fw, "安全区域边界 / 安全审计", "边界与重要节点审计覆盖", "应在网络边界与重要网络节点进行安全审计，覆盖多个关键节点。", "核对边界设备日志接入集中审计平台的情况。"),
        item("DJBH-8.1.5-01", fw, "安全管理中心 / 集中管控", "集中管控与审计管理", "应划分管理区域，对安全设备与审计数据进行集中管控。", "确认堡垒机、日志平台、补丁与病毒管理平台的建设与使用情况。"),
    ]
}

/// ISO/IEC 27001:2022 附录 A 核查项摘录。
fn iso_items() -> Vec<BaselineItem> {
    let fw = "iso27001";
    vec![
        item("ISO-A.5.15", fw, "A.5 组织措施 / 访问控制", "访问控制策略与规则", "应建立并实施访问控制策略，按业务与安全要求定义访问规则。", "查阅访问控制制度、账号申请审批与定期复核记录。"),
        item("ISO-A.5.18", fw, "A.5 组织措施 / 访问权限", "访问权限的授予、变更与撤销", "访问权限应按需授予、及时调整并在离岗时撤销。", "抽查入职/转岗/离职流程与权限变更记录。"),
        item("ISO-A.8.2", fw, "A.8 技术措施 / 特权访问", "特权账号管理", "应限制并管理特权访问权限的分配与使用。", "核对管理员账号清单、口令保管方式与操作审计。"),
        item("ISO-A.8.5", fw, "A.8 技术措施 / 安全认证", "安全认证机制", "应实施安全认证技术与流程。", "检查 MFA、口令策略与认证协议配置。"),
        item("ISO-A.8.7", fw, "A.8 技术措施 / 恶意软件防护", "恶意软件防护", "应实施恶意软件检测、防护与恢复措施。", "确认防护软件覆盖、更新与隔离处置记录。"),
        item("ISO-A.8.8", fw, "A.8 技术措施 / 技术脆弱性管理", "技术脆弱性管理", "应及时获取技术脆弱性信息并评估、处置暴露风险。", "核对漏洞扫描、CVE 跟踪与修复时限记录。"),
        item("ISO-A.8.9", fw, "A.8 技术措施 / 配置管理", "配置管理", "应建立、记录、实施并监视硬件、软件、服务与网络的安全配置。", "核对基线配置文档与实际配置一致性。"),
        item("ISO-A.8.15", fw, "A.8 技术措施 / 日志记录", "日志记录", "应记录活动、异常与安全事件日志并妥善保存。", "确认日志范围、格式、留存周期与防篡改。"),
        item("ISO-A.8.16", fw, "A.8 技术措施 / 监视活动", "监视活动", "应监视网络、系统与应用的异常行为并评估。", "核对监控告警规则、值班响应与处置记录。"),
        item("ISO-A.8.20", fw, "A.8 技术措施 / 网络安全", "网络安全与网络服务安全", "应保护、管理网络并保障网络服务的安全。", "核对网络分段、边界策略与网络服务加固情况。"),
        item("ISO-A.8.21", fw, "A.8 技术措施 / 网络服务安全", "网络服务安全水平", "应识别并记录网络服务的安全机制、服务水平与要求。", "核对网络服务清单、安全要求与协议约定。"),
        item("ISO-A.8.24", fw, "A.8 技术措施 / 密码技术", "密码技术的使用", "应制定并实施密码技术使用规则，包括密钥管理。", "核对证书与密钥生命周期管理、算法强度与到期续期。"),
        item("ISO-A.8.13", fw, "A.8 技术措施 / 信息备份", "信息备份", "应按约定的备份策略维护并定期测试信息与软件备份。", "检查备份计划、备份介质与恢复测试记录。"),
        item("ISO-A.5.7", fw, "A.5 组织措施 / 威胁情报", "威胁情报", "应收集并分析与信息安全的威胁情报。", "核对威胁情报来源、研判与处置闭环记录。"),
    ]
}

/// 返回指定框架的初始清单（全部为未检查状态）。
pub fn items_for(framework: &str) -> Vec<BaselineItem> {
    match framework {
        "iso27001" => iso_items(),
        _ => djbh_items(),
    }
}

/// 把已保存的结论合并回静态清单：按 id 对齐，忽略清单中已不存在的旧项。
pub fn merge_saved(framework: &str, saved: &[BaselineItem]) -> Vec<BaselineItem> {
    let mut items = items_for(framework);
    for it in &mut items {
        if let Some(old) = saved.iter().find(|s| s.id == it.id) {
            it.status = normalize_status(&old.status);
            it.note = old.note.clone();
            it.auto_result = old.auto_result.clone();
            it.auto_evidence = old.auto_evidence.clone();
            it.auto_checked_at = old.auto_checked_at.clone();
        }
    }
    items
}

pub fn normalize_status(s: &str) -> String {
    match s {
        "pass" | "fail" | "na" => s.to_string(),
        _ => "unchecked".to_string(),
    }
}

pub fn status_label(s: &str) -> &'static str {
    match s {
        "pass" => "符合",
        "fail" => "不符合",
        "na" => "不适用",
        _ => "未检查",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BaselineSummary {
    pub total: usize,
    pub pass: usize,
    pub fail: usize,
    pub na: usize,
    pub unchecked: usize,
}

pub fn summarize(items: &[BaselineItem]) -> BaselineSummary {
    let mut s = BaselineSummary {
        total: items.len(),
        pass: 0,
        fail: 0,
        na: 0,
        unchecked: 0,
    };
    for it in items {
        match it.status.as_str() {
            "pass" => s.pass += 1,
            "fail" => s.fail += 1,
            "na" => s.na += 1,
            _ => s.unchecked += 1,
        }
    }
    s
}

/// 渲染 Markdown 核查报告。
pub fn render_baseline_report(
    framework: &str,
    items: &[BaselineItem],
    hostname: &str,
    os_summary: &str,
    generated_at: &str,
) -> String {
    let fw_label = match framework {
        "iso27001" => "ISO/IEC 27001:2022 附录 A",
        _ => "等保 2.0 三级（GB/T 22239-2019）",
    };
    let sum = summarize(items);
    let mut md = String::new();
    md.push_str(&format!("# 基线核查报告 — {fw_label}\n\n"));
    md.push_str(&format!("- 生成时间：{generated_at}\n"));
    md.push_str(&format!("- 主机：{hostname}\n"));
    md.push_str(&format!("- 系统：{os_summary}\n"));
    md.push_str(&format!(
        "- 汇总：共 {} 项，符合 {}，不符合 {}，不适用 {}，未检查 {}\n\n",
        sum.total, sum.pass, sum.fail, sum.na, sum.unchecked
    ));

    let mut last_cat = String::new();
    for it in items {
        if it.category != last_cat {
            md.push_str(&format!("## {}\n\n", it.category));
            last_cat = it.category.clone();
        }
        md.push_str(&format!(
            "### [{}] {} — {}\n\n",
            status_label(&it.status),
            it.id,
            it.title
        ));
        md.push_str(&format!("- 要求：{}\n", it.requirement));
        md.push_str(&format!("- 核查方法：{}\n", it.check_method));
        if !it.note.trim().is_empty() {
            md.push_str(&format!("- 核查记录：{}\n", it.note.trim()));
        }
        if !it.auto_evidence.trim().is_empty() || !it.auto_result.is_empty() {
            let verdict = match it.auto_result.as_str() {
                "pass" => "自动检查判为符合",
                "fail" => "自动检查判为不符合",
                "unchecked" => "自动检查未判定",
                _ => "自动检查",
            };
            let at = if it.auto_checked_at.is_empty() {
                String::new()
            } else {
                format!("（{}）", it.auto_checked_at)
            };
            md.push_str(&format!(
                "- {verdict}{at}：{}\n",
                it.auto_evidence.trim()
            ));
        }
        md.push('\n');
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frameworks_have_items_with_unique_ids() {
        for fw in FRAMEWORKS {
            let items = items_for(fw);
            assert!(items.len() >= 10, "{fw} 清单过少");
            let mut ids: Vec<&str> = items.iter().map(|i| i.id.as_str()).collect();
            ids.sort();
            ids.dedup();
            assert_eq!(ids.len(), items.len(), "{fw} 存在重复 id");
            assert!(items.iter().all(|i| i.status == "unchecked"));
        }
    }

    #[test]
    fn merge_restores_saved_status_and_notes() {
        let mut saved = items_for("djbh");
        saved[0].status = "fail".into();
        saved[0].note = "口令 90 天未更换".into();
        let merged = merge_saved("djbh", &saved);
        assert_eq!(merged[0].status, "fail");
        assert_eq!(merged[0].note, "口令 90 天未更换");
        assert_eq!(merged[1].status, "unchecked");
    }

    #[test]
    fn summary_counts() {
        let mut items = items_for("iso27001");
        items[0].status = "pass".into();
        items[1].status = "fail".into();
        items[2].status = "na".into();
        let s = summarize(&items);
        assert_eq!(s.total, items.len());
        assert_eq!((s.pass, s.fail, s.na), (1, 1, 1));
        assert_eq!(s.unchecked, items.len() - 3);
    }

    #[test]
    fn report_contains_framework_summary_and_records() {
        let mut items = items_for("djbh");
        items[0].status = "fail".into();
        items[0].note = "本机管理员口令未设过期".into();
        let md = render_baseline_report("djbh", &items, "HOST1", "Windows 11", "2026-12-29 16:00");
        assert!(md.contains("等保 2.0 三级"));
        assert!(md.contains("HOST1"));
        assert!(md.contains("不符合"));
        assert!(md.contains("本机管理员口令未设过期"));
        assert!(md.contains("安全计算环境 / 身份鉴别"));
    }

    #[test]
    fn unknown_status_falls_back_to_unchecked() {
        assert_eq!(normalize_status("weird"), "unchecked");
        assert_eq!(normalize_status("pass"), "pass");
    }

    #[test]
    fn merge_restores_auto_check_evidence_without_touching_notes() {
        let mut saved = items_for("djbh");
        saved[0].status = "pass".into();
        saved[0].auto_result = "pass".into();
        saved[0].auto_evidence = "密码最小长度 12".into();
        saved[0].auto_checked_at = "2026-12-29 21:00:00".into();
        saved[0].note = "人工补充：已抽查域控策略".into();
        let merged = merge_saved("djbh", &saved);
        assert_eq!(merged[0].auto_result, "pass");
        assert_eq!(merged[0].auto_evidence, "密码最小长度 12");
        assert_eq!(merged[0].auto_checked_at, "2026-12-29 21:00:00");
        assert_eq!(merged[0].note, "人工补充：已抽查域控策略");
        assert!(merged[1].auto_evidence.is_empty());
    }

    #[test]
    fn report_includes_auto_check_evidence() {
        let mut items = items_for("djbh");
        items[5].status = "fail".into();
        items[5].auto_result = "unchecked".into();
        items[5].auto_evidence = "Security 日志容量需管理员权限读取".into();
        items[5].auto_checked_at = "2026-12-29 21:00:00".into();
        let md = render_baseline_report("djbh", &items, "HOST1", "Windows 11", "2026-12-29 21:01");
        assert!(md.contains("自动检查未判定（2026-12-29 21:00:00）：Security 日志容量需管理员权限读取"));
    }
}
