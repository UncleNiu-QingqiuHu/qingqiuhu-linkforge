//! 身份（Persona）：Agent 的三种执业人格。
//!
//! 同一套工具面，三种不同的执业视角：
//! - **网络管理**：规划与连通性，回答「这段网络该怎么划、通不通」；
//! - **运维**：变更与故障处置，回答「怎么安全地改、出事了先做什么」；
//! - **白帽子**：授权范围内的安全评估，回答「这个资产有多少暴露面、怎么验证、怎么修」。
//!
//! 身份只切换**视角与边界**，不切换**能力**。三种身份共用同一批只读诊断工具 ——
//! 白帽子拿不到扫描器，这是刻意的：安全靠工具面不给，不靠提示词里劝阻。
//!
//! 反序列化对未知值回退到默认身份而不是报错，与 [`crate::config`] 的容错口径一致：
//! 配置文件里写错一个身份名，不该让整个 AI 模块打不开。

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// 执业身份。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Persona {
    /// 网络管理：IP 规划、连通性诊断、路由与证书。
    #[default]
    Network,
    /// 运维：变更安全、故障分级、日常巡检与自动化。
    Ops,
    /// 白帽子：授权范围内的安全评估与漏洞验证。
    WhiteHat,
}

impl Persona {
    /// 界面枚举顺序。
    pub const ALL: [Persona; 3] = [Persona::Network, Persona::Ops, Persona::WhiteHat];

    /// 稳定标识，落盘与前后端交互都用它。
    pub fn id(self) -> &'static str {
        match self {
            Persona::Network => "network",
            Persona::Ops => "ops",
            Persona::WhiteHat => "whitehat",
        }
    }

    /// 中文名。
    pub fn label(self) -> &'static str {
        match self {
            Persona::Network => "网络工程师",
            Persona::Ops => "运维工程师",
            Persona::WhiteHat => "白帽子安全工程师",
        }
    }

    /// 一句话定位，用于界面说明与提示词开头。
    pub fn summary(self) -> &'static str {
        match self {
            Persona::Network => "管规划、管连通：网段划分、丢包延迟、路由路径、证书与端口可达性。",
            Persona::Ops => "管变更、管故障：变更前置检查、故障分级与首响、巡检与自动化落地。",
            Persona::WhiteHat => "管暴露面、管验证：资产暴露面梳理、授权范围内的漏洞验证与加固。",
        }
    }

    /// 解析身份标识，未知值回退默认身份。
    pub fn parse(input: &str) -> Persona {
        match input.trim().to_ascii_lowercase().as_str() {
            "ops" | "operation" | "operations" | "运维" | "运维工程师" => Persona::Ops,
            "whitehat" | "white-hat" | "security" | "白帽子" | "白帽" | "白帽子安全工程师" => {
                Persona::WhiteHat
            }
            _ => Persona::Network,
        }
    }
}

impl fmt::Display for Persona {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl FromStr for Persona {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Persona::parse(s))
    }
}

impl Serialize for Persona {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.id())
    }
}

impl<'de> Deserialize<'de> for Persona {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        // 未知值不报错：旧配置、手写错误都退回网络管理，避免整个 AI 模块不可用
        Ok(Persona::parse(&raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_stable_and_unique() {
        let ids: Vec<&str> = Persona::ALL.iter().map(|p| p.id()).collect();
        assert_eq!(ids, vec!["network", "ops", "whitehat"]);
    }

    #[test]
    fn parse_accepts_aliases() {
        assert_eq!(Persona::parse("ops"), Persona::Ops);
        assert_eq!(Persona::parse(" WHITEHAT "), Persona::WhiteHat);
        assert_eq!(Persona::parse("运维"), Persona::Ops);
        assert_eq!(Persona::parse("白帽子"), Persona::WhiteHat);
        assert_eq!(Persona::parse("运维工程师"), Persona::Ops);
        assert_eq!(Persona::parse("白帽子安全工程师"), Persona::WhiteHat);
    }

    #[test]
    fn parse_falls_back_to_network() {
        assert_eq!(Persona::parse(""), Persona::Network);
        assert_eq!(Persona::parse("hacker"), Persona::Network);
    }

    #[test]
    fn serde_roundtrip_and_unknown_value() {
        let json = serde_json::to_string(&Persona::WhiteHat).unwrap();
        assert_eq!(json, "\"whitehat\"");
        let back: Persona = serde_json::from_str(&json).unwrap();
        assert_eq!(back, Persona::WhiteHat);

        // 未知身份不炸，退回默认
        let bad: Persona = serde_json::from_str("\"cto\"").unwrap();
        assert_eq!(bad, Persona::Network);
    }

    #[test]
    fn default_is_network() {
        assert_eq!(Persona::default(), Persona::Network);
        assert_eq!(Persona::default().label(), "网络工程师");
        assert_eq!(Persona::Ops.label(), "运维工程师");
        assert_eq!(Persona::WhiteHat.label(), "白帽子安全工程师");
    }
}
