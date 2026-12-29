//! IPv6 子网计算。
//!
//! 与 IPv4 子网计算保持同样的输出口径，但按 IPv6 语义做了三处调整：
//! - 没有广播地址，网络地址保留为「子网路由器任播」，可用数量为总数减一（/127、/128 例外）；
//! - 地址总数可达 2^128，用十进制字符串输出，避免前端精度丢失；
//! - 作用域按 IANA 特殊地址登记表分类（全局单播 / ULA / 链路本地 / 环回 / 组播等）。

use crate::error::{CoreError, CoreResult};
use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;
use std::str::FromStr;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SubnetV6Result {
    pub input_interface: String,
    pub network_cidr: String,
    pub network_address: String,
    pub last_address: String,
    pub prefix_len: u8,
    /// 地址总数（十进制字符串，最大 2^128）
    pub total_addresses: String,
    /// 可用主机数量（十进制字符串；IPv6 无广播，网络地址为子网路由器任播）
    pub usable_hosts: String,
    pub scope_note: String,
    pub host_role_note: String,
}

pub fn parse_ipv6(s: &str) -> CoreResult<Ipv6Addr> {
    let cleaned = s.trim().trim_start_matches('[').trim_end_matches(']').to_string();
    Ipv6Addr::from_str(&cleaned).map_err(|_| CoreError::InvalidIpv6(s.trim().to_string()))
}

fn mask_of(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

fn network_of(ip: u128, prefix: u8) -> u128 {
    ip & mask_of(prefix)
}

fn last_of(network: u128, prefix: u8) -> u128 {
    network | !mask_of(prefix)
}

/// 2^n 的十进制表示，n 取 0..=128。
fn pow2_decimal(n: u32) -> String {
    if n <= 127 {
        (1u128 << n).to_string()
    } else {
        // 2^128 超出 u128，单独展开
        "340282366920938463463374607431768211456".to_string()
    }
}

/// IPv6 地址作用域分类（中文说明）。
pub fn ipv6_scope_zh(ip: u128) -> &'static str {
    if ip == 1 {
        return "环回（::1/128）";
    }
    if ip == 0 {
        return "未指定地址（::/128）";
    }
    // ::ffff:0:0/96 IPv4 映射
    if ip >> 32 == 0xFFFF {
        return "IPv4 映射地址（::ffff:0:0/96）";
    }
    // fc00::/7 唯一本地地址
    if ip >> 121 == 0b1111_110 {
        return "唯一本地地址（ULA，fc00::/7）";
    }
    // fe80::/10 链路本地
    if ip >> 118 == 0b1111_1110_10 {
        return "链路本地（fe80::/10）";
    }
    // ff00::/8 组播
    if ip >> 120 == 0xFF {
        return "组播（ff00::/8）";
    }
    // 2001:db8::/32 文档示例
    if ip >> 96 == 0x2001_0DB8 {
        return "文档示例地址（2001:db8::/32，RFC 3849）";
    }
    // 2000::/3 全局单播
    if ip >> 125 == 0b001 {
        return "全局单播（2000::/3）";
    }
    "保留或未分类地址"
}

pub fn ipv6_host_role_zh(ip: u128, network: u128, prefix: u8) -> &'static str {
    match prefix {
        128 => return "/128 单主机前缀",
        127 => return "/127 点对点段内地址（RFC 6164）",
        _ => {}
    }
    if ip == network {
        return "网络地址（子网路由器任播，通常不分配给主机）";
    }
    "可用接口地址"
}

/// 按 IPv6 地址 + 前缀长度计算所属子网。
pub fn calc_subnet_v6(ip_part: &str, prefix_len: Option<u8>) -> CoreResult<SubnetV6Result> {
    let raw = ip_part.trim();
    // 允许直接传入 "2001:db8::1/64"
    let (addr_part, inline_prefix) = match raw.split_once('/') {
        Some((a, p)) => (
            a,
            Some(
                p.parse::<u8>()
                    .map_err(|_| CoreError::InvalidPrefix6(0))?,
            ),
        ),
        None => (raw, None),
    };
    let ip = parse_ipv6(addr_part)?;
    let prefix = match prefix_len.or(inline_prefix) {
        Some(p) => p,
        None => return Err(CoreError::MissingPrefix),
    };
    if prefix > 128 {
        return Err(CoreError::InvalidPrefix6(prefix as i64));
    }

    let ip_u = u128::from(ip);
    let network = network_of(ip_u, prefix);
    let last = last_of(network, prefix);
    let total = pow2_decimal(128 - prefix as u32);
    let usable = match prefix {
        128 => "1".to_string(),
        127 => "2".to_string(),
        _ => {
            // 总地址数减一（网络地址为子网路由器任播）
            let n = 128 - prefix as u32;
            if n >= 128 {
                "340282366920938463463374607431768211455".to_string()
            } else {
                ((1u128 << n) - 1).to_string()
            }
        }
    };

    Ok(SubnetV6Result {
        input_interface: format!("{}/{}", Ipv6Addr::from(ip_u), prefix),
        network_cidr: format!("{}/{}", Ipv6Addr::from(network), prefix),
        network_address: Ipv6Addr::from(network).to_string(),
        last_address: Ipv6Addr::from(last).to_string(),
        prefix_len: prefix,
        total_addresses: total,
        usable_hosts: usable,
        scope_note: ipv6_scope_zh(network).to_string(),
        host_role_note: ipv6_host_role_zh(ip_u, network, prefix).to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slash64_basic() {
        let r = calc_subnet_v6("2001:db8::1", Some(64)).unwrap();
        assert_eq!(r.network_cidr, "2001:db8::/64");
        assert_eq!(r.network_address, "2001:db8::");
        assert_eq!(r.last_address, "2001:db8::ffff:ffff:ffff:ffff");
        assert_eq!(r.total_addresses, "18446744073709551616");
        assert_eq!(r.usable_hosts, "18446744073709551615");
        assert_eq!(r.host_role_note, "可用接口地址");
    }

    #[test]
    fn inline_prefix_and_loopback() {
        let r = calc_subnet_v6("::1/128", None).unwrap();
        assert_eq!(r.network_cidr, "::1/128");
        assert_eq!(r.total_addresses, "1");
        assert_eq!(r.usable_hosts, "1");
        assert_eq!(r.host_role_note, "/128 单主机前缀");
        assert_eq!(r.scope_note, "环回（::1/128）");
    }

    #[test]
    fn p2p_prefix() {
        let r = calc_subnet_v6("fe80::1", Some(127)).unwrap();
        assert_eq!(r.total_addresses, "2");
        assert_eq!(r.usable_hosts, "2");
        assert_eq!(r.host_role_note, "/127 点对点段内地址（RFC 6164）");
        assert_eq!(r.scope_note, "链路本地（fe80::/10）");
    }

    #[test]
    fn scope_classification() {
        assert_eq!(
            calc_subnet_v6("fd00::1", Some(64)).unwrap().scope_note,
            "唯一本地地址（ULA，fc00::/7）"
        );
        assert_eq!(
            calc_subnet_v6("2001:db8:1::1", Some(48)).unwrap().scope_note,
            "文档示例地址（2001:db8::/32，RFC 3849）"
        );
        assert_eq!(
            calc_subnet_v6("2408:8000::1", Some(32)).unwrap().scope_note,
            "全局单播（2000::/3）"
        );
        assert_eq!(
            calc_subnet_v6("ff02::1", Some(8)).unwrap().scope_note,
            "组播（ff00::/8）"
        );
    }

    #[test]
    fn prefix_zero_total_is_2_pow_128() {
        let r = calc_subnet_v6("::", Some(0)).unwrap();
        assert_eq!(r.total_addresses, "340282366920938463463374607431768211456");
        assert_eq!(r.usable_hosts, "340282366920938463463374607431768211455");
    }

    #[test]
    fn rejects_bad_input() {
        assert!(calc_subnet_v6("192.168.1.1", Some(64)).is_err());
        assert!(calc_subnet_v6("2001:db8::1", Some(129)).is_err());
        assert!(calc_subnet_v6("2001:db8::1", None).is_err());
    }
}
