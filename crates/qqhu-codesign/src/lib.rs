//! 青丘湖Linkforge —— Windows 数字签名（Authenticode）纯 Rust 实现。
//!
//! 分层：
//! - [`der`]：最小 DER 编解码；
//! - [`cert`]：RSA 密钥与 X.509 证书构造、解析、PKCS#12 读写；
//! - [`pe`]：PE32 / PE32+ 解析、Authenticode 摘要与证书表写入；
//! - [`pkcs7`]：Authenticode PKCS#7 SignedData 组装与解析；
//! - [`timestamp`]：RFC 3161 时间戳请求与 token 解析；
//! - [`sign`]：单文件签名与批量调度；
//! - [`verify`]：签名验证；
//! - [`store`]：证书库与加密私钥存储。

pub mod cert;
pub mod der;
pub mod model;
pub mod pe;
pub mod pkcs7;
pub mod sign;
pub mod store;
pub mod timestamp;
pub mod verify;

pub use model::*;

#[derive(Debug, thiserror::Error)]
pub enum CodeSignError {
    #[error("{0}")]
    Invalid(String),

    #[error("{0}")]
    Io(String),

    #[error("{0}")]
    Crypto(String),

    #[error("{0}")]
    Cert(String),

    #[error("{0}")]
    Pe(String),

    #[error("{0}")]
    Pkcs7(String),

    #[error("{0}")]
    Timestamp(String),

    #[error("{0}")]
    Store(String),
}

impl From<std::io::Error> for CodeSignError {
    fn from(e: std::io::Error) -> Self {
        CodeSignError::Io(e.to_string())
    }
}
