//! STC 加密模块
//!
//! 使用 X25519 进行密钥交换，ChaCha20-Poly1305 进行对称加密
//! 每个包附带 128-bit Salt，增强 IV 随机性

pub mod cipher;
pub mod key_exchange;

pub use cipher::StcCipher;
pub use key_exchange::KeyExchange;
