//! L1 Salt Handshake - 握手与加密层
//!
//! 核心职责：
//! - 首次连接：X25519 密钥交换 + ChaCha20-Poly1305
//! - 后续连接：-1-RTT 票据恢复（开局直接带票据，不等服务器）
//! - 端点指纹验证（硬件特征码）
//! - 连接迁移支持

pub mod handshake;
pub mod session;

pub use handshake::HandshakeManager;
pub use session::SessionCache;
