//! # STC SaltShaker
//! Send & Accept Layer Transport Socket - Safe Quick Security Connections
//!
//! 一个基于 UDP 的安全传输协议，具有以下核心特性：
//! - -1-RTT 极速握手（比 QUIC 的 0-RTT 更快，开局直接带票据）
//! - 端点指纹绑定（硬件特征码 + 连接迁移）
//! - 内置 128-bit Salt（每个包自动加随机数）
//! - 多路复用逻辑流

pub mod common;
pub mod crypto;
pub mod l0;
pub mod l1;
pub mod l2;
pub mod l3;

pub use common::*;
pub use l3::{stc_accept_cb, stc_send, StcConfig};
