//! L0 Physical Sender - 基于 UDP 的物理传输层
//!
//! 核心职责：
//! - 管理 UDP Socket
//! - 自定义发包频率（绕过系统拥塞控制）
//! - 发送/接收原始数据包

pub mod congestion;
pub mod sender;

pub use sender::PhysicalSender;
