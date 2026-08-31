//! L3 Bro Interface - 暴露给 APP 的 API
//!
//! 只有两个函数：
//! - stc_send() - 发送数据
//! - stc_accept_cb() - 接受连接回调
//!
//! "Bro, 你只需要知道这两个函数就够了" 🤝

pub mod api;
pub mod conn;

pub use api::{stc_accept_cb, stc_send, StcConfig};
pub use conn::StcConnection;
