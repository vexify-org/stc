//! L2 Stream Mux - 多路复用层
//!
//! 在单个连接上运行多个逻辑流，流之间互不干扰。
//! 类似 HTTP/2 和 QUIC 的流概念。

pub mod mux;
pub mod stream;

pub use mux::StreamMux;
pub use stream::StreamHandle;
