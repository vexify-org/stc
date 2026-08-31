//! 逻辑流

use parking_lot::Mutex;
use std::sync::Arc;
use tokio::sync::mpsc;

/// 流 ID
pub type StreamId = u32;

/// 流状态
#[derive(Clone, Debug, PartialEq)]
pub enum StreamState {
    /// 等待对端接受
    Open,
    /// 数据传输中
    Active,
    /// 本端已关闭发送
    HalfClosed,
    /// 双向关闭
    Closed,
}

/// 逻辑流句柄
#[derive(Clone)]
pub struct StreamHandle {
    pub id: StreamId,
    pub state: Arc<Mutex<StreamState>>,
    /// 发送缓冲区
    pub tx: mpsc::UnboundedSender<Vec<u8>>,
    /// 接收通道
    pub rx: Arc<Mutex<Option<mpsc::UnboundedReceiver<Vec<u8>>>>>,
    /// 发送序列号
    pub seq: Arc<Mutex<u32>>,
}

impl StreamHandle {
    pub fn new(id: StreamId) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            id,
            state: Arc::new(Mutex::new(StreamState::Open)),
            tx,
            rx: Arc::new(Mutex::new(Some(rx))),
            seq: Arc::new(Mutex::new(0)),
        }
    }

    /// 向流写入数据
    pub async fn write(&self, data: Vec<u8>) {
        let mut seq = self.seq.lock();
        *seq += 1;
        let _ = self.tx.send(data);
    }

    /// 从流读取数据
    pub async fn read(&self) -> Option<Vec<u8>> {
        let mut rx = self.rx.lock();
        if let Some(ref mut receiver) = *rx {
            receiver.recv().await
        } else {
            None
        }
    }

    /// 关闭流（发送方向）
    pub fn close_send(&self) {
        *self.state.lock() = StreamState::HalfClosed;
    }

    /// 完全关闭流
    pub fn close(&self) {
        *self.state.lock() = StreamState::Closed;
    }

    /// 检查流是否可用
    pub fn is_active(&self) -> bool {
        let s = self.state.lock();
        *s == StreamState::Open || *s == StreamState::Active
    }
}
