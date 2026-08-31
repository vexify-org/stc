//! STC 连接 - 完整连接管理

use crate::common::frame::StcFrame;
use crate::common::types::{ConnectionId, HandshakeState};
use crate::common::{StcError, StcResult};
use crate::l0::sender::PhysicalSender;
use crate::l1::handshake::HandshakeManager;
use crate::l2::mux::StreamMux;
use bytes::BytesMut;
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, error, info};

/// STC 连接
pub struct StcConnection {
    pub conn_id: ConnectionId,
    pub peer_addr: SocketAddr,
    sender: Arc<Mutex<PhysicalSender>>,
    handshake: Arc<Mutex<HandshakeManager>>,
    mux: StreamMux,
    /// 来自应用层的发送请求
    cmd_tx: mpsc::UnboundedSender<ConnCmd>,
    cmd_rx: Arc<Mutex<Option<mpsc::UnboundedReceiver<ConnCmd>>>>,
}

/// 连接级命令
pub enum ConnCmd {
    Send { stream_id: u32, data: Vec<u8>, reply: oneshot::Sender<StcResult<()>> },
    Close { reply: oneshot::Sender<StcResult<()>> },
}

impl StcConnection {
    /// 创建新连接
    pub fn new(
        conn_id: ConnectionId,
        peer_addr: SocketAddr,
        sender: PhysicalSender,
        handshake: HandshakeManager,
        mux: StreamMux,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        Self {
            conn_id,
            peer_addr,
            sender: Arc::new(Mutex::new(sender)),
            handshake: Arc::new(Mutex::new(handshake)),
            mux,
            cmd_tx,
            cmd_rx: Arc::new(Mutex::new(Some(cmd_rx))),
        }
    }

    /// 发送数据到指定流
    pub async fn send(&self, stream_id: u32, data: Vec<u8>) -> StcResult<()> {
        let stream = self.mux.get_stream(stream_id)
            .ok_or(StcError::StreamNotFound(stream_id))?;

        stream.write(data).await;

        Ok(())
    }

    /// 接收数据（轮询命令通道 + 接收缓冲区）
    pub async fn recv(&self, buf: &mut [u8]) -> StcResult<usize> {
        // 从底层读取并路由到流
        let mut raw_buf = vec![0u8; 1500];
        let sender = self.sender.lock();
        let (n, _addr) = sender.recv_from(&mut raw_buf).await?;

        // 解帧
        let frame = StcFrame::decode(&raw_buf[..n])?;

        // 解密
        let mut hs = self.handshake.lock();
        if let Some(cipher) = hs.cipher_mut() {
            let decrypted = cipher.decrypt(&frame.payload, &frame.salt, frame.seq)?;
            let copy_len = decrypted.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&decrypted[..copy_len]);
            return Ok(copy_len);
        }

        Err(StcError::Encryption("no cipher established".into()))
    }

    /// 打开新流
    pub fn open_stream(&self) -> StcResult<crate::l2::stream::StreamHandle> {
        self.mux.open_stream()
    }

    /// 获取多路复用器引用
    pub fn mux(&self) -> &StreamMux {
        &self.mux
    }

    /// 获取握手状态
    pub fn handshake_state(&self) -> HandshakeState {
        self.handshake.lock().state().clone()
    }

    /// 关闭连接
    pub async fn close(&self) -> StcResult<()> {
        // 发送 CLOSE 帧
        let frame = StcFrame::new_close(self.conn_id);
        let mut buf = BytesMut::with_capacity(64);
        frame.encode(&mut buf)?;
        let sender = self.sender.lock();
        sender.send_to(&buf, &self.peer_addr).await?;

        self.mux.close_all();
        info!(conn_id = self.conn_id, "Connection closed");
        Ok(())
    }

    /// 获取命令发送端
    pub fn cmd_channel(&self) -> mpsc::UnboundedSender<ConnCmd> {
        self.cmd_tx.clone()
    }
}
