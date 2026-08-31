//! STC 连接 - 完整连接管理

use crate::common::frame::{FrameFlags, StcFrame};
use crate::common::types::{ConnectionId, HandshakeState};
use crate::common::{StcError, StcResult};
use crate::l0::sender::PhysicalSender;
use crate::l1::handshake::HandshakeManager;
use crate::l2::mux::StreamMux;
use bytes::BytesMut;
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info};

/// STC 连接
#[derive(Clone)]
pub struct StcConnection {
    pub conn_id: ConnectionId,
    pub peer_addr: SocketAddr,
    sender: Arc<PhysicalSender>,
    handshake: Arc<Mutex<HandshakeManager>>,
    mux: Arc<StreamMux>,
    /// 来自应用层的发送请求
    cmd_tx: mpsc::UnboundedSender<ConnCmd>,
}

/// 连接级命令
pub enum ConnCmd {
    Send { stream_id: u32, data: Vec<u8>, reply: oneshot::Sender<StcResult<()>> },
}

impl StcConnection {
    /// 创建新连接
    pub fn new(
        conn_id: ConnectionId,
        peer_addr: SocketAddr,
        sender: Arc<PhysicalSender>,
        handshake: HandshakeManager,
        mux: StreamMux,
    ) -> Self {
        let (cmd_tx, _cmd_rx) = mpsc::unbounded_channel();
        Self {
            conn_id,
            peer_addr,
            sender,
            handshake: Arc::new(Mutex::new(handshake)),
            mux: Arc::new(mux),
            cmd_tx,
        }
    }

    /// 发送数据到指定流：加密后组装 DATA 帧发出
    pub async fn send(&self, stream_id: u32, data: Vec<u8>) -> StcResult<()> {
        self.mux.get_stream(stream_id)
            .ok_or(StcError::StreamNotFound(stream_id))?;

        // 加密（内部保证 nonce 唯一）
        let (seq, salt, ciphertext) = {
            let mut hs = self.handshake.lock();
            hs.encrypt_secret(&data)?
        };

        let frame = StcFrame::new_data_with(self.conn_id, stream_id, seq, salt, ciphertext);
        let mut buf = BytesMut::with_capacity(crate::common::frame::MAX_FRAME_SIZE);
        frame.encode(&mut buf)?;

        self.sender.send_to(&buf, &self.peer_addr).await?;
        debug!(conn_id = self.conn_id, stream_id, len = data.len(), "Data sent");
        Ok(())
    }

    /// 手动组装并发送加密数据（供流驱动使用）
    pub async fn send_frame(&self, frame: &StcFrame) -> StcResult<()> {
        let mut buf = BytesMut::with_capacity(crate::common::frame::MAX_FRAME_SIZE);
        frame.encode(&mut buf)?;
        self.sender.send_to(&buf, &self.peer_addr).await?;
        Ok(())
    }

    /// 处理对端发来的帧（服务端接收循环调用）：解密并按流路由
    pub fn handle_incoming(&self, frame: &StcFrame) -> StcResult<()> {
        if frame.conn_id != self.conn_id {
            return Err(StcError::InvalidFrame("conn_id mismatch".into()));
        }
        if frame.flags.contains(FrameFlags::DATA) {
            let mut salt = [0u8; 16];
            salt.copy_from_slice(&frame.salt);
            let plaintext = {
                let hs = self.handshake.lock();
                hs.decrypt_secret(frame.seq, &salt, &frame.payload)?
            };
            // 确保流存在，再投递
            self.mux.register_stream(frame.stream_id)?;
            self.mux.deliver_to_stream(frame.stream_id, plaintext)?;
        } else if frame.flags.contains(FrameFlags::FIN) {
            self.mux.close_stream(frame.stream_id);
        } else if frame.flags.contains(FrameFlags::CLOSE) {
            self.mux.close_all();
        }
        Ok(())
    }

    /// 客户端接收数据：从 socket 读取并解帧解密
    pub async fn recv(&self, buf: &mut [u8]) -> StcResult<usize> {
        let mut raw_buf = vec![0u8; 1500];
        let (n, _addr) = self.sender.recv_from(&mut raw_buf).await?;

        let frame = StcFrame::decode(&raw_buf[..n])?;
        if frame.conn_id != self.conn_id {
            return Ok(0);
        }

        if frame.flags.contains(FrameFlags::DATA) {
            let mut salt = [0u8; 16];
            salt.copy_from_slice(&frame.salt);
            let hs = self.handshake.lock();
            let plaintext = hs.decrypt_secret(frame.seq, &salt, &frame.payload)?;
            let copy_len = plaintext.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&plaintext[..copy_len]);
            return Ok(copy_len);
        }
        Ok(0)
    }

    /// 打开新流
    pub fn open_stream(&self) -> StcResult<crate::l2::stream::StreamHandle> {
        self.mux.open_stream()
    }

    /// 获取多路复用器引用
    pub fn mux(&self) -> &StreamMux {
        self.mux.as_ref()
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
        self.sender.send_to(&buf, &self.peer_addr).await?;

        self.mux.close_all();
        info!(conn_id = self.conn_id, "Connection closed");
        Ok(())
    }

    /// 获取命令发送端
    pub fn cmd_channel(&self) -> mpsc::UnboundedSender<ConnCmd> {
        self.cmd_tx.clone()
    }
}