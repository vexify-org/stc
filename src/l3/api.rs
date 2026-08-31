//! L3 Bro Interface - "Bro, 你只需要知道这两个函数就够了" 🤝
//!
//! 提供给 APP 的极简 API：
//! - stc_send()  - 发送数据
//! - stc_accept_cb() - 接受连接的回调方式

use crate::common::frame::StcFrame;
use crate::common::types::{ConnectionId, HandshakeState};
use crate::common::{StcError, StcResult};
use crate::l0::sender::PhysicalSender;
use crate::l1::handshake::HandshakeManager;
use crate::l2::mux::StreamMux;
use crate::l3::conn::StcConnection;
use bytes::BytesMut;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, error, info};

/// STC 全局配置
pub use crate::common::types::StcConfig;

/// 连接事件回调类型
pub type AcceptCallback = Box<dyn Fn(StcConnection) + Send + Sync + 'static>;

/// 事件类型
pub enum StcEvent {
    /// 新连接到来
    NewConnection {
        conn: StcConnection,
        frame: StcFrame,
        peer_addr: SocketAddr,
    },
    /// 收到数据帧
    Data {
        conn_id: ConnectionId,
        stream_id: u32,
        payload: Vec<u8>,
        peer_addr: SocketAddr,
    },
    /// 连接关闭
    Closed {
        conn_id: ConnectionId,
    },
}

/// stc_send() - 发送数据
///
/// "Bro, 发就完了" 🧂
///
/// 将数据通过指定连接的指定流发送出去。
/// 内部自动处理加密、多路复用、拥塞控制。
pub async fn stc_send(
    conn: &StcConnection,
    stream_id: u32,
    data: Vec<u8>,
) -> StcResult<()> {
    conn.send(stream_id, data).await
}

/// stc_accept_cb() - 启动服务端，接受连接
///
/// "Bro, 连接来了，你自己处理" 🤝
///
/// 传入一个回调函数，每当有新连接到来时自动调用。
/// 回调在独立任务中执行，不阻塞后续连接接受。
pub async fn stc_accept_cb<F>(
    config: StcConfig,
    on_accept: F,
) -> StcResult<()>
where
    F: Fn(StcConnection) + Send + Sync + Clone + 'static,
{
    let sender = PhysicalSender::bind(config.bind_addr, config.initial_mtu).await?;

    let local_addr = sender.local_addr()?;
    info!(addr = %local_addr, "STC server listening");

    // 启动事件循环
    let (event_tx, mut event_rx) = mpsc::unbounded_channel::<StcEvent>();

    // 接收循环（独立任务）
    let recv_sender = PhysicalSender::bind(config.bind_addr, config.initial_mtu).await?;
    let event_tx_clone = event_tx.clone();
    let config_clone = config.clone();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 1500];
        loop {
            match recv_sender.recv_from(&mut buf).await {
                Ok((n, peer_addr)) => {
                    match StcFrame::decode(&buf[..n]) {
                        Ok(frame) => {
                            if frame.flags.contains(crate::common::frame::FrameFlags::SYN) {
                                let conn_id = frame.conn_id;
                                // 创建连接对象
                                let conn = create_server_connection(
                                    conn_id,
                                    peer_addr,
                                    &config_clone,
                                ).await;
                                let _ = event_tx_clone.send(StcEvent::NewConnection {
                                    conn,
                                    frame,
                                    peer_addr,
                                });
                            } else if frame.flags.contains(crate::common::frame::FrameFlags::DATA) {
                                let _ = event_tx_clone.send(StcEvent::Data {
                                    conn_id: frame.conn_id,
                                    stream_id: frame.stream_id,
                                    payload: frame.payload.clone(),
                                    peer_addr,
                                });
                            } else if frame.flags.contains(crate::common::frame::FrameFlags::CLOSE) {
                                let _ = event_tx_clone.send(StcEvent::Closed {
                                    conn_id: frame.conn_id,
                                });
                            }
                        }
                        Err(e) => {
                            debug!("Invalid frame from {}: {}", peer_addr, e);
                        }
                    }
                }
                Err(e) => {
                    error!("Recv error: {}", e);
                    break;
                }
            }
        }
    });

    // 事件处理循环
    while let Some(event) = event_rx.recv().await {
        match event {
            StcEvent::NewConnection { conn, frame, peer_addr: _ } => {
                // 在独立任务中调用回调
                let on_accept_clone = on_accept.clone();
                tokio::spawn(async move {
                    on_accept_clone(conn);
                });
            }
            StcEvent::Data { conn_id, stream_id, payload, peer_addr: _ } => {
                debug!(conn_id, stream_id, len = payload.len(), "Data received");
                // 数据路由由连接对象处理
            }
            StcEvent::Closed { conn_id } => {
                info!(conn_id, "Connection closed by peer");
            }
        }
    }

    Ok(())
}

/// 创建客户端连接
pub async fn stc_connect(
    config: StcConfig,
    server_addr: SocketAddr,
) -> StcResult<StcConnection> {
    let sender = PhysicalSender::bind("0.0.0.0:0".parse().unwrap(), config.initial_mtu).await?;
    let conn_id: ConnectionId = rand::random();

    let mut handshake = HandshakeManager::client(
        conn_id,
        config.ticket_lifetime,
        config.handshake_timeout,
    );

    // 发起握手
    let syn_frame = handshake.initiate_handshake()?;

    // 如果有票据，尝试 -1-RTT
    if *handshake.state() == HandshakeState::TicketSent {
        handshake.try_ticket_recovery()?;
    }

    let mut buf = BytesMut::with_capacity(1024);
    syn_frame.encode(&mut buf)?;
    sender.send_to(&buf, &server_addr).await?;

    info!(conn_id, "SYN sent to {}", server_addr);

    // 等待 SYN-ACK
    let mut raw_buf = vec![0u8; 1500];
    loop {
        let (n, addr) = sender.recv_from(&mut raw_buf).await?;
        if addr != server_addr {
            continue;
        }
        let frame = StcFrame::decode(&raw_buf[..n])?;
        if frame.flags.contains(crate::common::frame::FrameFlags::SYN_ACK)
            && frame.conn_id == conn_id
        {
            handshake.handle_syn_ack(&frame)?;
            break;
        }
    }

    let mux = StreamMux::new(conn_id, config.max_streams);
    let conn = StcConnection::new(conn_id, server_addr, sender, handshake, mux);

    info!(conn_id, "Connected to {}", server_addr);
    Ok(conn)
}

/// 创建服务端连接对象
async fn create_server_connection(
    conn_id: ConnectionId,
    peer_addr: SocketAddr,
    config: &StcConfig,
) -> StcConnection {
    let sender = PhysicalSender::bind("0.0.0.0:0".parse().unwrap(), config.initial_mtu)
        .await
        .expect("bind failed");
    let handshake = HandshakeManager::server(config.ticket_lifetime, config.handshake_timeout);
    let mux = StreamMux::new(conn_id, config.max_streams);

    StcConnection::new(conn_id, peer_addr, sender, handshake, mux)
}
