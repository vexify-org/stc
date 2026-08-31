//! L3 Bro Interface - "Bro, 你只需要知道这两个函数就够了" 🤝
//!
//! 提供给 APP 的极简 API：
//! - stc_send()  - 发送数据
//! - stc_accept_cb() - 接受连接的回调方式

use crate::common::frame::{FrameFlags, StcFrame};
use crate::common::types::{ConnectionId, HandshakeState};
use crate::common::{StcError, StcResult};
use crate::l0::sender::PhysicalSender;
use crate::l1::handshake::HandshakeManager;
use crate::l2::mux::StreamMux;
use crate::l3::conn::StcConnection;
use bytes::BytesMut;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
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
    },
    /// 收到数据帧
    Data {
        conn_id: ConnectionId,
        stream_id: u32,
        payload_len: usize,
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
/// 将数据通过指定连接的指定流加密发送出去。
pub async fn stc_send(
    conn: &StcConnection,
    stream_id: u32,
    data: Vec<u8>,
) -> StcResult<()> {
    conn.send(stream_id, data).await
}

/// stc_accept_cb() - 启动服务端，接受连接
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
    // 服务端使用单一 socket（绑定端口）完成收发，客户端回包能命中同一源端口
    let sender = Arc::new(PhysicalSender::bind(config.bind_addr, config.initial_mtu).await?);
    let local_addr = sender.local_addr()?;
    info!(addr = %local_addr, "STC server listening");

    // 已建立连接注册表：conn_id -> 连接
    let connections: Arc<parking_lot::RwLock<HashMap<ConnectionId, Arc<StcConnection>>>> =
        Arc::new(parking_lot::RwLock::new(HashMap::new()));

    // 启动事件循环
    let (event_tx, mut event_rx) = mpsc::unbounded_channel::<StcEvent>();

    // 接收循环（独立任务），复用同一个 UDP socket
    let recv_sender = sender.clone();
    let recv_connections = connections.clone();
    let event_tx_clone = event_tx.clone();
    let cfg = config.clone();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 1500];
        loop {
            match recv_sender.recv_from(&mut buf).await {
                Ok((n, peer_addr)) => {
                    match StcFrame::decode(&buf[..n]) {
                        Ok(frame) => {
                            if frame.flags.contains(FrameFlags::SYN) {
                                // 完成服务端握手，得到会话密钥与 SYN-ACK 帧
                                let conn_id = frame.conn_id;
                                let mut handshake = HandshakeManager::server(
                                    cfg.ticket_lifetime,
                                    cfg.handshake_timeout,
                                );
                                match handshake.handle_syn(&frame, peer_addr) {
                                    Ok(syn_ack) => {
                                        let mux = StreamMux::new(conn_id, cfg.max_streams);
                                        let conn = StcConnection::new(
                                            conn_id,
                                            peer_addr,
                                            recv_sender.clone(),
                                            handshake,
                                            mux,
                                        );
                                        let conn = Arc::new(conn);

                                        // 回 SYN-ACK（从同一源端口发回）
                                        let mut ack_buf = BytesMut::with_capacity(512);
                                        if syn_ack.encode(&mut ack_buf).is_ok() {
                                            let _ = recv_sender.send_to(&ack_buf, &peer_addr).await;
                                        }

                                        connections.write().insert(conn_id, conn.clone());
                                        let _ = event_tx_clone.send(StcEvent::NewConnection {
                                            conn: (*conn).clone(),
                                        });
                                    }
                                    Err(e) => debug!("handle_syn error from {}: {}", peer_addr, e),
                                }
                            } else if let Some(conn) =
                                connections.read().get(&frame.conn_id).cloned()
                            {
                                // 已建立连接上的数据/开关帧
                                match conn.handle_incoming(&frame) {
                                    Ok(()) => {
                                        if frame.flags.contains(FrameFlags::DATA) {
                                            let _ = event_tx_clone.send(StcEvent::Data {
                                                conn_id: frame.conn_id,
                                                stream_id: frame.stream_id,
                                                payload_len: frame.payload.len(),
                                            });
                                        }
                                        if frame.flags.contains(FrameFlags::CLOSE) {
                                            connections.write().remove(&frame.conn_id);
                                            let _ = event_tx_clone.send(StcEvent::Closed {
                                                conn_id: frame.conn_id,
                                            });
                                        }
                                    }
                                    Err(e) => debug!("handle_incoming error: {}", e),
                                }
                            } else if frame.flags.contains(FrameFlags::CLOSE) {
                                connections.write().remove(&frame.conn_id);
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
            StcEvent::NewConnection { conn } => {
                // 在独立任务中调用回调
                let on_accept_clone = on_accept.clone();
                tokio::spawn(async move {
                    on_accept_clone(conn);
                });
            }
            StcEvent::Data { conn_id, stream_id, payload_len } => {
                debug!(conn_id, stream_id, payload_len, "Data routed to stream");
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
    let sender = Arc::new(
        PhysicalSender::bind("0.0.0.0:0".parse().unwrap(), config.initial_mtu).await?,
    );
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

    // 等待 SYN-ACK 并完成密钥协商
    let mut raw_buf = vec![0u8; 1500];
    loop {
        let (n, addr) = sender.recv_from(&mut raw_buf).await?;
        if addr != server_addr {
            continue;
        }
        let frame = StcFrame::decode(&raw_buf[..n])?;
        if frame.flags.contains(FrameFlags::SYN_ACK)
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