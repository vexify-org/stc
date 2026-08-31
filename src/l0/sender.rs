//! L0 Physical Sender - UDP 传输引擎

use crate::l0::congestion::CongestionController;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::UdpSocket;
use tracing::{debug, warn};

/// L0 物理发送器：管理 UDP socket + 自定义拥塞控制
pub struct PhysicalSender {
    socket: UdpSocket,
    congestion: CongestionController,
    /// 发送统计
    packets_sent: AtomicUsize,
    bytes_sent: AtomicUsize,
    mtu: usize,
}

impl PhysicalSender {
    /// 绑定到指定地址
    pub async fn bind(addr: SocketAddr, mtu: usize) -> Result<Self, crate::common::StcError> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))
            .map_err(crate::common::StcError::Io)?;

        // 设置非阻塞
        socket.set_nonblocking(true).map_err(crate::common::StcError::Io)?;

        // 缓冲区大小
        let bufsize = 1024 * 1024; // 1MB
        socket.set_send_buffer_size(bufsize).map_err(crate::common::StcError::Io)?;
        socket.set_recv_buffer_size(bufsize).map_err(crate::common::StcError::Io)?;

        // 关联到 tokio
        let std_socket: std::net::UdpSocket = socket.into();
        let socket = UdpSocket::from_std(std_socket).map_err(crate::common::StcError::Io)?;

        debug!(addr = %addr, "L0 PhysicalSender bound");

        Ok(Self {
            socket,
            congestion: CongestionController::new(mtu),
            packets_sent: AtomicUsize::new(0),
            bytes_sent: AtomicUsize::new(0),
            mtu,
        })
    }

    /// 发送数据包到目标地址
    pub async fn send_to(&self, data: &[u8], target: &SocketAddr) -> Result<usize, crate::common::StcError> {
        if data.len() > self.mtu {
            return Err(crate::common::StcError::FrameTooLarge(data.len()));
        }

        let n = self.socket.send_to(data, *target).await
            .map_err(crate::common::StcError::Io)?;
        self.packets_sent.fetch_add(1, Ordering::Relaxed);
        self.bytes_sent.fetch_add(n, Ordering::Relaxed);

        Ok(n)
    }

    /// 接收数据包
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), crate::common::StcError> {
        let (n, addr) = self.socket.recv_from(buf).await
            .map_err(crate::common::StcError::Io)?;
        Ok((n, addr))
    }

    /// 拥塞控制：检查是否可以发送
    pub fn can_send(&self) -> bool {
        self.congestion.can_send()
    }

    /// 拥塞控制：记录发送
    pub fn record_send(&mut self, bytes: usize) {
        self.congestion.on_send(bytes);
    }

    /// 拥塞控制：更新 RTT
    pub fn update_rtt(&mut self, rtt: std::time::Duration) {
        self.congestion.update_rtt(rtt);
    }

    /// 拥塞控制：ACK 确认
    pub fn record_ack(&mut self, bytes: usize) {
        self.congestion.on_ack(bytes);
    }

    /// 获取发送统计
    pub fn stats(&self) -> (usize, usize) {
        (
            self.packets_sent.load(Ordering::Relaxed),
            self.bytes_sent.load(Ordering::Relaxed),
        )
    }

    /// 获取本地地址
    pub fn local_addr(&self) -> Result<SocketAddr, crate::common::StcError> {
        Ok(self.socket.local_addr().map_err(crate::common::StcError::Io)?)
    }

    pub fn set_send_rate(&mut self, rate: f64) {
        self.congestion.send_rate = rate;
    }
}
