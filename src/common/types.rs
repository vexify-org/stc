//! 公共类型

use std::time::Duration;

/// 连接 ID
pub type ConnectionId = u32;

/// 流 ID
pub type StreamId = u32;

/// 序列号
pub type SequenceNum = u32;

/// 端点指纹（硬件特征码哈希）
#[derive(Clone, Debug, PartialEq)]
pub struct EndpointFingerprint(pub [u8; 32]);

impl EndpointFingerprint {
    /// 生成指纹（简化版：基于主机名 + PID + 时间戳的哈希）
    pub fn generate() -> Self {
        use sha2::{Sha256, Digest};
        let mut hasher = Sha256::new();
        hasher.update(b"saltshaker-fingerprint-v1");
        hasher.update(std::env::var("HOSTNAME").unwrap_or_default().as_bytes());
        hasher.update(&std::process::id().to_le_bytes());
        hasher.update(&chrono_now_timestamp().to_le_bytes());
        let result = hasher.finalize();
        let mut fp = [0u8; 32];
        fp.copy_from_slice(&result);
        Self(fp)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{:02x}", b)).collect()
    }
}

fn chrono_now_timestamp() -> u64 {
    use std::time::SystemTime;
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 会话票据（用于 -1-RTT 恢复）
#[derive(Clone, Debug)]
pub struct SessionTicket {
    pub ticket_id: u64,
    pub conn_id: ConnectionId,
    pub fingerprint: EndpointFingerprint,
    pub created_at: u64,
    pub expires_at: u64,
    pub encrypted_secret: Vec<u8>, // 由服务器加密的共享密钥材料
}

impl SessionTicket {
    pub fn is_expired(&self) -> bool {
        let now = chrono_now_timestamp();
        now > self.expires_at
    }
}

/// 握手状态
#[derive(Clone, Debug, PartialEq)]
pub enum HandshakeState {
    Idle,
    /// 客户端发送 SYN 后等待 SYN-ACK
    SynSent,
    /// 服务器收到 SYN 后等待完成
    SynReceived,
    /// -1-RTT: 客户端发送票据后，立即进入 Connected
    TicketSent,
    /// 握手完成
    Connected,
    /// 连接关闭
    Closed,
}

/// STC 配置
#[derive(Clone, Debug)]
pub struct StcConfig {
    pub bind_addr: std::net::SocketAddr,
    pub max_streams: usize,
    pub handshake_timeout: Duration,
    pub ticket_lifetime: Duration,
    pub idle_timeout: Duration,
    pub initial_mtu: usize,
}

impl Default for StcConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:0".parse().unwrap(),
            max_streams: 1024,
            handshake_timeout: Duration::from_secs(5),
            ticket_lifetime: Duration::from_secs(86400), // 24h
            idle_timeout: Duration::from_secs(30),
            initial_mtu: 1400,
        }
    }
}
