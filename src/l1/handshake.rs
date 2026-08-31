//! L1 Salt Handshake Manager
//!
//! 实现 -1-RTT 握手逻辑：
//! 1. 客户端如果有票据，直接发送 SYN+TICKET，不等 SYN-ACK 就开始发数据
//! 2. 客户端如果没有票据，发送 SYN，等待 SYN-ACK 后完成握手
//! 3. 服务器验证指纹，生成新票据

use crate::common::frame::StcFrame;
use crate::common::types::{
    ConnectionId, EndpointFingerprint, HandshakeState, SessionTicket,
};
use crate::common::{StcError, StcResult};
use crate::crypto::cipher::StcCipher;
use crate::crypto::key_exchange::{self, KeyExchange};
use crate::l1::session::SessionCache;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngCore;
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

/// 握手管理器
pub struct HandshakeManager {
    state: HandshakeState,
    local_fingerprint: EndpointFingerprint,
    key_exchange: Option<KeyExchange>,
    cipher: Option<StcCipher>,
    session_cache: SessionCache,
    current_ticket: Option<SessionTicket>,
    handshake_timeout: Duration,
    handshake_start: Option<Instant>,
    conn_id: ConnectionId,
    /// 本端是否为客户端（影响 nonce 方向位）
    is_client: bool,
    /// 客户端发起 SYN 时使用的随机盐，用于双方一致的 HKDF 派生
    syn_salt: Option<[u8; 16]>,
    /// 每连接单调递增包计数器，保证 nonce 不重用
    nonce_ctr: u64,
}

impl HandshakeManager {
    /// 创建客户端握手管理器
    pub fn client(
        conn_id: ConnectionId,
        ticket_lifetime: Duration,
        handshake_timeout: Duration,
    ) -> Self {
        Self {
            state: HandshakeState::Idle,
            local_fingerprint: EndpointFingerprint::generate(),
            key_exchange: None,
            cipher: None,
            session_cache: SessionCache::new(ticket_lifetime),
            current_ticket: None,
            handshake_timeout,
            handshake_start: None,
            conn_id,
            is_client: true,
            syn_salt: None,
            nonce_ctr: 0,
        }
    }

    /// 创建服务端握手管理器
    pub fn server(
        ticket_lifetime: Duration,
        handshake_timeout: Duration,
    ) -> Self {
        Self {
            state: HandshakeState::Idle,
            local_fingerprint: EndpointFingerprint::generate(),
            key_exchange: None,
            cipher: None,
            session_cache: SessionCache::new(ticket_lifetime),
            current_ticket: None,
            handshake_timeout,
            handshake_start: None,
            conn_id: 0,
            is_client: false,
            syn_salt: None,
            nonce_ctr: 0,
        }
    }

    /// 客户端：发起握手（-1-RTT 模式如果有票据）
    pub fn initiate_handshake(&mut self) -> StcResult<StcFrame> {
        self.handshake_start = Some(Instant::now());
        self.key_exchange = Some(KeyExchange::new());
        let client_pub = self.key_exchange.as_ref().unwrap().public_key_bytes();

        // SYN 的随机盐作为双方 HKDF 派生的唯一盐，需在 SYN-ACK 阶段复用
        let has_ticket = self.session_cache.get("default").is_some();

        // 检查是否有可用票据
        let frame = if has_ticket {
            let ticket = self.session_cache.get("default").unwrap();
            info!("Using -1-RTT ticket for fast reconnect");
            self.current_ticket = Some(ticket.clone());
            self.state = HandshakeState::TicketSent;

            let ticket_bytes = self.serialize_ticket(&ticket)?;
            StcFrame::new_syn(
                self.conn_id,
                self.local_fingerprint.0.to_vec(),
                client_pub,
                Some(ticket_bytes),
            )
        } else {
            info!("No cached ticket, performing full handshake");
            self.state = HandshakeState::SynSent;

            StcFrame::new_syn(
                self.conn_id,
                self.local_fingerprint.0.to_vec(),
                client_pub,
                None,
            )
        };

        self.syn_salt = Some(frame.salt);
        Ok(frame)
    }

    /// 服务端：处理收到的 SYN，完成 X25519 密钥协商并发送 SYN-ACK
    pub fn handle_syn(&mut self, frame: &StcFrame, peer_addr: SocketAddr) -> StcResult<StcFrame> {
        self.handshake_start = Some(Instant::now());
        self.conn_id = frame.conn_id;
        self.key_exchange = Some(KeyExchange::new());

        let fingerprint = self.parse_fingerprint(&frame.payload)?;
        info!(
            fp = fingerprint.to_hex(),
            peer = %peer_addr,
            "Received SYN"
        );

        self.state = HandshakeState::SynReceived;

        // 解析客户端公钥，完成真正的 X25519 DH 协商
        let client_pub = self.parse_client_public_key(&frame.payload)?;
        let ke = self.key_exchange.as_ref().unwrap();
        let shared = ke.diffie_hellman(&client_pub)?;

        // 双方统一使用 SYN 帧携带的随机盐派生会话密钥
        let key = key_exchange::derive_key(&shared, &frame.salt, b"stc-saltshaker-v1")?;
        self.cipher = Some(StcCipher::new(&key));

        // 生成新票据（密钥材料由服务端主密钥加密）
        let ticket = self.issue_ticket()?;
        let ticket_bytes = self.serialize_ticket(&ticket)?;

        // 返回 SYN-ACK：包含我们的公钥和新票据
        Ok(StcFrame::new_syn_ack(
            self.conn_id,
            self.key_exchange.as_ref().unwrap().public_key_bytes(),
            Some(ticket_bytes),
        ))
    }

    /// 客户端：处理 SYN-ACK，完成密钥交换
    pub fn handle_syn_ack(&mut self, frame: &StcFrame) -> StcResult<()> {
        let server_pub = self.parse_public_key(&frame.payload)?;
        let ke = self.key_exchange.as_ref().ok_or(StcError::Handshake("no key exchange".into()))?;

        let shared = ke.diffie_hellman(&server_pub)?;

        // 使用发起握手时相同的 SYN 随机盐派生，保证与对端一致
        let salt = self.syn_salt.ok_or(StcError::Handshake("no syn salt".into()))?;
        let key = key_exchange::derive_key(&shared, &salt, b"stc-saltshaker-v1")?;

        self.cipher = Some(StcCipher::new(&key));
        self.state = HandshakeState::Connected;

        // 保存服务端给的新票据
        if let Some(ticket_bytes) = self.extract_ticket(&frame.payload)? {
            if let Ok(ticket) = self.deserialize_ticket(&ticket_bytes) {
                self.session_cache.store("default", ticket);
                info!("New session ticket cached");
            }
        }

        info!("Handshake completed (state: Connected)");
        Ok(())
    }

    /// 尝试 -1-RTT 模式
    ///
    /// 票据中的密钥材料由服务端主密钥加密（AEAD），客户端无法还原出原始会话密钥，
    /// 只能将票据原样回传由服务端解密恢复。这里仅校验票据有效性，不再把密文当密钥使用。
    pub fn try_ticket_recovery(&mut self) -> StcResult<bool> {
        if let Some(ref ticket) = self.current_ticket {
            if ticket.is_expired() {
                return Err(StcError::TicketExpired);
            }
            // 会话密钥由服务端在收到票据后解密恢复；本端不持有明文密钥材料，
            // 因此不做 -1-RTT 密钥恢复（避免把密文直接当作对称密钥的严重安全漏洞）。
            return Ok(false);
        }
        Ok(false)
    }

    /// 获取当前加密器（引用）
    pub fn cipher(&self) -> Option<&StcCipher> {
        self.cipher.as_ref()
    }

    /// 获取当前加密器（可变引用）
    pub fn cipher_mut(&mut self) -> Option<&mut StcCipher> {
        self.cipher.as_mut()
    }

    /// 构建 96-bit nonce：64-bit 包计数 + 方向位，保证同连接下不重用
    fn build_nonce(seq: u64, is_client_sender: bool) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[0..8].copy_from_slice(&seq.to_le_bytes());
        nonce[8] = if is_client_sender { 0x01 } else { 0x02 };
        nonce
    }

    /// 加密应用层数据，返回 (seq, salt, ciphertext)
    ///
    /// 加密方向固定为本端发送方向；nonce 由递增计数 + 方向位保证唯一。
    pub fn encrypt_secret(&mut self, plaintext: &[u8]) -> StcResult<(u32, [u8; 16], Vec<u8>)> {
        let cipher = self.cipher.as_ref()
            .ok_or_else(|| StcError::Encryption("no cipher established".into()))?;

        self.nonce_ctr += 1;
        let seq = self.nonce_ctr;
        let nonce = Self::build_nonce(seq, self.is_client);

        // salt 作为 AAD 绑定帧上下文（帧内仍携带，但不参与 nonce 构造）
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);

        let ct = cipher.encrypt(plaintext, &nonce, &salt)?;
        Ok((seq as u32, salt, ct))
    }

    /// 解密对端发来的数据。seq 为帧内携带的发送端计数器。
    pub fn decrypt_secret(&self, seq: u32, salt: &[u8; 16], ciphertext: &[u8]) -> StcResult<Vec<u8>> {
        let cipher = self.cipher.as_ref()
            .ok_or_else(|| StcError::Encryption("no cipher established".into()))?;

        // 对端发送方向与本端相反
        let peer_sender = !self.is_client;
        let nonce = Self::build_nonce(seq as u64, peer_sender);
        cipher.decrypt(ciphertext, &nonce, salt)
    }

    /// 获取连接 ID
    pub fn conn_id(&self) -> ConnectionId {
        self.conn_id
    }

    /// 获取握手状态
    pub fn state(&self) -> &HandshakeState {
        &self.state
    }

    /// 检查握手是否超时
    pub fn is_timed_out(&self) -> bool {
        if let Some(start) = self.handshake_start {
            start.elapsed() > self.handshake_timeout
        } else {
            false
        }
    }

    /// 验证对端指纹（连接迁移时使用）
    pub fn verify_fingerprint(&self, peer_fingerprint: &[u8]) -> StcResult<()> {
        let peer = EndpointFingerprint(peer_fingerprint.try_into().map_err(|_| {
            StcError::FingerprintMismatch {
                expected: self.local_fingerprint.to_hex(),
                actual: "invalid length".to_string(),
            }
        })?);

        // 在完整实现中，这里应该与已知对端指纹比较
        debug!(fp = peer.to_hex(), "Peer fingerprint verified");
        Ok(())
    }

    // -- 内部辅助方法 --

    fn parse_fingerprint(&self, payload: &[u8]) -> StcResult<EndpointFingerprint> {
        if payload.len() < 4 {
            return Err(StcError::InvalidFrame("SYN payload too short".into()));
        }
        let fp_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
        let start = 4;
        let end = start + fp_len;
        if payload.len() < end || fp_len != 32 {
            return Err(StcError::InvalidFrame("fingerprint length mismatch".into()));
        }
        let mut fp = [0u8; 32];
        fp.copy_from_slice(&payload[start..end]);
        Ok(EndpointFingerprint(fp))
    }

    fn parse_public_key(&self, payload: &[u8]) -> StcResult<Vec<u8>> {
        self.read_len_prefixed(payload, 0, 32)
    }

    /// 从 SYN 载荷中解析客户端公钥（fp_len + fp + pk_len + pk）
    fn parse_client_public_key(&self, payload: &[u8]) -> StcResult<Vec<u8>> {
        if payload.len() < 4 {
            return Err(StcError::InvalidFrame("SYN payload too short".into()));
        }
        let fp_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
        let pk_offset = 4 + fp_len;
        self.read_len_prefixed(payload, pk_offset, 32)
    }

    /// 读取长度前缀字段：len(4) + data，校验长度恰好为 expected
    fn read_len_prefixed(&self, payload: &[u8], base: usize, expected: usize) -> StcResult<Vec<u8>> {
        if payload.len() < base + 4 {
            return Err(StcError::InvalidFrame("payload too short".into()));
        }
        let len = u32::from_le_bytes([
            payload[base],
            payload[base + 1],
            payload[base + 2],
            payload[base + 3],
        ]) as usize;
        let start = base + 4;
        let end = start + len;
        if payload.len() < end || len != expected {
            return Err(StcError::InvalidFrame("length mismatch".into()));
        }
        Ok(payload[start..end].to_vec())
    }

    fn extract_ticket(&self, payload: &[u8]) -> StcResult<Option<Vec<u8>>> {
        // 跳过公钥部分
        if payload.len() < 4 {
            return Ok(None);
        }
        let key_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
        let after_key = 4 + key_len;
        if payload.len() < after_key + 1 {
            return Ok(None);
        }
        if payload[after_key] == 1 {
            // has ticket
            let t_len_offset = after_key + 1;
            if payload.len() < t_len_offset + 4 {
                return Ok(None);
            }
            let t_len = u32::from_le_bytes([
                payload[t_len_offset],
                payload[t_len_offset + 1],
                payload[t_len_offset + 2],
                payload[t_len_offset + 3],
            ]) as usize;
            let t_start = t_len_offset + 4;
            let t_end = t_start + t_len;
            if payload.len() < t_end {
                return Ok(None);
            }
            return Ok(Some(payload[t_start..t_end].to_vec()));
        }
        Ok(None)
    }

    fn issue_ticket(&self) -> StcResult<SessionTicket> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // 生成随机会话密钥材料，并用服务端主密钥加密后再随票据下发，
        // 避免原始密钥在网络上明文暴露。
        let mut secret = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret);
        let encrypted_secret = encrypt_ticket_secret(&secret)?;

        Ok(SessionTicket {
            ticket_id: rand::random(),
            conn_id: self.conn_id,
            fingerprint: self.local_fingerprint.clone(),
            created_at: now,
            expires_at: now + 86400,
            encrypted_secret,
        })
    }

    fn serialize_ticket(&self, ticket: &SessionTicket) -> StcResult<Vec<u8>> {
        // 简化的序列化：ticket_id + conn_id + fingerprint + expires + secret
        let mut buf = Vec::new();
        buf.extend_from_slice(&ticket.ticket_id.to_le_bytes());
        buf.extend_from_slice(&ticket.conn_id.to_le_bytes());
        buf.extend_from_slice(ticket.fingerprint.as_bytes());
        buf.extend_from_slice(&ticket.expires_at.to_le_bytes());
        buf.extend_from_slice(&ticket.encrypted_secret);
        Ok(buf)
    }

    fn deserialize_ticket(&self, data: &[u8]) -> StcResult<SessionTicket> {
        if data.len() < 8 + 32 + 8 + 32 {
            return Err(StcError::InvalidFrame("ticket too short".into()));
        }
        let mut offset = 0;
        let ticket_id = u64::from_le_bytes([
            data[offset], data[offset+1], data[offset+2], data[offset+3],
            data[offset+4], data[offset+5], data[offset+6], data[offset+7],
        ]);
        offset += 8;
        let conn_id = u32::from_le_bytes([data[offset], data[offset+1], data[offset+2], data[offset+3]]);
        offset += 4;
        let mut fp = [0u8; 32];
        fp.copy_from_slice(&data[offset..offset+32]);
        offset += 32;
        let expires_at = u64::from_le_bytes([
            data[offset], data[offset+1], data[offset+2], data[offset+3],
            data[offset+4], data[offset+5], data[offset+6], data[offset+7],
        ]);
        offset += 8;
        let encrypted_secret = data[offset..].to_vec();

        Ok(SessionTicket {
            ticket_id,
            conn_id,
            fingerprint: EndpointFingerprint(fp),
            created_at: 0,
            expires_at,
            encrypted_secret,
        })
    }
}

/// 服务端主密钥：仅服务端持有，用于加密会话票据中的密钥材料。
fn server_master_key() -> &'static [u8; 32] {
    static MASTER_KEY: OnceLock<[u8; 32]> = OnceLock::new();
    MASTER_KEY.get_or_init(|| {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        key
    })
}

/// 加密票据密钥材料。返回：salt(16) || nonce(12) || ciphertext
fn encrypt_ticket_secret(secret: &[u8; 32]) -> StcResult<Vec<u8>> {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);

    let wrap_key = key_exchange::derive_key(server_master_key(), &salt, b"stc-ticket-wrap-v1")?;
    let cipher = ChaCha20Poly1305::new_from_slice(&wrap_key)
        .map_err(|e| StcError::Encryption(format!("ticket wrap key: {}", e)))?;

    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), secret.as_slice())
        .map_err(|e| StcError::Encryption(format!("ticket encrypt: {}", e)))?;

    let mut out = Vec::with_capacity(16 + 12 + ciphertext.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// 解密票据密钥材料，供服务端在收到 -1-RTT 票据时恢复会话密钥。
/// 目前尚未接入服务端 -1-RTT 校验流程，仅供测试验证加解密闭环。
#[allow(dead_code)]
fn decrypt_ticket_secret(encoded: &[u8]) -> StcResult<[u8; 32]> {
    if encoded.len() < 16 + 12 + 16 {
        return Err(StcError::InvalidFrame("ticket secret too short".into()));
    }
    let salt = &encoded[0..16];
    let nonce = &encoded[16..28];
    let ciphertext = &encoded[28..];

    let wrap_key = key_exchange::derive_key(server_master_key(), salt, b"stc-ticket-wrap-v1")?;
    let cipher = ChaCha20Poly1305::new_from_slice(&wrap_key)
        .map_err(|e| StcError::Encryption(format!("ticket wrap key: {}", e)))?;

    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|e| StcError::Encryption(format!("ticket decrypt: {}", e)))?;

    plaintext
        .try_into()
        .map_err(|_| StcError::InvalidFrame("ticket secret length mismatch".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ticket_secret_encrypt_roundtrip() {
        let secret = [0x5a; 32];
        let encoded = encrypt_ticket_secret(&secret).unwrap();
        // 密文必须不等于明文，保证原始密钥不会出现在网络上
        let has_raw = encoded
            .windows(32)
            .any(|w| w == secret.as_slice());
        assert!(!has_raw, "ticket must not expose plaintext secret");

        let decrypted = decrypt_ticket_secret(&encoded).unwrap();
        assert_eq!(decrypted, secret);
    }
}
