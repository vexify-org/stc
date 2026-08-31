//! STC 帧格式定义
//!
//! 帧头结构（16 字节）:
//! ┌──────────┬──────────┬──────────┬──────────┬──────────┬──────────┐
//! │ Magic(2B)│ Version(1B)│ Flags(1B)│ ConnID(4B)│ StreamID(4B)│ Seq(4B) │
//! ├──────────┴──────────┴──────────┴──────────┴──────────┴──────────┤
//! │ Payload Length(2B) │ Salt(16B) │              Payload (...)      │
//! └────────────────────┴──────────┴──────────────────────────────────┘
//!
//! Magic: 0x5354 ("ST") - SaltShaker
//! Version: 0x01
//! Flags:
//!   bit 0: ACK
//!   bit 1: SYN (握手请求)
//!   bit 2: SYN-ACK (握手响应)
//!   bit 3: DATA
//!   bit 4: TICKET (会话票据)
//!   bit 5: CLOSE
//!   bit 6: MIGRATE (连接迁移)
//!   bit 7: FIN (流结束)

use crate::common::types::ConnectionId;
use crate::common::{StcError, StcResult};
use bytes::{Buf, BufMut, BytesMut};
use std::net::SocketAddr;

pub const STC_MAGIC: u16 = 0x5354; // "ST"
pub const STC_VERSION: u8 = 0x01;
pub const SALT_LEN: usize = 16; // 128-bit salt
pub const MAX_FRAME_SIZE: usize = 1400; // UDP 友好的 MTU
pub const MAX_PAYLOAD_SIZE: usize = MAX_FRAME_SIZE - 16 - 2 - SALT_LEN; // 头部+长度+salt

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct FrameFlags: u8 {
        const ACK     = 0b0000_0001;
        const SYN     = 0b0000_0010;
        const SYN_ACK = 0b0000_0100;
        const DATA    = 0b0000_1000;
        const TICKET  = 0b0001_0000;
        const CLOSE   = 0b0010_0000;
        const MIGRATE = 0b0100_0000;
        const FIN     = 0b1000_0000;
    }
}

#[derive(Clone, Debug)]
pub struct StcFrame {
    pub flags: FrameFlags,
    pub conn_id: ConnectionId,
    pub stream_id: u32,
    pub seq: u32,
    pub salt: [u8; SALT_LEN],
    pub payload: Vec<u8>,
}

impl StcFrame {
    /// 创建一个新的 DATA 帧
    pub fn new_data(conn_id: ConnectionId, stream_id: u32, seq: u32, payload: Vec<u8>) -> Self {
        Self {
            flags: FrameFlags::DATA,
            conn_id,
            stream_id,
            seq,
            salt: rand::random(),
            payload,
        }
    }

    /// 创建 DATA 帧（携带显式 salt，供已加密 payload 使用）
    pub fn new_data_with(
        conn_id: ConnectionId,
        stream_id: u32,
        seq: u32,
        salt: [u8; SALT_LEN],
        payload: Vec<u8>,
    ) -> Self {
        Self {
            flags: FrameFlags::DATA,
            conn_id,
            stream_id,
            seq,
            salt,
            payload,
        }
    }

    /// 创建 SYN 帧（握手第一步，携带 -1-RTT 票据）
    /// payload: fp_len(4) + fingerprint + pk_len(4) + client_public_key + has_ticket(1) [+ len(4) + ticket]
    pub fn new_syn(
        conn_id: ConnectionId,
        fingerprint: Vec<u8>,
        public_key: Vec<u8>,
        ticket: Option<Vec<u8>>,
    ) -> Self {
        let mut payload = Vec::new();
        payload.extend_from_slice(&(fingerprint.len() as u32).to_le_bytes());
        payload.extend_from_slice(&fingerprint);
        payload.extend_from_slice(&(public_key.len() as u32).to_le_bytes());
        payload.extend_from_slice(&public_key);
        if let Some(t) = ticket {
            payload.push(1); // has ticket flag
            payload.extend_from_slice(&(t.len() as u32).to_le_bytes());
            payload.extend_from_slice(&t);
        } else {
            payload.push(0); // no ticket
        }
        Self {
            flags: FrameFlags::SYN,
            conn_id,
            stream_id: 0,
            seq: 0,
            salt: rand::random(),
            payload,
        }
    }

    /// 创建 SYN-ACK 帧
    pub fn new_syn_ack(conn_id: ConnectionId, public_key: Vec<u8>, new_ticket: Option<Vec<u8>>) -> Self {
        let mut payload = Vec::new();
        payload.extend_from_slice(&(public_key.len() as u32).to_le_bytes());
        payload.extend_from_slice(&public_key);
        if let Some(t) = new_ticket {
            payload.push(1);
            payload.extend_from_slice(&(t.len() as u32).to_le_bytes());
            payload.extend_from_slice(&t);
        } else {
            payload.push(0);
        }
        Self {
            flags: FrameFlags::SYN_ACK,
            conn_id,
            stream_id: 0,
            seq: 0,
            salt: rand::random(),
            payload,
        }
    }

    /// 创建 ACK 帧
    pub fn new_ack(conn_id: ConnectionId, stream_id: u32, ack_seq: u32) -> Self {
        Self {
            flags: FrameFlags::ACK,
            conn_id,
            stream_id,
            seq: ack_seq,
            salt: rand::random(),
            payload: Vec::new(),
        }
    }

    /// 创建 CLOSE 帧
    pub fn new_close(conn_id: ConnectionId) -> Self {
        Self {
            flags: FrameFlags::CLOSE,
            conn_id,
            stream_id: 0,
            seq: 0,
            salt: rand::random(),
            payload: Vec::new(),
        }
    }

    /// 创建 FIN 帧（流结束）
    pub fn new_fin(conn_id: ConnectionId, stream_id: u32, seq: u32) -> Self {
        Self {
            flags: FrameFlags::FIN,
            conn_id,
            stream_id,
            seq,
            salt: rand::random(),
            payload: Vec::new(),
        }
    }

    /// 序列化帧（不加密，加密由 L1 层负责）
    pub fn encode(&self, buf: &mut BytesMut) -> StcResult<usize> {
        buf.clear();
        buf.put_u16_le(STC_MAGIC);
        buf.put_u8(STC_VERSION);
        buf.put_u8(self.flags.bits());
        buf.put_u32_le(self.conn_id);
        buf.put_u32_le(self.stream_id);
        buf.put_u32_le(self.seq);
        buf.put_u16_le(self.payload.len() as u16);
        buf.extend_from_slice(&self.salt);
        buf.extend_from_slice(&self.payload);

        let len = buf.len();
        if len > MAX_FRAME_SIZE {
            return Err(StcError::FrameTooLarge(len));
        }
        Ok(len)
    }

    /// 从字节反序列化帧（不解密，解密由 L1 层负责）
    pub fn decode(buf: &[u8]) -> StcResult<Self> {
        if buf.len() < 16 + SALT_LEN {
            return Err(StcError::InvalidFrame("frame too short".into()));
        }

        let mut offset = 0;
        let magic = u16::from_le_bytes([buf[offset], buf[offset + 1]]);
        offset += 2;
        if magic != STC_MAGIC {
            return Err(StcError::InvalidFrame(format!("bad magic: 0x{:04x}", magic)));
        }

        let version = buf[offset];
        offset += 1;
        if version != STC_VERSION {
            return Err(StcError::InvalidFrame(format!("unsupported version: {}", version)));
        }

        let flags = FrameFlags::from_bits_truncate(buf[offset]);
        offset += 1;
        let conn_id = u32::from_le_bytes([buf[offset], buf[offset+1], buf[offset+2], buf[offset+3]]);
        offset += 4;
        let stream_id = u32::from_le_bytes([buf[offset], buf[offset+1], buf[offset+2], buf[offset+3]]);
        offset += 4;
        let seq = u32::from_le_bytes([buf[offset], buf[offset+1], buf[offset+2], buf[offset+3]]);
        offset += 4;
        let payload_len = u16::from_le_bytes([buf[offset], buf[offset + 1]]) as usize;
        offset += 2;

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&buf[offset..offset + SALT_LEN]);
        offset += SALT_LEN;

        if buf.len() < offset + payload_len {
            return Err(StcError::InvalidFrame("payload truncated".into()));
        }

        let payload = buf[offset..offset + payload_len].to_vec();

        Ok(Self {
            flags,
            conn_id,
            stream_id,
            seq,
            salt,
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_frame_roundtrip() {
        let frame = StcFrame::new_data(12345, 1, 42, b"hello world".to_vec());
        let mut buf = BytesMut::with_capacity(MAX_FRAME_SIZE);
        frame.encode(&mut buf).unwrap();
        let decoded = StcFrame::decode(&buf).unwrap();
        assert_eq!(decoded.conn_id, 12345);
        assert_eq!(decoded.stream_id, 1);
        assert_eq!(decoded.seq, 42);
        assert_eq!(decoded.payload, b"hello world");
        assert_eq!(decoded.flags, FrameFlags::DATA);
    }
}
