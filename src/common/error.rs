//! STC 错误类型定义

use thiserror::Error;

#[derive(Error, Debug)]
pub enum StcError {
    #[error("UDP socket error: {0}")]
    UdpSocket(String),

    #[error("Encryption error: {0}")]
    Encryption(String),

    #[error("Handshake failed: {0}")]
    Handshake(String),

    #[error("Ticket expired or invalid")]
    TicketExpired,

    #[error("Fingerprint mismatch: expected {expected}, got {actual}")]
    FingerprintMismatch { expected: String, actual: String },

    #[error("Stream not found: {0}")]
    StreamNotFound(u32),

    #[error("Connection closed")]
    ConnectionClosed,

    #[error("Timeout")]
    Timeout,

    #[error("Frame too large: {0} bytes")]
    FrameTooLarge(usize),

    #[error("Invalid frame: {0}")]
    InvalidFrame(String),

    #[error("Io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type StcResult<T> = Result<T, StcError>;
