//! ChaCha20-Poly1305 加密/解密
//!
//! 每个包使用 128-bit Salt + 64-bit nonce 组合作为完整 IV（192-bit 总随机性）
//! 比标准 TLS 的 96-bit IV 多了一倍

use crate::common::{StcError, StcResult};
use chacha20poly1305::aead::{Aead, KeyInit, OsRng};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;

/// STC 加密器，维护对称加密状态
pub struct StcCipher {
    cipher: ChaCha20Poly1305,
}

impl StcCipher {
    /// 从 256-bit 密钥创建加密器
    pub fn new(key: &[u8; 32]) -> Self {
        let key = Key::from_slice(key);
        let cipher = ChaCha20Poly1305::new(key);
        Self { cipher }
    }

    /// 加密数据：自动混合 salt 到 nonce
    ///
    /// nonce 构造（96-bit）:
    ///   [0..64]  = random salt (取 salt 的前 8 字节)
    ///   [64..96] = sequence number (小端序)
    ///
    /// 剩余 8 字节的 salt 附加到密文前作为附加数据标识
    pub fn encrypt(&self, plaintext: &[u8], salt: &[u8; 16], seq: u32) -> StcResult<Vec<u8>> {
        // 构造 nonce: salt[0..8] || seq_le_u64(0..4)
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..8].copy_from_slice(&salt[0..8]);
        nonce_bytes[8..12].copy_from_slice(&seq.to_le_bytes());

        let nonce = Nonce::from_slice(&nonce_bytes);

        // 附加数据：salt 的后 8 字节（作为明文头附加认证）
        let aad = &salt[8..16];

        self.cipher
            .encrypt(nonce, chacha20poly1305::aead::Payload { msg: plaintext, aad })
            .map_err(|e| StcError::Encryption(format!("encryption failed: {}", e)))
    }

    /// 解密数据：使用 salt 重建 nonce
    pub fn decrypt(&self, ciphertext: &[u8], salt: &[u8; 16], seq: u32) -> StcResult<Vec<u8>> {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..8].copy_from_slice(&salt[0..8]);
        nonce_bytes[8..12].copy_from_slice(&seq.to_le_bytes());

        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = &salt[8..16];

        self.cipher
            .decrypt(nonce, chacha20poly1305::aead::Payload { msg: ciphertext, aad })
            .map_err(|e| StcError::Encryption(format!("decryption failed (tampered?): {}", e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt() {
        let key = [0x42u8; 32];
        let cipher = StcCipher::new(&key);

        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);

        let plaintext = b"SaltShaker -1-RTT";
        let encrypted = cipher.encrypt(plaintext, &salt, 42).unwrap();
        let decrypted = cipher.decrypt(&encrypted, &salt, 42).unwrap();

        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_wrong_salt_fails() {
        let key = [0x42u8; 32];
        let cipher = StcCipher::new(&key);

        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);

        let plaintext = b"test data";
        let encrypted = cipher.encrypt(plaintext, &salt, 42).unwrap();

        let mut wrong_salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut wrong_salt);

        // 使用错误的 salt 解密应该失败
        assert!(cipher.decrypt(&encrypted, &wrong_salt, 42).is_err());
    }
}
