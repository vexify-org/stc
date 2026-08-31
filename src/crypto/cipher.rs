//! ChaCha20-Poly1305 加密/解密
//!
//! 加密/解密统一使用调用方提供的 96-bit nonce + AAD。
//! nonce 由握手层用「每连接单调递增计数器 + 方向位」构造，
//! 保证了同一条连接下密文 nonce 不会复用（避免随机化 nonce 的碰撞风险）。

use crate::common::{StcError, StcResult};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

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

    /// 加密数据
    ///
    /// `nonce` 必须对同一密钥唯一（由上层保证）；`aad` 用于额外认证（如绑定帧上下文）。
    pub fn encrypt(&self, plaintext: &[u8], nonce: &[u8; 12], aad: &[u8]) -> StcResult<Vec<u8>> {
        self.cipher
            .encrypt(Nonce::from_slice(nonce), Payload { msg: plaintext, aad })
            .map_err(|e| StcError::Encryption(format!("encryption failed: {}", e)))
    }

    /// 解密数据，认证失败时返回错误
    pub fn decrypt(&self, ciphertext: &[u8], nonce: &[u8; 12], aad: &[u8]) -> StcResult<Vec<u8>> {
        self.cipher
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad })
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

        let nonce = [7u8; 12];
        let aad = b"aad-context";

        let plaintext = b"SaltShaker -1-RTT";
        let encrypted = cipher.encrypt(plaintext, &nonce, aad).unwrap();
        let decrypted = cipher.decrypt(&encrypted, &nonce, aad).unwrap();

        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_wrong_nonce_fails() {
        let key = [0x42u8; 32];
        let cipher = StcCipher::new(&key);

        let nonce = [7u8; 12];
        let aad = b"aad";

        let plaintext = b"test data";
        let encrypted = cipher.encrypt(plaintext, &nonce, aad).unwrap();

        // 使用错误的 nonce 解密应该失败
        let wrong_nonce = [8u8; 12];
        assert!(cipher.decrypt(&encrypted, &wrong_nonce, aad).is_err());
    }

    #[test]
    fn test_tampered_plaintext_rejected() {
        let key = [0x42u8; 32];
        let cipher = StcCipher::new(&key);

        let nonce = [1u8; 12];
        let aad = b"aad";

        let mut encrypted = cipher.encrypt(b"integrity", &nonce, aad).unwrap();
        encrypted[0] ^= 0xff; // 篡改密文
        assert!(cipher.decrypt(&encrypted, &nonce, aad).is_err());
    }
}