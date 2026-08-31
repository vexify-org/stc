//! X25519 密钥交换模块

use crate::common::StcError;
use crate::common::StcResult;
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};

// 帮助宏：从切片创建固定大小数组引用
macro_rules! array_ref {
    ($arr:expr, $len:expr) => {
        <&[u8; $len]>::try_from($arr).map_err(|_| StcError::Encryption("slice length mismatch".into()))
    };
}

/// 密钥交换处理器
pub struct KeyExchange {
    secret: StaticSecret,
    public: PublicKey,
}

impl KeyExchange {
    /// 生成新的密钥对
    pub fn new() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// 获取公钥字节
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public.as_bytes().to_vec()
    }

    /// 执行 DH 计算：返回共享密钥
    pub fn diffie_hellman(&self, peer_public: &[u8]) -> StcResult<[u8; 32]> {
        let peer_pub = PublicKey::from(*array_ref!(peer_public, 32)?);
        let shared = self.secret.diffie_hellman(&peer_pub);
        Ok(*shared.as_bytes())
    }
}

/// 从种子恢复密钥对
impl KeyExchange {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let secret = StaticSecret::from(*seed);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn secret_bytes(&self) -> [u8; 32] {
        *self.secret.as_bytes()
    }
}

/// 使用 HKDF 派生对称加密密钥
pub fn derive_key(shared_secret: &[u8; 32], salt: &[u8], context: &[u8]) -> StcResult<[u8; 32]> {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut key = [0u8; 32];
    hk.expand(context, &mut key)
        .map_err(|e| StcError::Encryption(format!("HKDF expand failed: {}", e)))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_exchange() {
        let alice = KeyExchange::new();
        let bob = KeyExchange::new();

        let alice_shared = alice.diffie_hellman(bob.public_key_bytes().as_slice()).unwrap();
        let bob_shared = bob.diffie_hellman(alice.public_key_bytes().as_slice()).unwrap();

        assert_eq!(alice_shared, bob_shared, "DH shared secret must match");
    }
}
