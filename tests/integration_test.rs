//! 集成测试

#[cfg(test)]
mod test {
    use stc_saltshaker::common::frame::{FrameFlags, StcFrame, MAX_FRAME_SIZE};
    use stc_saltshaker::crypto::cipher::StcCipher;
    use stc_saltshaker::crypto::key_exchange::KeyExchange;

    #[test]
    fn test_frame_encode_decode() {
        let frame = StcFrame::new_data(12345, 1, 42, b"hello saltshaker".to_vec());
        let mut buf = bytes::BytesMut::with_capacity(MAX_FRAME_SIZE);
        frame.encode(&mut buf).unwrap();

        let decoded = StcFrame::decode(&buf).unwrap();
        assert_eq!(decoded.conn_id, 12345);
        assert_eq!(decoded.stream_id, 1);
        assert_eq!(decoded.seq, 42);
        assert_eq!(decoded.payload, b"hello saltshaker");
        assert!(decoded.flags.contains(FrameFlags::DATA));
    }

    #[test]
    fn test_syn_frame() {
        let frame = StcFrame::new_syn(999, vec![0u8; 32], None);
        assert!(frame.flags.contains(FrameFlags::SYN));
        assert_eq!(frame.conn_id, 999);
    }

    #[test]
    fn test_key_exchange_dh() {
        let alice = KeyExchange::new();
        let bob = KeyExchange::new();

        let alice_shared = alice.diffie_hellman(&bob.public_key_bytes()).unwrap();
        let bob_shared = bob.diffie_hellman(&alice.public_key_bytes()).unwrap();
        assert_eq!(alice_shared, bob_shared);
    }

    #[test]
    fn test_encryption_roundtrip() {
        let key = [0xABu8; 32];
        let cipher = StcCipher::new(&key);

        let mut salt = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);

        let plaintext = b"Secret STC message";
        let encrypted = cipher.encrypt(plaintext, &salt, 100).unwrap();
        let decrypted = cipher.decrypt(&encrypted, &salt, 100).unwrap();

        assert_eq!(plaintext.to_vec(), decrypted);
    }

    #[test]
    fn test_stream_mux() {
        let mux = stc_saltshaker::l2::mux::StreamMux::new(1, 100);
        let s1 = mux.open_stream().unwrap();
        let s2 = mux.open_stream().unwrap();
        assert_ne!(s1.id, s2.id);
        assert_eq!(mux.active_count(), 2);
        mux.close_stream(s1.id);
        assert_eq!(mux.active_count(), 1);
    }

    #[test]
    fn test_congestion_controller() {
        let mut cc = stc_saltshaker::l0::congestion::CongestionController::new(1400);
        assert!(cc.can_send());

        cc.on_send(1400);
        cc.on_ack(1400);
        assert!(cc.can_send());
    }
}
