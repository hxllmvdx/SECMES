use crypto_core::{chunker::CHUNK_SIZE, x3dh::*, *};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
const CFG: CipherConfig = CipherConfig {
    cipher: CipherKind::Rc6,
    mode: ModeKind::RandomDelta,
    padding: PaddingKind::Zeros,
};

#[test]
fn three_dh_and_signature_validation() {
    let a = IdentityKeyPair::generate().unwrap();
    let b = IdentityKeyPair::generate().unwrap();
    let spk = b.signed_prekey(12).unwrap();
    let mut bundle = publish_bundle(&b, &spk, None).unwrap();
    let alice = a.public().unwrap();
    let bob = b.public().unwrap();
    let result = initiate(&a, &bundle, &bob).unwrap();
    let secret = respond(&b, &spk, None, &result.header, &alice).unwrap();
    assert_eq!(*secret, *result.shared_secret);
    assert!(initiate(&a, &bundle, &alice).is_err());
    bundle.signature[0] ^= 1;
    assert!(matches!(
        initiate(&a, &bundle, &bob),
        Err(CryptoError::InvalidSignature)
    ));
}
fn pair() -> (Chat, Chat) {
    let a = Device::generate().unwrap();
    let mut b = Device::generate().unwrap();
    let alice = a.public().unwrap();
    let bob = b.public().unwrap();
    let bundle = b.issue_bundle().unwrap();
    let (a, invite) = a.start(b"room", CFG, &bob, &bundle, b"hello\0").unwrap();
    let mut fake = invite.clone();
    fake.first.ciphertext[0] ^= 1;
    assert!(b.accept(b"room", CFG, &alice, &fake).is_err());
    let (chat, pt) = b.accept(b"room", CFG, &alice, &invite).unwrap();
    assert_eq!(pt, b"hello\0");
    assert!(b.accept(b"room", CFG, &alice, &invite).is_err());
    (a, chat)
}
#[test]
fn delayed_out_of_order_replay_and_rollback() {
    let (mut a, mut b) = pair();
    let delayed = a.encrypt(b"old").unwrap();
    let reply = b.encrypt(b"reply").unwrap();
    let mut forged = reply.clone();
    forged.ciphertext[12] ^= 1;
    assert!(a.decrypt(&forged).is_err());
    assert_eq!(a.decrypt(&reply).unwrap(), b"reply");
    let a1 = a.encrypt(b"first").unwrap();
    let a2 = a.encrypt(b"second").unwrap();
    let mut bad = a2.clone();
    bad.header.message_number = ratchet::MAX_SKIP + 1;
    assert_eq!(b.decrypt(&bad), Err(CryptoError::SkipLimit));
    assert_eq!(b.decrypt(&a2).unwrap(), b"second");
    let mut fake = delayed.clone();
    fake.ciphertext[3] ^= 1;
    assert!(b.decrypt(&fake).is_err());
    assert_eq!(b.decrypt(&delayed).unwrap(), b"old");
    assert_eq!(b.decrypt(&a1).unwrap(), b"first");
    assert!(b.decrypt(&a1).is_err());
    assert!(b.decrypt(&a2).is_err());
    let reply = b.encrypt(b"again").unwrap();
    assert_eq!(a.decrypt(&reply).unwrap(), b"again");
}
#[test]
fn files_progress_cancel_truncation_and_authentication() {
    let (mut a, mut b) = pair();
    let noop = |_, _| {};
    for n in [0, CHUNK_SIZE, CHUNK_SIZE + 17] {
        let data = vec![0; n];
        let (enc, header) = a.send_file(n as u64).unwrap();
        let mut tampered = header.clone();
        tampered.length += 1;
        assert!(b.receive_file(&tampered).is_err());
        let dec = b.receive_file(&header).unwrap();
        let count = AtomicU64::new(0);
        let progress = |done, total| {
            assert_eq!(total, n as u64);
            assert!(done >= count.swap(done, Ordering::Relaxed));
        };
        let mut ct = Vec::new();
        enc.encrypt_stream(&data[..], &mut ct, &progress, &NeverCancels)
            .unwrap();
        assert_eq!(count.load(Ordering::Relaxed), n as u64);
        let mut pt = Vec::new();
        let cancel = AtomicBool::new(true);
        assert_eq!(
            dec.decrypt_stream(&ct[..], &mut pt, &noop, &cancel),
            Err(CryptoError::Cancelled)
        );
        ct[0] ^= 1;
        assert!(
            dec.decrypt_stream(&ct[..], &mut pt, &noop, &NeverCancels)
                .is_err()
        );
        assert!(pt.is_empty());
        ct[0] ^= 1;
        assert!(
            dec.decrypt_stream(&ct[..ct.len() - 1], std::io::sink(), &noop, &NeverCancels)
                .is_err()
        );
        dec.decrypt_stream(&ct[..], &mut pt, &noop, &NeverCancels)
            .unwrap();
        assert_eq!(pt, data);
        ct.push(0);
        assert!(
            dec.decrypt_stream(&ct[..], std::io::sink(), &noop, &NeverCancels)
                .is_err()
        );
    }
    let (enc, _) = a.send_file(CHUNK_SIZE as u64 + 1).unwrap();
    let cancel = AtomicBool::new(false);
    let status = enc.encrypt_stream(
        &vec![0; CHUNK_SIZE + 1][..],
        std::io::sink(),
        &|n, _| {
            if n > 0 {
                cancel.store(true, Ordering::Relaxed)
            }
        },
        &cancel,
    );
    assert_eq!(status, Err(CryptoError::Cancelled));
}

#[test]
fn agreement_binds_room_and_suite_before_committing() {
    let a = Device::generate().unwrap();
    let mut b = Device::generate().unwrap();
    let peer = a.public().unwrap();
    let bundle = b.issue_bundle().unwrap();
    let (mut sender, invite) = a
        .start(b"room", CFG, &b.public().unwrap(), &bundle, b"")
        .unwrap();
    assert!(b.accept(b"other", CFG, &peer, &invite).is_err());
    let mut changed = invite.clone();
    changed.config.padding = PaddingKind::Pkcs7;
    assert!(b.accept(b"room", changed.config, &peer, &changed).is_err());
    let (mut receiver, _) = b.accept(b"room", CFG, &peer, &invite).unwrap();
    let (enc, header) = sender.send_file((CHUNK_SIZE * 2) as u64).unwrap();
    let mut dec = receiver.receive_file(&header).unwrap().into_transfer();
    let mut enc = enc.into_transfer();
    let data = vec![7; CHUNK_SIZE];
    let one = enc.transform(&data).unwrap();
    let two = enc.transform(&data).unwrap();
    assert!(dec.transform(&two).is_err());
    assert_eq!(dec.processed(), 0);
    assert_eq!(dec.transform(&one).unwrap(), data);
    assert!(dec.transform(&one).is_err());
    assert_eq!(dec.transform(&two).unwrap(), data);
    assert!(dec.next_input_len().is_none());
    assert!(dec.transform(&two).is_err());
}
