use crypto_core::{CipherKind::*, ModeKind::*, PaddingKind::*, *};
const KEY: [u8; 32] = [43; 32];
const MODES: [ModeKind; 7] = [Ecb, Cbc, Pcbc, Cfb, Ofb, Ctr, RandomDelta];
fn configs() -> impl Iterator<Item = CipherConfig> {
    [Rc6, Serpent].into_iter().flat_map(|cipher| {
        MODES.into_iter().flat_map(move |mode| {
            [Pkcs7, Zeros, Iso10126, AnsiX923]
                .into_iter()
                .map(move |padding| CipherConfig {
                    cipher,
                    mode,
                    padding,
                })
        })
    })
}
fn encrypt(cfg: CipherConfig, iv: &[u8], pt: &[u8], size: usize) -> Vec<u8> {
    let mut enc = Encryptor::new(cfg, &KEY, iv).unwrap();
    let mut ct = Vec::new();
    for piece in pt.chunks(size) {
        enc.update(piece, &mut ct)
    }
    enc.finish(&mut ct).unwrap();
    ct
}
fn decrypt(
    cfg: CipherConfig,
    iv: &[u8],
    ct: &[u8],
    len: usize,
    size: usize,
) -> Result<Vec<u8>, CryptoError> {
    let mut dec = Decryptor::new(cfg, &KEY, iv, len as u64)?;
    let mut pt = Vec::new();
    for piece in ct.chunks(size) {
        dec.update(piece, &mut pt)?
    }
    dec.finish(&mut pt)?;
    Ok(pt)
}
#[test]
fn all_56_suites_and_boundaries() {
    assert_eq!(configs().count(), 56);
    for cfg in configs() {
        let iv = cfg.generate_iv().unwrap();
        for n in [0usize, 1, 15, 16, 17, 31, 32, 33, 65] {
            let mut pt: Vec<_> = (0..n as u8).collect();
            pt[n.saturating_sub(3usize)..].fill(0);
            let ct = encrypt(cfg, &iv, &pt, 5);
            assert_eq!(ct.len(), (n / 16 + 1) * 16);
            assert_eq!(decrypt(cfg, &iv, &ct, n, 7).unwrap(), pt);
            let sealed = aead::seal(cfg, &KEY, b"chat", &pt).unwrap();
            assert_eq!(aead::open(cfg, &KEY, b"chat", &sealed).unwrap(), pt);
        }
    }
}
#[test]
fn parallel_batches_match_sequential_chunks() {
    let pt: Vec<_> = (0..8503).map(|i| (i % 251) as u8).collect();
    for cfg in configs().filter(|c| c.padding == Pkcs7) {
        let iv = cfg.generate_iv().unwrap();
        let ct = encrypt(cfg, &iv, &pt, 8192);
        assert_eq!(ct, encrypt(cfg, &iv, &pt, 13));
        assert_eq!(decrypt(cfg, &iv, &ct, pt.len(), 8192).unwrap(), pt);
        assert_eq!(decrypt(cfg, &iv, &ct, pt.len(), 19).unwrap(), pt);
    }
}
#[test]
fn errors_on_invalid_lengths_or_zero_step() {
    for cfg in configs() {
        assert!(Encryptor::new(cfg, &KEY, &[0; 8]).is_err());
        assert_eq!(
            Encryptor::new(cfg, &KEY, &[0; 16]).is_err(),
            matches!(cfg.mode, Ecb | RandomDelta)
        );
        let iv = cfg.generate_iv().unwrap();
        for n in [0, 15, 17, 32] {
            assert!(decrypt(cfg, &iv, &vec![0; n], 0, 5).is_err());
        }
    }
}
#[test]
fn independent_mode_equations() {
    let c = create_cipher(Rc6, &KEY).unwrap();
    let e = |mut b: Block| {
        c.encrypt_block(&mut b);
        b
    };
    let xor = |a: Block, b: Block| std::array::from_fn(|i| a[i] ^ b[i]);
    let iv = 0xffu128.to_be_bytes();
    let p = [9; 16];
    for mode in MODES {
        let cfg = CipherConfig {
            cipher: Rc6,
            mode,
            padding: Pkcs7,
        };
        let ct = encrypt(cfg, if mode == Ecb { &[] } else { &iv }, &[9; 32], 32);
        let first = e(xor(p, iv));
        let stream = xor(p, e(iv));
        let expected = match mode {
            Ecb => [e(p), e(p)],
            Cbc => [first, e(xor(p, first))],
            Pcbc => [first, e(first)],
            Cfb => [stream, xor(p, e(stream))],
            Ofb => [stream, xor(p, e(e(iv)))],
            Ctr => [stream, xor(p, e(256u128.to_be_bytes()))],
            RandomDelta => [xor(p, e([0; 16])), stream],
        };
        assert_eq!(ct[..32], expected.concat());
    }
}
#[test]
fn header_body_tag_and_context_are_authenticated() {
    let cfg = CipherConfig {
        cipher: Rc6,
        mode: Cbc,
        padding: Zeros,
    };
    let mut msg = aead::seal(cfg, &KEY, b"chat", &[0; 17]).unwrap();
    for i in 0..msg.len() {
        msg[i] ^= 1;
        assert_eq!(
            aead::open(cfg, &KEY, b"chat", &msg),
            Err(CryptoError::AuthenticationFailed)
        );
        msg[i] ^= 1;
    }
    assert!(aead::open(cfg, &KEY, b"other", &msg).is_err());
    assert!(aead::open(CipherConfig { mode: Ofb, ..cfg }, &KEY, b"chat", &msg).is_err());
    for i in 0..msg.len() {
        assert!(aead::open(cfg, &KEY, b"chat", &msg[..i]).is_err())
    }
}
