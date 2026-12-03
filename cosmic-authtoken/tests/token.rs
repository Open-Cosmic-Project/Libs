use cosmic_authtoken::*;

const NOW: u64 = 1_000_000;

fn setup() -> (Signer, Verifier, [u8; 32]) {
    let s = Signer::from_seed(&[7u8; 32]);
    let v = Verifier::new(&s.public()).unwrap();
    (s, v, request_hash(1000, "admin", "/usr/bin/ls", &["-l"]))
}

fn claims(req: [u8; 32], issued: u64, expires: u64, nonce: u8) -> Claims {
    Claims { uid: 1000, method: Method::Pin, request_hash: req, issued, expires, nonce: [nonce; 16] }
}

#[test]
fn roundtrip() {
    let (s, mut v, req) = setup();
    let t = s.issue(1000, Method::Biometric, req, NOW, 30).unwrap();
    assert_eq!(t.len(), TOKEN_LEN);
    let c = v.verify(&t, &req, NOW + 1).unwrap();
    assert_eq!(c.uid, 1000);
    assert_eq!(c.method, Method::Biometric);
    assert_eq!(c.issued, NOW);
    assert_eq!(c.expires, NOW + 30);
}

#[test]
fn every_bit_flip_is_rejected() {
    let (s, v0, req) = setup();
    let t = s.issue(1000, Method::Pin, req, NOW, 30).unwrap();
    drop(v0);
    for byte in 0..t.len() {
        for bit in 0..8 {
            let mut bad = t.clone();
            bad[byte] ^= 1 << bit;
            let mut v = Verifier::new(&s.public()).unwrap();
            assert!(v.verify(&bad, &req, NOW + 1).is_err(), "byte {byte} bit {bit} aceptado");
        }
    }
}

#[test]
fn rejects_wrong_lengths_and_junk() {
    let (s, mut v, req) = setup();
    let t = s.issue(1000, Method::Pin, req, NOW, 30).unwrap();
    assert_eq!(v.verify(&[], &req, NOW), Err(Error::Malformed));
    assert_eq!(v.verify(&t[..TOKEN_LEN - 1], &req, NOW), Err(Error::Malformed));
    let mut longer = t.clone();
    longer.push(0);
    assert_eq!(v.verify(&longer, &req, NOW), Err(Error::Malformed));
    assert_eq!(v.verify(&[0u8; TOKEN_LEN], &req, NOW), Err(Error::BadSignature));
}

#[test]
fn rejects_token_from_another_key() {
    let (_, mut v, req) = setup();
    let other = Signer::from_seed(&[9u8; 32]);
    let t = other.issue(1000, Method::Pin, req, NOW, 30).unwrap();
    assert_eq!(v.verify(&t, &req, NOW + 1), Err(Error::BadSignature));
}

#[test]
fn rejects_other_request() {
    let (s, mut v, req) = setup();
    let t = s.issue(1000, Method::Pin, req, NOW, 30).unwrap();
    let other = request_hash(1000, "admin", "/usr/bin/rm", &["-rf", "/"]);
    assert_eq!(v.verify(&t, &other, NOW + 1), Err(Error::WrongRequest));
    // un intento con la solicitud equivocada no quema el token legítimo
    assert!(v.verify(&t, &req, NOW + 2).is_ok());
}

#[test]
fn expiry_is_exact() {
    let (s, req) = (Signer::from_seed(&[7u8; 32]), request_hash(1000, "admin", "/x", &[]));
    let t = s.issue(1000, Method::Pin, req, NOW, 30).unwrap();
    let mut v = Verifier::new(&s.public()).unwrap();
    assert!(v.verify(&t, &req, NOW + 29).is_ok());
    let t = s.issue(1000, Method::Pin, req, NOW, 30).unwrap();
    assert_eq!(v.verify(&t, &req, NOW + 30), Err(Error::Expired));
    assert_eq!(v.verify(&t, &req, NOW + 31), Err(Error::Expired));
}

#[test]
fn rejects_future_tokens_but_tolerates_small_skew() {
    let (s, mut v, req) = setup();
    let ok = s.issue(1000, Method::Pin, req, NOW + CLOCK_SKEW_SECS, 30).unwrap();
    assert!(v.verify(&ok, &req, NOW).is_ok());
    let future = s.issue(1000, Method::Pin, req, NOW + CLOCK_SKEW_SECS + 1, 30).unwrap();
    assert_eq!(v.verify(&future, &req, NOW), Err(Error::NotYetValid));
}

#[test]
fn ttl_limits() {
    let (s, mut v, req) = setup();
    assert_eq!(s.issue(1000, Method::Pin, req, NOW, 0), Err(Error::BadTtl));
    assert_eq!(s.issue(1000, Method::Pin, req, NOW, MAX_TTL_SECS + 1), Err(Error::BadTtl));
    assert!(s.issue(1000, Method::Pin, req, NOW, MAX_TTL_SECS).is_ok());
    // un emisor comprometido o con bug que firme un TTL enorme: el verificador lo rechaza
    let long = s.sign_claims(&claims(req, NOW, NOW + MAX_TTL_SECS + 1, 1));
    assert_eq!(v.verify(&long, &req, NOW + 1), Err(Error::BadTtl));
    let inverted = s.sign_claims(&claims(req, NOW + 10, NOW + 5, 2));
    assert_eq!(v.verify(&inverted, &req, NOW + 6), Err(Error::BadTtl));
    let zero = s.sign_claims(&claims(req, NOW, NOW, 3));
    assert_eq!(v.verify(&zero, &req, NOW), Err(Error::BadTtl));
}

#[test]
fn single_use() {
    let (s, mut v, req) = setup();
    let t = s.issue(1000, Method::Pin, req, NOW, 30).unwrap();
    assert!(v.verify(&t, &req, NOW + 1).is_ok());
    assert_eq!(v.verify(&t, &req, NOW + 2), Err(Error::Replayed));
    // otro token (nonce distinto) para la misma solicitud sí vale
    let t2 = s.issue(1000, Method::Pin, req, NOW, 30).unwrap();
    assert!(v.verify(&t2, &req, NOW + 3).is_ok());
}

#[test]
fn replay_cache_fails_closed_and_recovers() {
    let (s, _, req) = setup();
    let mut v = Verifier::with_max_seen(&s.public(), 64).unwrap();
    for i in 0..64 {
        let mut n = [0u8; 16];
        n[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let t = s.sign_claims(&Claims { nonce: n, ..claims(req, NOW, NOW + 30, 0) });
        v.verify(&t, &req, NOW + 1).unwrap();
    }
    let extra = s.issue(1000, Method::Pin, req, NOW, 30).unwrap();
    assert_eq!(v.verify(&extra, &req, NOW + 2), Err(Error::CacheFull));
    // pasado el TTL se limpia y vuelve a haber sitio
    let later = s.issue(1000, Method::Pin, req, NOW + 100, 30).unwrap();
    assert!(v.verify(&later, &req, NOW + 101).is_ok());
}

#[test]
fn request_hash_is_unambiguous() {
    let h = |p: &str, e: &str, a: &[&str]| request_hash(1, p, e, a);
    assert_ne!(h("admin", "/x", &["a b"]), h("admin", "/x", &["a", "b"]));
    assert_ne!(h("admin", "/x", &["ab", "c"]), h("admin", "/x", &["a", "bc"]));
    assert_ne!(h("admin", "/x", &[]), h("admin", "/x", &[""]));
    assert_ne!(h("ad", "min/x", &[]), h("admin", "/x", &[]));
    assert_ne!(h("admin", "/x", &["a"]), h("sps", "/x", &["a"]));
    assert_ne!(request_hash(1, "admin", "/x", &[]), request_hash(2, "admin", "/x", &[]));
    assert_eq!(h("admin", "/x", &["a"]), h("admin", "/x", &["a"]));
}

#[test]
fn bad_public_key_and_debug_does_not_leak() {
    // aproximadamente la mitad de las coordenadas y no corresponden a ningún
    // punto de la curva: buscamos una de forma determinista
    let bad = (0..=255u8)
        .map(|b| {
            let mut k = [0u8; 32];
            k[0] = b;
            k
        })
        .find(|k| Verifier::new(k).is_err())
        .expect("debe existir una clave inválida entre las 256 candidatas");
    assert!(matches!(Verifier::new(&bad), Err(Error::BadKey)));
    let s = Signer::from_seed(&[7u8; 32]);
    let dbg = format!("{s:?}");
    assert!(!dbg.contains("07"), "{dbg}");
    assert_eq!(dbg, "Signer(..)");
}
