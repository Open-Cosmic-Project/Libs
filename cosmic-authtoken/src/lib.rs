//! cosmic-authtoken: token de aprobación entre `cauthd` y `cprivd`.
//!
//! `cauthd` autentica al usuario (PIN o biometría) y emite un token firmado
//! con Ed25519. `cprivd` solo necesita la clave PÚBLICA para verificarlo, así
//! que no maneja ningún secreto de autenticación.
//!
//! Propiedades que el token garantiza (y que los tests ejercitan):
//! - atado a UNA solicitud concreta (hash de uid, perfil, ejecutable y
//!   argumentos): una aprobación no sirve para otro comando;
//! - de un solo uso (el `Verifier` recuerda los nonces hasta que caducan);
//! - caducidad corta (`MAX_TTL_SECS`);
//! - formato binario de tamaño fijo, sin parser flexible: cualquier byte
//!   alterado invalida la firma, y longitudes distintas se rechazan.
//!
//! Límite conocido: si `cprivd` se reinicia, la memoria anti-replay se
//! pierde; un token solo se podría reutilizar dentro de su TTL (≤ 120 s).

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;

pub const MAGIC: &[u8; 4] = b"CAT1";
pub const CLAIMS_LEN: usize = 4 + 4 + 1 + 32 + 8 + 8 + 16;
pub const SIG_LEN: usize = 64;
pub const TOKEN_LEN: usize = CLAIMS_LEN + SIG_LEN;
/// Vida máxima admitida de un token, en segundos.
pub const MAX_TTL_SECS: u64 = 120;
/// Desfase de reloj tolerado entre emisor y verificador.
pub const CLOCK_SKEW_SECS: u64 = 5;
/// Máximo de nonces recordados; si se llena, se deniega (falla cerrada).
pub const MAX_SEEN: usize = 4096;

const DOMAIN: &[u8] = b"cosmic-authtoken-v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Method {
    Pin = 1,
    Biometric = 2,
}

impl Method {
    fn from_u8(b: u8) -> Option<Method> {
        match b {
            1 => Some(Method::Pin),
            2 => Some(Method::Biometric),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    pub uid: u32,
    pub method: Method,
    pub request_hash: [u8; 32],
    pub issued: u64,
    pub expires: u64,
    pub nonce: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Malformed,
    BadSignature,
    Expired,
    NotYetValid,
    BadTtl,
    WrongRequest,
    Replayed,
    CacheFull,
    BadKey,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Malformed => "token mal formado",
            Error::BadSignature => "firma inválida",
            Error::Expired => "token caducado",
            Error::NotYetValid => "token emitido en el futuro",
            Error::BadTtl => "vida del token fuera de rango",
            Error::WrongRequest => "el token no corresponde a esta solicitud",
            Error::Replayed => "token ya usado",
            Error::CacheFull => "memoria anti-replay llena",
            Error::BadKey => "clave pública inválida",
        })
    }
}
impl std::error::Error for Error {}

/// Hash canónico de una solicitud. Cada campo lleva su longitud delante, así
/// `["a b"]` y `["a", "b"]`, o `("ab", "c")` y `("a", "bc")`, dan hashes
/// distintos.
pub fn request_hash(uid: u32, profile: &str, exe: &str, args: &[&str]) -> [u8; 32] {
    fn field(h: &mut Sha256, b: &[u8]) {
        h.update((b.len() as u64).to_be_bytes());
        h.update(b);
    }
    let mut h = Sha256::new();
    h.update(b"cosmic-authreq-v1\0");
    h.update(uid.to_be_bytes());
    field(&mut h, profile.as_bytes());
    field(&mut h, exe.as_bytes());
    h.update((args.len() as u64).to_be_bytes());
    for a in args {
        field(&mut h, a.as_bytes());
    }
    h.finalize().into()
}

fn encode_claims(c: &Claims) -> [u8; CLAIMS_LEN] {
    let mut b = [0u8; CLAIMS_LEN];
    let mut o = 0;
    b[o..o + 4].copy_from_slice(MAGIC);
    o += 4;
    b[o..o + 4].copy_from_slice(&c.uid.to_be_bytes());
    o += 4;
    b[o] = c.method as u8;
    o += 1;
    b[o..o + 32].copy_from_slice(&c.request_hash);
    o += 32;
    b[o..o + 8].copy_from_slice(&c.issued.to_be_bytes());
    o += 8;
    b[o..o + 8].copy_from_slice(&c.expires.to_be_bytes());
    o += 8;
    b[o..o + 16].copy_from_slice(&c.nonce);
    b
}

fn decode_claims(b: &[u8]) -> Result<Claims, Error> {
    if b.len() != CLAIMS_LEN || &b[0..4] != MAGIC {
        return Err(Error::Malformed);
    }
    let u32_at = |o: usize| u32::from_be_bytes(b[o..o + 4].try_into().unwrap());
    let u64_at = |o: usize| u64::from_be_bytes(b[o..o + 8].try_into().unwrap());
    Ok(Claims {
        uid: u32_at(4),
        method: Method::from_u8(b[8]).ok_or(Error::Malformed)?,
        request_hash: b[9..41].try_into().unwrap(),
        issued: u64_at(41),
        expires: u64_at(49),
        nonce: b[57..73].try_into().unwrap(),
    })
}

fn signed_message(claims: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + claims.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(claims);
    m
}

/// Lado de `cauthd`: tiene la clave privada.
pub struct Signer {
    key: SigningKey,
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signer(..)") // nunca imprimir la clave
    }
}

impl Signer {
    pub fn generate() -> Self {
        Signer { key: SigningKey::generate(&mut OsRng) }
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Signer { key: SigningKey::from_bytes(seed) }
    }

    pub fn seed(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    pub fn public(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Firma unas claims tal cual (sin validar el TTL). Existe para poder
    /// probar al verificador con tokens que `issue` nunca emitiría.
    pub fn sign_claims(&self, c: &Claims) -> Vec<u8> {
        let claims = encode_claims(c);
        let sig = self.key.sign(&signed_message(&claims));
        let mut out = Vec::with_capacity(TOKEN_LEN);
        out.extend_from_slice(&claims);
        out.extend_from_slice(&sig.to_bytes());
        out
    }

    /// Emite un token válido `ttl` segundos desde `now`, con nonce aleatorio.
    pub fn issue(
        &self,
        uid: u32,
        method: Method,
        request_hash: [u8; 32],
        now: u64,
        ttl: u64,
    ) -> Result<Vec<u8>, Error> {
        if ttl == 0 || ttl > MAX_TTL_SECS {
            return Err(Error::BadTtl);
        }
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        Ok(self.sign_claims(&Claims {
            uid,
            method,
            request_hash,
            issued: now,
            expires: now.saturating_add(ttl),
            nonce,
        }))
    }
}

/// Lado de `cprivd`: solo la clave pública.
pub struct Verifier {
    key: VerifyingKey,
    seen: HashMap<[u8; 16], u64>,
    max_seen: usize,
}

impl Verifier {
    pub fn new(public: &[u8; 32]) -> Result<Self, Error> {
        Self::with_max_seen(public, MAX_SEEN)
    }

    /// Como `new`, con otro tope de nonces recordados (útil en pruebas).
    pub fn with_max_seen(public: &[u8; 32], max_seen: usize) -> Result<Self, Error> {
        let key = VerifyingKey::from_bytes(public).map_err(|_| Error::BadKey)?;
        Ok(Verifier { key, seen: HashMap::new(), max_seen })
    }

    /// Verifica y CONSUME el token. `expected` es el hash de la solicitud que
    /// `cprivd` va a ejecutar (calculado por él, nunca leído del token).
    pub fn verify(&mut self, token: &[u8], expected: &[u8; 32], now: u64) -> Result<Claims, Error> {
        if token.len() != TOKEN_LEN {
            return Err(Error::Malformed);
        }
        let (claims_b, sig_b) = token.split_at(CLAIMS_LEN);
        let sig = Signature::from_slice(sig_b).map_err(|_| Error::Malformed)?;
        self.key
            .verify_strict(&signed_message(claims_b), &sig)
            .map_err(|_| Error::BadSignature)?;
        let c = decode_claims(claims_b)?;

        if c.expires <= c.issued || c.expires - c.issued > MAX_TTL_SECS {
            return Err(Error::BadTtl);
        }
        if now >= c.expires {
            return Err(Error::Expired);
        }
        if c.issued > now.saturating_add(CLOCK_SKEW_SECS) {
            return Err(Error::NotYetValid);
        }
        if &c.request_hash != expected {
            return Err(Error::WrongRequest);
        }

        self.seen.retain(|_, exp| *exp > now);
        if self.seen.contains_key(&c.nonce) {
            return Err(Error::Replayed);
        }
        if self.seen.len() >= self.max_seen {
            return Err(Error::CacheFull);
        }
        self.seen.insert(c.nonce, c.expires);
        Ok(c)
    }
}
