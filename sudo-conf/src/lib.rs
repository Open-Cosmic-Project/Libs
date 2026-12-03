//! sudo-conf: lectura y validación de `/etc/sudo.d/sudo.conf` (formato v1).
//!
//! Este crate NO ejecuta nada privilegiado: solo decide. El broker (`cprivd`)
//! lo usa para saber qué perfil de confinamiento aplicar y qué método de
//! autenticación exigir. La política es declarativa a propósito (sin Lua).
//!
//! Invariantes que el validador impone (una config que los rompa no carga):
//! - el PIN siempre es la base de la autenticación y va al final de `methods`;
//! - todo perfil debe quitar un mínimo de capabilities (`MANDATORY_DROPS`),
//!   para que un error de edición no devuelva "root total" sin querer;
//! - ninguna regla puede quedar inalcanzable tras otra (evita reglas muertas);
//! - rutas absolutas y normalizadas, sin `..`; el comodín `*` solo como
//!   componente completo y solo en `hide`;
//! - campos desconocidos = error (un typo no puede desactivar una restricción).

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Error de lectura o validación (mensaje legible, en español).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}

macro_rules! bail {
    ($($t:tt)*) => { return Err(Error(format!($($t)*))) };
}

mod load;
pub use load::load_checked;

pub const SUPPORTED_VERSION: u32 = 1;
/// Tamaño máximo del archivo de configuración.
pub const MAX_CONF_BYTES: u64 = 64 * 1024;
const MAX_PROFILES: usize = 64;
const MAX_RULES: usize = 1024;

/// Capabilities que TODO perfil debe quitar.
pub const MANDATORY_DROPS: &[&str] = &[
    "MAC_ADMIN",
    "MAC_OVERRIDE",
    "SYS_ADMIN",
    "SYS_MODULE",
    "SYS_PTRACE",
    "SYS_RAWIO",
];

const KNOWN_CAPS: &[&str] = &[
    "AUDIT_CONTROL", "AUDIT_READ", "AUDIT_WRITE", "BLOCK_SUSPEND", "BPF",
    "CHECKPOINT_RESTORE", "CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER",
    "FSETID", "IPC_LOCK", "IPC_OWNER", "KILL", "LEASE", "LINUX_IMMUTABLE",
    "MAC_ADMIN", "MAC_OVERRIDE", "MKNOD", "NET_ADMIN", "NET_BIND_SERVICE",
    "NET_BROADCAST", "NET_RAW", "PERFMON", "SETFCAP", "SETGID", "SETPCAP",
    "SETUID", "SYSLOG", "SYS_ADMIN", "SYS_BOOT", "SYS_CHROOT", "SYS_MODULE",
    "SYS_NICE", "SYS_PACCT", "SYS_PTRACE", "SYS_RAWIO", "SYS_RESOURCE",
    "SYS_TIME", "SYS_TTY_CONFIG", "WAKE_ALARM",
];

// ---------------------------------------------------------------- crudo (serde)

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    version: u32,
    auth: RawAuth,
    #[serde(default)]
    profile: BTreeMap<String, RawProfile>,
    #[serde(default)]
    rule: Vec<RawRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuth {
    methods: Vec<String>,
    #[serde(default = "default_failures")]
    biometric_max_failures: u32,
    #[serde(default)]
    cache_seconds: u32,
}

fn default_failures() -> u32 {
    3
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    domain: String,
    caps_drop: Vec<String>,
    #[serde(default)]
    hide: Vec<String>,
    fs_read: Option<Vec<String>>,
    fs_write: Option<Vec<String>>,
    #[serde(default = "default_true")]
    scope: bool,
    mem_max: Option<String>,
    pids_max: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    user: Option<String>,
    group: Option<String>,
    run: String,
    profile: String,
    #[serde(default)]
    require_pin: bool,
}

// ------------------------------------------------------------ modelo validado

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Biometric,
    Pin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    /// `[Pin]` o `[Biometric, Pin]`.
    pub methods: Vec<Method>,
    pub biometric_max_failures: u32,
    pub cache_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    /// Dominio SELinux al que se transiciona (p. ej. `sudo_t`).
    pub domain: String,
    pub caps_drop: BTreeSet<String>,
    /// Rutas a tapar con tmpfs vacío en un mount namespace privado
    /// (admiten `*` como componente completo; las expande el lanzador).
    pub hide: Vec<String>,
    /// Lista blanca Landlock de lectura. `None` = sin restricción de ruta.
    pub fs_read: Option<Vec<String>>,
    /// Lista blanca Landlock de escritura. `None` = sin restricción de ruta.
    pub fs_write: Option<Vec<String>>,
    /// Aislar señales y sockets abstractos con Landlock (scope).
    pub scope: bool,
    pub mem_max: Option<u64>,
    pub pids_max: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    User(String),
    Group(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub subject: Subject,
    /// Ruta absoluta del ejecutable, o `"*"`.
    pub run: String,
    pub profile: String,
    pub require_pin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub auth: Auth,
    pub profiles: BTreeMap<String, Profile>,
    pub rules: Vec<Rule>,
}

/// Resultado de evaluar una solicitud.
#[derive(Debug)]
pub struct Decision<'a> {
    pub profile: &'a Profile,
    pub require_pin: bool,
    pub rule_index: usize,
}

/// Estado de autenticación de la solicitud en curso.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthState {
    pub biometric_available: bool,
    pub biometric_failures: u32,
}

impl Config {
    /// Lee y valida el texto de una configuración.
    pub fn parse(text: &str) -> Result<Config, Error> {
        let raw: Raw = toml::from_str(text).map_err(|e| Error(format!("sudo.conf: {e}")))?;
        validate(raw)
    }

    /// Primera regla que coincide; `None` = denegado.
    ///
    /// `exe` debe ser la ruta YA resuelta (realpath) del ejecutable: el
    /// broker no debe pasar aquí lo que escribió el usuario.
    pub fn decide(&self, user: &str, groups: &[&str], exe: &str) -> Option<Decision<'_>> {
        for (i, r) in self.rules.iter().enumerate() {
            let subject_ok = match &r.subject {
                Subject::User(u) => u == user,
                Subject::Group(g) => groups.contains(&g.as_str()),
            };
            if subject_ok && (r.run == "*" || r.run == exe) {
                let profile = self.profiles.get(&r.profile)?;
                return Some(Decision { profile, require_pin: r.require_pin, rule_index: i });
            }
        }
        None
    }

    /// Qué método pedir ahora. Biometría solo si está configurada, hay
    /// sensor, la regla no exige PIN y no se superó el máximo de fallos.
    pub fn choose_method(&self, state: &AuthState, require_pin: bool) -> Method {
        let bio_configured = self.auth.methods.first() == Some(&Method::Biometric);
        if bio_configured
            && !require_pin
            && state.biometric_available
            && state.biometric_failures < self.auth.biometric_max_failures
        {
            Method::Biometric
        } else {
            Method::Pin
        }
    }
}

// ------------------------------------------------------------------ validación

fn validate(raw: Raw) -> Result<Config, Error> {
    if raw.version != SUPPORTED_VERSION {
        bail!("versión no soportada: {} (se espera {SUPPORTED_VERSION})", raw.version);
    }
    let auth = validate_auth(raw.auth)?;

    if raw.profile.len() > MAX_PROFILES || raw.rule.len() > MAX_RULES {
        bail!("demasiados perfiles o reglas");
    }
    let mut profiles = BTreeMap::new();
    for (name, p) in raw.profile {
        if !valid_name(&name) {
            bail!("nombre de perfil inválido: {name:?}");
        }
        let prof = validate_profile(&name, p)?;
        profiles.insert(name, prof);
    }

    let mut rules: Vec<Rule> = Vec::new();
    for (i, r) in raw.rule.into_iter().enumerate() {
        let n = i + 1;
        let subject = match (r.user, r.group) {
            (Some(u), None) => {
                if !valid_name(&u) {
                    bail!("regla {n}: nombre de user inválido: {u:?}");
                }
                Subject::User(u)
            }
            (None, Some(g)) => {
                if !valid_name(&g) {
                    bail!("regla {n}: nombre de group inválido: {g:?}");
                }
                Subject::Group(g)
            }
            _ => bail!("regla {n}: debe tener user o group (solo uno)"),
        };
        if r.run != "*" && !valid_path(&r.run, false) {
            bail!("regla {n}: run inválido: {:?}", r.run);
        }
        if !profiles.contains_key(&r.profile) {
            bail!("regla {n}: perfil desconocido: {:?}", r.profile);
        }
        for (j, prev) in rules.iter().enumerate() {
            if prev.subject == subject && (prev.run == "*" || prev.run == r.run) {
                bail!("regla {n}: inalcanzable, la regla {} ya la cubre", j + 1);
            }
        }
        rules.push(Rule { subject, run: r.run, profile: r.profile, require_pin: r.require_pin });
    }
    Ok(Config { auth, profiles, rules })
}

fn validate_auth(a: RawAuth) -> Result<Auth, Error> {
    if a.methods.is_empty() {
        bail!("auth.methods está vacío");
    }
    let mut methods = Vec::new();
    for m in &a.methods {
        let method = match m.as_str() {
            "biometric" => Method::Biometric,
            "pin" => Method::Pin,
            other => bail!("método de autenticación desconocido: {other:?}"),
        };
        if methods.contains(&method) {
            bail!("método repetido: {m:?}");
        }
        methods.push(method);
    }
    if methods.last() != Some(&Method::Pin) {
        bail!("auth.methods debe terminar en \"pin\" (el PIN es la base)");
    }
    if !(1..=10).contains(&a.biometric_max_failures) {
        bail!("biometric_max_failures debe estar entre 1 y 10");
    }
    if a.cache_seconds > 300 {
        bail!("cache_seconds máximo 300");
    }
    Ok(Auth {
        methods,
        biometric_max_failures: a.biometric_max_failures,
        cache_seconds: a.cache_seconds,
    })
}

fn validate_profile(name: &str, p: RawProfile) -> Result<Profile, Error> {
    if !valid_domain(&p.domain) {
        bail!("perfil {name}: dominio SELinux inválido: {:?}", p.domain);
    }
    let mut caps = BTreeSet::new();
    for c in &p.caps_drop {
        if !KNOWN_CAPS.contains(&c.as_str()) {
            bail!("perfil {name}: capability desconocida: {c:?} (sin el prefijo CAP_)");
        }
        if !caps.insert(c.clone()) {
            bail!("perfil {name}: capability repetida: {c:?}");
        }
    }
    for m in MANDATORY_DROPS {
        if !caps.contains(*m) {
            bail!("perfil {name}: debe quitar la capability {m}");
        }
    }
    for h in &p.hide {
        if !valid_path(h, true) {
            bail!("perfil {name}: ruta inválida en hide: {h:?}");
        }
    }
    for (field, list) in [("fs_read", &p.fs_read), ("fs_write", &p.fs_write)] {
        if let Some(list) = list {
            for path in list {
                if !valid_path(path, false) {
                    bail!("perfil {name}: ruta inválida en {field}: {path:?}");
                }
            }
        }
    }
    let mem_max = match &p.mem_max {
        Some(s) => Some(parse_size(s).ok_or_else(|| {
            Error(format!("perfil {name}: tamaño inválido en mem_max: {s:?} (1M a 1T)"))
        })?),
        None => None,
    };
    if let Some(0) = p.pids_max {
        bail!("perfil {name}: pids_max inválido (mínimo 1)");
    }
    if matches!(p.pids_max, Some(n) if n > 4_194_304) {
        bail!("perfil {name}: pids_max inválido (máximo 4194304)");
    }
    Ok(Profile {
        name: name.to_string(),
        domain: p.domain,
        caps_drop: caps,
        hide: p.hide,
        fs_read: p.fs_read,
        fs_write: p.fs_write,
        scope: p.scope,
        mem_max,
        pids_max: p.pids_max,
    })
}

/// Nombres de usuario, grupo y perfil: `[a-z_][a-z0-9_-]{0,31}`.
fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 32 {
        return false;
    }
    (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// Tipo SELinux: `[a-z][a-z0-9_]*_t`.
fn valid_domain(s: &str) -> bool {
    if s.len() > 64 || !s.ends_with("_t") || s.len() < 3 {
        return false;
    }
    let base = &s.as_bytes()[..s.len() - 2];
    base[0].is_ascii_lowercase()
        && base.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// Ruta absoluta normalizada. `allow_glob`: un componente exactamente `*`.
fn valid_path(s: &str, allow_glob: bool) -> bool {
    if s.is_empty() || s.len() > 4096 || !s.starts_with('/') || s.contains('\0') || s.contains('\\')
    {
        return false;
    }
    if s == "/" {
        return true;
    }
    for comp in s[1..].split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return false;
        }
        if comp.contains(['*', '?', '[', ']', '{', '}']) && !(allow_glob && comp == "*") {
            return false;
        }
    }
    true
}

/// `"512M"`, `"1G"`, `"2T"` o bytes planos. Entre 1 MiB y 1 TiB.
fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (digits, mult) = match s.chars().last()? {
        'K' => (&s[..s.len() - 1], 1u64 << 10),
        'M' => (&s[..s.len() - 1], 1u64 << 20),
        'G' => (&s[..s.len() - 1], 1u64 << 30),
        'T' => (&s[..s.len() - 1], 1u64 << 40),
        c if c.is_ascii_digit() => (s, 1),
        _ => return None,
    };
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let v = digits.parse::<u64>().ok()?.checked_mul(mult)?;
    ((1u64 << 20)..=(1u64 << 40)).contains(&v).then_some(v)
}
