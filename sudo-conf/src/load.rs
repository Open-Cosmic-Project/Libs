//! Carga de la configuración desde disco con comprobaciones de confianza.
//!
//! Un sudo.conf que otro usuario pueda modificar equivale a darle root, así
//! que antes de leerlo se exige: directorio y archivo del uid de confianza
//! (root en producción), sin escritura para grupo/otros, archivo regular,
//! sin seguir enlaces simbólicos, y tamaño acotado. Las comprobaciones se
//! hacen sobre el descriptor ya abierto (fstat), no sobre la ruta, para no
//! dejar una ventana TOCTOU entre comprobar y leer.

use crate::{Config, Error, MAX_CONF_BYTES};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// `trusted_uid` es 0 en producción; los tests pasan el uid del proceso.
pub fn load_checked(path: &Path, trusted_uid: u32) -> Result<Config, Error> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => bail!("ruta de configuración sin directorio: {}", path.display()),
    };
    check_dir(parent, trusted_uid)?;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| Error(format!("no se pudo abrir {} (¿enlace simbólico?): {e}", path.display())))?;
    let md = file
        .metadata()
        .map_err(|e| Error(format!("fstat {}: {e}", path.display())))?;
    if !md.is_file() {
        bail!("{} no es un archivo regular", path.display());
    }
    if md.uid() != trusted_uid {
        bail!("{}: propietario no confiable (uid {})", path.display(), md.uid());
    }
    if md.mode() & 0o022 != 0 {
        bail!("{}: escribible por grupo u otros (modo {:o})", path.display(), md.mode() & 0o7777);
    }
    if md.len() > MAX_CONF_BYTES {
        bail!("{}: demasiado grande ({} bytes, máximo {MAX_CONF_BYTES})", path.display(), md.len());
    }
    let mut text = String::new();
    file.take(MAX_CONF_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| Error(format!("lectura de {}: {e}", path.display())))?;
    if text.len() as u64 > MAX_CONF_BYTES {
        bail!("{}: demasiado grande", path.display());
    }
    Config::parse(&text)
}

fn check_dir(dir: &Path, trusted_uid: u32) -> Result<(), Error> {
    let d = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| Error(format!("no se pudo abrir el directorio {}: {e}", dir.display())))?;
    let md = d
        .metadata()
        .map_err(|e| Error(format!("fstat {}: {e}", dir.display())))?;
    if md.uid() != trusted_uid {
        bail!("directorio {}: propietario no confiable (uid {})", dir.display(), md.uid());
    }
    if md.mode() & 0o022 != 0 {
        bail!("directorio {}: escribible por grupo u otros", dir.display());
    }
    Ok(())
}
