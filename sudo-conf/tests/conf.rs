use std::os::unix::fs::{symlink, PermissionsExt};
use sudo_conf::*;

fn ex() -> String {
    include_str!("../examples/sudo.conf").to_string()
}

/// Aplica un reemplazo exigiendo que de verdad cambie algo (si no, el test
/// no probaría nada).
fn mutate(from: &str, to: &str) -> String {
    let s = ex();
    assert!(s.contains(from), "el ejemplo no contiene {from:?}");
    s.replacen(from, to, 1)
}

fn err(s: &str) -> String {
    Config::parse(s).expect_err("debía fallar").to_string()
}

fn uid() -> u32 {
    unsafe { libc::getuid() }
}

// ------------------------------------------------------------------ válidos

#[test]
fn example_is_valid() {
    let c = Config::parse(&ex()).unwrap();
    assert_eq!(c.profiles.len(), 2);
    assert_eq!(c.rules.len(), 2);
    assert_eq!(c.auth.methods, vec![Method::Biometric, Method::Pin]);
    assert_eq!(c.profiles["admin"].mem_max, Some(1 << 30));
    assert_eq!(c.profiles["sps"].fs_write.as_ref().unwrap().len(), 3);
    assert!(c.profiles["admin"].fs_read.is_none());
    assert!(c.profiles["admin"].scope);
}

#[test]
fn pin_only_is_valid() {
    let s = mutate(r#"methods = ["biometric", "pin"]"#, r#"methods = ["pin"]"#);
    let c = Config::parse(&s).unwrap();
    assert_eq!(c.auth.methods, vec![Method::Pin]);
}

// ----------------------------------------------------------------- inválidos

#[test]
fn rejects_unknown_fields() {
    assert!(err(&mutate("cache_seconds = 0", "cache_seconds = 0\nroot_mode = true")).contains("root_mode"));
    assert!(err(&mutate(r#"domain = "sudo_t""#, "domain = \"sudo_t\"\nsuper = 1")).contains("super"));
    assert!(err(&format!("{}\nextra = 1\n", ex().trim_end())).contains("extra"));
}

#[test]
fn rejects_wrong_version() {
    assert!(err(&mutate("version = 1", "version = 2")).contains("versión no soportada"));
}

#[test]
fn rejects_bad_auth_methods() {
    let m = r#"methods = ["biometric", "pin"]"#;
    assert!(err(&mutate(m, "methods = []")).contains("vacío"));
    assert!(err(&mutate(m, r#"methods = ["biometric"]"#)).contains("terminar en"));
    assert!(err(&mutate(m, r#"methods = ["pin", "biometric"]"#)).contains("terminar en"));
    assert!(err(&mutate(m, r#"methods = ["pin", "pin"]"#)).contains("repetido"));
    assert!(err(&mutate(m, r#"methods = ["face", "pin"]"#)).contains("desconocido"));
    assert!(err(&mutate("biometric_max_failures = 3", "biometric_max_failures = 0")).contains("entre 1 y 10"));
    assert!(err(&mutate("biometric_max_failures = 3", "biometric_max_failures = 11")).contains("entre 1 y 10"));
    assert!(err(&mutate("cache_seconds = 0", "cache_seconds = 301")).contains("máximo 300"));
}

#[test]
fn rejects_profiles_that_keep_dangerous_caps() {
    for cap in MANDATORY_DROPS {
        let s = mutate(
            r#"caps_drop = ["SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "MAC_ADMIN", "MAC_OVERRIDE"]"#,
            &format!(
                "caps_drop = [{}]",
                MANDATORY_DROPS
                    .iter()
                    .filter(|c| *c != cap)
                    .map(|c| format!("{c:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
        assert!(err(&s).contains(&format!("debe quitar la capability {cap}")), "cap {cap}");
    }
}

#[test]
fn rejects_bad_caps() {
    let c = r#"caps_drop = ["SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "MAC_ADMIN", "MAC_OVERRIDE"]"#;
    assert!(err(&mutate(c, &c.replace("MAC_OVERRIDE\"]", "MAC_OVERRIDE\", \"CAP_KILL\"]"))).contains("desconocida"));
    assert!(err(&mutate(c, &c.replace("MAC_OVERRIDE\"]", "MAC_OVERRIDE\", \"KILL\", \"KILL\"]"))).contains("repetida"));
    assert!(err(&mutate(c, &c.replace("MAC_OVERRIDE\"]", "MAC_OVERRIDE\", \"sys_admin\"]"))).contains("desconocida"));
}

#[test]
fn rejects_bad_domains_and_names() {
    for d in ["sudo", "Sudo_t", "_t", "sudo_t ", "1sudo_t", "sudo-t", "sudo_t\n"] {
        let s = mutate(r#"domain = "sudo_t""#, &format!("domain = {d:?}"));
        assert!(err(&s).contains("dominio SELinux inválido"), "dominio {d:?}");
    }
    assert!(err(&mutate("[profile.admin]", "[profile.\"Admin\"]")).contains("nombre de perfil"));
}

#[test]
fn rejects_bad_paths() {
    let h = r#"hide = ["/home/*/.var/capps"]"#;
    for p in ["relativa", "/a/../b", "/a/./b", "/a//b", "/a/", "/a/b*", "/a/*/*x", "/a/?", "/a\\b", ""] {
        let s = mutate(h, &format!("hide = [{p:?}]"));
        assert!(err(&s).contains("hide"), "hide {p:?}");
    }
    // el comodín solo vale en hide
    let w = r#"fs_write = ["/usr/apps", "/var/lib/sps", "/tmp"]"#;
    assert!(err(&mutate(w, r#"fs_write = ["/usr/*"]"#)).contains("fs_write"));
    assert!(err(&mutate(r#"fs_read = ["/usr","#, r#"fs_read = ["/usr/../etc","#)).contains("fs_read"));
    // rutas válidas que no deben fallar
    assert!(Config::parse(&mutate(h, r#"hide = ["/", "/a/b.c/d-e"]"#)).is_ok());
}

#[test]
fn rejects_bad_limits() {
    let m = r#"mem_max = "1G""#;
    for v in ["", "G", "0M", "1.5G", "-1M", "512K", "2P", "99999999999T", "1 G", "abc"] {
        let s = mutate(m, &format!("mem_max = {v:?}"));
        assert!(err(&s).contains("mem_max"), "mem_max {v:?}");
    }
    assert!(Config::parse(&mutate(m, r#"mem_max = "512M""#)).is_ok());
    assert!(Config::parse(&mutate(m, r#"mem_max = "1048576""#)).is_ok());
    assert!(err(&mutate("pids_max = 256", "pids_max = 0")).contains("pids_max"));
    assert!(err(&mutate("pids_max = 256", "pids_max = 4194305")).contains("pids_max"));
}

#[test]
fn rejects_bad_rules() {
    let r = "group = \"admin\"\nrun = \"/usr/bin/sps\"\nprofile = \"sps\"";
    // user y group a la vez / ninguno
    assert!(err(&mutate(r, "user = \"ange\"\ngroup = \"admin\"\nrun = \"/usr/bin/sps\"\nprofile = \"sps\"")).contains("user o group"));
    assert!(err(&mutate(r, "run = \"/usr/bin/sps\"\nprofile = \"sps\"")).contains("user o group"));
    // perfil inexistente
    assert!(err(&mutate(r, "group = \"admin\"\nrun = \"/usr/bin/sps\"\nprofile = \"nope\"")).contains("perfil desconocido"));
    // run inválido
    assert!(err(&mutate(r, "group = \"admin\"\nrun = \"sps\"\nprofile = \"sps\"")).contains("run inválido"));
    assert!(err(&mutate(r, "group = \"admin\"\nrun = \"/usr/bin/*\"\nprofile = \"sps\"")).contains("run inválido"));
    assert!(err(&mutate(r, "group = \"Admin\"\nrun = \"/usr/bin/sps\"\nprofile = \"sps\"")).contains("group inválido"));
}

#[test]
fn rejects_unreachable_rules() {
    // el comodín primero tapa a la regla de sps
    let s = ex();
    let (sps_rule, star_rule) = (
        "[[rule]]\ngroup = \"admin\"\nrun = \"/usr/bin/sps\"\nprofile = \"sps\"\n",
        "[[rule]]\ngroup = \"admin\"\nrun = \"*\"\nprofile = \"admin\"\n",
    );
    assert!(s.contains(sps_rule) && s.contains(star_rule));
    let head = &s[..s.find("[[rule]]").unwrap()];
    let swapped = format!("{head}{star_rule}\n{sps_rule}");
    assert!(err(&swapped).contains("inalcanzable"));
    // misma regla repetida
    let dup = format!("{head}{sps_rule}\n{sps_rule}");
    assert!(err(&dup).contains("inalcanzable"));
    // distinto sujeto: no es inalcanzable
    let other = format!("{head}{star_rule}\n[[rule]]\ngroup = \"ops\"\nrun = \"*\"\nprofile = \"sps\"\n");
    assert!(Config::parse(&other).is_ok());
}

// ------------------------------------------------------------------ decisión

#[test]
fn decide_first_match_and_default_deny() {
    let c = Config::parse(&ex()).unwrap();

    let d = c.decide("ange", &["admin", "users"], "/usr/bin/sps").unwrap();
    assert_eq!(d.profile.name, "sps");
    assert_eq!(d.rule_index, 0);
    assert!(!d.require_pin);

    let d = c.decide("ange", &["admin"], "/usr/bin/ls").unwrap();
    assert_eq!(d.profile.name, "admin");
    assert_eq!(d.profile.domain, "sudo_t");

    // sin el grupo, denegado, sea cual sea el ejecutable
    assert!(c.decide("ange", &["users"], "/usr/bin/sps").is_none());
    assert!(c.decide("ange", &[], "/usr/bin/ls").is_none());
    // la coincidencia es exacta: ni prefijo ni ruta sin resolver
    let d = c.decide("ange", &["admin"], "/usr/bin/sps2").unwrap();
    assert_eq!(d.profile.name, "admin");
    let d = c.decide("ange", &["admin"], "/usr/bin/../bin/sps").unwrap();
    assert_eq!(d.profile.name, "admin");
}

#[test]
fn decide_by_user_and_require_pin() {
    let s = mutate(
        "[[rule]]\ngroup = \"admin\"\nrun = \"/usr/bin/sps\"",
        "[[rule]]\nuser = \"ange\"\nrun = \"/usr/bin/sps-keys\"\nprofile = \"admin\"\nrequire_pin = true\n\n[[rule]]\ngroup = \"admin\"\nrun = \"/usr/bin/sps\"",
    );
    let c = Config::parse(&s).unwrap();
    let d = c.decide("ange", &[], "/usr/bin/sps-keys").unwrap();
    assert!(d.require_pin);
    assert!(c.decide("otro", &[], "/usr/bin/sps-keys").is_none());
}

// -------------------------------------------------------------- método de auth

#[test]
fn choose_method_matrix() {
    let c = Config::parse(&ex()).unwrap(); // máximo 3 fallos
    let st = |avail, fails| AuthState { biometric_available: avail, biometric_failures: fails };

    // sin sensor: PIN
    assert_eq!(c.choose_method(&st(false, 0), false), Method::Pin);
    // con sensor: biometría hasta agotar los fallos
    assert_eq!(c.choose_method(&st(true, 0), false), Method::Biometric);
    assert_eq!(c.choose_method(&st(true, 2), false), Method::Biometric);
    assert_eq!(c.choose_method(&st(true, 3), false), Method::Pin);
    assert_eq!(c.choose_method(&st(true, 99), false), Method::Pin);
    // operación peligrosa: PIN siempre, aunque la biometría esté perfecta
    assert_eq!(c.choose_method(&st(true, 0), true), Method::Pin);

    // si la config es solo PIN, nunca se ofrece biometría
    let pin = Config::parse(&mutate(r#"methods = ["biometric", "pin"]"#, r#"methods = ["pin"]"#)).unwrap();
    assert_eq!(pin.choose_method(&st(true, 0), false), Method::Pin);
}

// ----------------------------------------------------------------- carga

fn write_conf(dir: &std::path::Path, mode: u32) -> std::path::PathBuf {
    let p = dir.join("sudo.conf");
    std::fs::write(&p, ex()).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p
}

#[test]
fn load_ok() {
    let d = tempfile::tempdir().unwrap();
    for mode in [0o600, 0o644, 0o400] {
        let p = write_conf(d.path(), mode);
        let c = load_checked(&p, uid()).unwrap();
        assert_eq!(c.rules.len(), 2);
    }
}

#[test]
fn load_rejects_writable_by_others() {
    let d = tempfile::tempdir().unwrap();
    for mode in [0o664, 0o666, 0o622, 0o602 | 0o020] {
        let p = write_conf(d.path(), mode);
        let e = load_checked(&p, uid()).unwrap_err().to_string();
        assert!(e.contains("escribible"), "modo {mode:o}: {e}");
    }
}

#[test]
fn load_rejects_untrusted_owner() {
    let d = tempfile::tempdir().unwrap();
    let p = write_conf(d.path(), 0o600);
    let e = load_checked(&p, uid() + 1).unwrap_err().to_string();
    assert!(e.contains("propietario"), "{e}");
}

#[test]
fn load_rejects_symlink() {
    let d = tempfile::tempdir().unwrap();
    let real = d.path().join("real.conf");
    std::fs::write(&real, ex()).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = d.path().join("sudo.conf");
    symlink(&real, &link).unwrap();
    let e = load_checked(&link, uid()).unwrap_err().to_string();
    assert!(e.contains("no se pudo abrir"), "{e}");
}

#[test]
fn load_rejects_oversized_and_non_regular() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("sudo.conf");
    std::fs::write(&p, "#".repeat(MAX_CONF_BYTES as usize + 1)).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_checked(&p, uid()).unwrap_err().to_string().contains("demasiado grande"));

    // un directorio no es un archivo regular
    let sub = d.path().join("dir.conf");
    std::fs::create_dir(&sub).unwrap();
    assert!(load_checked(&sub, uid()).is_err());
}

#[test]
fn load_rejects_writable_directory() {
    let d = tempfile::tempdir().unwrap();
    let p = write_conf(d.path(), 0o600);
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    let e = load_checked(&p, uid()).unwrap_err().to_string();
    assert!(e.contains("directorio"), "{e}");
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn load_propagates_parse_errors() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("sudo.conf");
    std::fs::write(&p, "version = 9\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_checked(&p, uid()).is_err());
}
