//! kiosk-files-rust — NEW tool, not a port: upstream
//! ventoy/KioskFiles contains only a LICENSE file (no code, no
//! files, no description), so there is nothing to adopt. What a
//! kiosk deployment does need is proof that the file set on a
//! machine matches the approved set; this builds and verifies
//! SHA-256 manifests for a directory tree.
use std::path::{Path, PathBuf};
use std::process::ExitCode;

// SHA-256 (FIPS 180-4), implemented from the specification.
const K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                            0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let bitlen = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (i, v) in [a, b, c, d, e, f, g, hh].iter().enumerate() {
            h[i] = h[i].wrapping_add(*v);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 { out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn collect(dir: &Path, base: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot list {}: {e}", dir.display()))?
        .map(|e| e.map(|e| e.path()).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    entries.sort();
    for path in entries {
        let meta = std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlink in kiosk set: {}", path.display()));
        }
        if meta.is_dir() { collect(&path, base, out)?; }
        else if meta.is_file() { out.push(path); }
    }
    Ok(())
}

/// Manifest lines: `<sha256>  <size>  <relative/path>` (sha256sum-like).
pub fn manifest(root: &Path) -> Result<String, String> {
    if !root.is_dir() { return Err(format!("{} is not a directory", root.display())); }
    let mut files = Vec::new();
    collect(root, root, &mut files)?;
    let mut out = String::new();
    for f in files {
        let data = std::fs::read(&f).map_err(|e| format!("cannot read {}: {e}", f.display()))?;
        let rel = f.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
        out += &format!("{}  {}  {}\n", hex(&sha256(&data)), data.len(), rel);
    }
    Ok(out)
}

pub fn verify(root: &Path, manifest_text: &str) -> Result<String, String> {
    let current = manifest(root)?;
    let mut problems = Vec::new();
    let parse = |text: &str| -> Vec<(String, String)> {
        text.lines().filter(|l| !l.trim().is_empty()).filter_map(|l| {
            let mut it = l.splitn(3, "  ");
            let hash = it.next()?.to_string();
            let _size = it.next()?;
            let path = it.next()?.to_string();
            Some((path, hash))
        }).collect()
    };
    let expected = parse(manifest_text);
    let actual = parse(&current);
    for (path, hash) in &expected {
        match actual.iter().find(|(p, _)| p == path) {
            None => problems.push(format!("missing: {path}")),
            Some((_, h)) if h != hash => problems.push(format!("changed: {path}")),
            _ => {}
        }
    }
    for (path, _) in &actual {
        if !expected.iter().any(|(p, _)| p == path) {
            problems.push(format!("extra: {path}"));
        }
    }
    if problems.is_empty() {
        Ok(format!("verify: ok ({} files match manifest)\n", expected.len()))
    } else {
        Err(format!("verify FAILED:\n{}\n", problems.join("\n")))
    }
}

fn usage() -> &'static str {
    "kiosk-files-rust 0.1.0 — SHA-256 manifest for kiosk file sets\n\
     (upstream ventoy/KioskFiles is empty; this is a new tool, not a port)\n\
     usage:\n  kiosk-files-rust manifest <dir> [out-file]\n\
       kiosk-files-rust verify <dir> <manifest-file>"
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result: Result<String, String> = match args.first().map(|s| s.as_str()) {
        Some("manifest") if args.len() >= 2 => {
            if let Some(out) = args.get(2) {
                let root_canon = std::fs::canonicalize(&args[1]).unwrap_or_default();
                let out_abs = if Path::new(out).is_absolute() { PathBuf::from(out) }
                    else { std::env::current_dir().unwrap_or_default().join(out) };
                if out_abs.starts_with(&root_canon) {
                    eprintln!("error: manifest output must not be inside the kiosk directory");
                    return ExitCode::from(1);
                }
            }
            manifest(Path::new(&args[1])).and_then(|m| {
            if let Some(out) = args.get(2) {
                std::fs::write(out, &m).map_err(|e| e.to_string())?;
                Ok(format!("wrote manifest for {} files to {out}\n", m.lines().count()))
            } else { Ok(m) }
            })
        }
        Some("verify") if args.len() >= 3 =>
            std::fs::read_to_string(&args[2]).map_err(|e| format!("cannot read {}: {e}", args[2]))
                .and_then(|text| verify(Path::new(&args[1]), &text)),
        Some("--version") => Ok("kiosk-files-rust 0.1.0\n".into()),
        _ => { eprintln!("{}", usage()); return ExitCode::from(2); }
    };
    match result {
        Ok(s) => { print!("{s}"); ExitCode::SUCCESS }
        Err(e) => { eprintln!("{e}"); ExitCode::from(1) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn sha256_vectors() {
        assert_eq!(hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hex(&sha256(&vec![b'a'; 1000000])),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }
    #[test] fn manifest_verify_roundtrip_and_tamper() {
        let dir = std::env::temp_dir().join(format!("kiosk-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), b"alpha").unwrap();
        std::fs::write(dir.join("sub/b.txt"), b"beta").unwrap();
        let m = manifest(&dir).unwrap();
        assert!(verify(&dir, &m).unwrap().contains("ok"));
        std::fs::write(dir.join("a.txt"), b"tampered").unwrap();
        assert!(verify(&dir, &m).unwrap_err().contains("changed: a.txt"));
        std::fs::write(dir.join("extra.txt"), b"x").unwrap();
        assert!(verify(&dir, &m).unwrap_err().contains("extra: extra.txt"));
        std::fs::remove_dir_all(&dir).ok();
    }
}
