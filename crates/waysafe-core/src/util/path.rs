//! Parts of paths with `/`, which decide file names, languages and IDs. A Windows path is
//! brought into this form first (`paths::plain`) and then begins with its drive: `C:/project`.

/// `C:` of a full Windows path. Elsewhere `C:` is a name like any other.
fn drive(p: &str) -> &str {
    match p.as_bytes() {
        [letter, b':', b'/', ..] if cfg!(windows) && letter.is_ascii_alphabetic() => &p[..2],
        _ => "",
    }
}

pub fn is_absolute(p: &str) -> bool {
    p[drive(p).len()..].starts_with('/')
}

/// The final component, ignoring trailing slashes.
pub fn basename(p: &str) -> &str {
    let trimmed = p.trim_end_matches('/');
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

pub fn dirname(p: &str) -> &str {
    if p.is_empty() {
        return ".";
    }
    let trimmed = p.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/";
    }
    match trimmed.rfind('/') {
        None => ".",
        // The root, with its drive if it has one.
        Some(i) if i == drive(trimmed).len() => &trimmed[..=i],
        // A doubled slash before the name stays: `/a//b` gives `/a/`.
        Some(i) => &trimmed[..i],
    }
}

/// With the dot. `.htaccess` has none, and `a.` has `.`.
pub fn extname(p: &str) -> &str {
    let base = basename(p);
    match base.rfind('.') {
        None | Some(0) => "",
        Some(_) if base == ".." => "",
        Some(i) => &base[i..],
    }
}

fn collapse(p: &str, absolute: bool) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => match parts.last() {
                Some(&last) if last != ".." => {
                    parts.pop();
                }
                _ if absolute => {}
                _ => parts.push(".."),
            },
            part => parts.push(part),
        }
    }
    parts.join("/")
}

pub fn normalize(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let absolute = is_absolute(p);
    let mut out = collapse(p, absolute);
    if out.is_empty() && !absolute {
        out.push('.');
    }
    if !out.is_empty() && p.ends_with('/') {
        out.push('/');
    }
    if absolute { format!("/{out}") } else { out }
}

/// `p` as seen from the folder `base`, which is absolute. Without `.`, `..` and doubled slashes.
pub fn resolve(base: &str, p: &str) -> String {
    debug_assert!(is_absolute(base));
    let joined = if is_absolute(p) { p.to_owned() } else { format!("{base}/{p}") };
    let drive = drive(&joined);
    format!("{drive}/{}", collapse(&joined[drive.len()..], true))
}

/// The way from one absolute path to another.
pub fn relative(from: &str, to: &str) -> String {
    let (from, to) = (collapse(from, true), collapse(to, true));
    let split = |s: &str| s.split('/').filter(|p| !p.is_empty()).map(str::to_owned).collect::<Vec<_>>();
    let (from, to) = (split(&from), split(&to));
    let common = from.iter().zip(&to).take_while(|(a, b)| a == b).count();
    let mut parts = vec!["..".to_owned(); from.len() - common];
    parts.extend_from_slice(&to[common..]);
    parts.join("/")
}
