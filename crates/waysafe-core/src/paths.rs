//! Path rules. They work on the text alone and run before any filesystem call, so a
//! network path is never touched and cannot leak credentials.
//!
//! Inside WaySafe every path is text with `/` between its parts, on Windows too.

use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::util::path;
use crate::util::text::utf16_len;

fn is_drive_root(raw: &str) -> bool {
    matches!(raw.as_bytes(), [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
}

/// A path in the form that is used here. Windows writes `\` between the parts, and `\\?\` before
/// a full path. Elsewhere nothing changes, because there `\` can be part of a name.
pub fn plain(raw: &str) -> String {
    if cfg!(windows) { from_windows(raw) } else { raw.to_owned() }
}

fn from_windows(raw: &str) -> String {
    let full = raw.strip_prefix(r"\\?\").filter(|rest| is_drive_root(rest));
    full.unwrap_or(raw).replace('\\', "/")
}

/// The same for a path of the system. `None` if it is not valid UTF-8.
pub fn text(path: &Path) -> Option<String> {
    path.to_str().map(plain)
}

/// A file in a folder. Joined by the system, the name would follow a `\` on Windows.
pub fn file_in(folder: &Path, name: &str) -> PathBuf {
    let path = folder.join(name);
    text(&path).map_or(path, PathBuf::from)
}

/// The full name of a folder that exists. Windows often gives a short one, such as `RUNNER~1`,
/// which is refused as a place to scan or to write to. Elsewhere nothing changes.
pub fn full_name(folder: PathBuf) -> PathBuf {
    if cfg!(windows) { without_links(folder) } else { folder }
}

fn without_links(folder: PathBuf) -> PathBuf {
    folder.canonicalize().ok().and_then(|full| text(&full)).map_or(folder, PathBuf::from)
}

/// The folder for temporary files. On a Mac it is behind a link, and a check of the files in
/// it would refuse that.
pub fn temp_dir() -> PathBuf {
    without_links(std::env::temp_dir())
}

fn uses_windows_style(raw: &str) -> bool {
    is_drive_root(raw) || raw.contains('\\')
}

/// UNC and WebDAV shares.
pub fn is_remote_share(raw: &str) -> bool {
    let share = |prefix: &str, separator: char| {
        raw.strip_prefix(prefix).is_some_and(|rest| !rest.is_empty() && !rest.starts_with(separator))
    };
    share("\\\\", '\\')
        || share("//", '/')
        || has_inner_double_slash(raw)
        || raw.contains("@SSL@")
        || raw.to_ascii_lowercase().contains("davwwwroot")
        || uses_windows_style(raw) && (raw.contains("/\\") || raw.contains("\\/"))
}

/// `(?<!:)//[^/]`: a double slash that does not follow a colon, before another character.
fn has_inner_double_slash(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes
        .windows(3)
        .enumerate()
        .any(|(i, w)| w[0] == b'/' && w[1] == b'/' && w[2] != b'/' && (i == 0 || bytes[i - 1] != b':'))
}

/// Devices and descriptor streams, which can block forever. `/dev/null` is allowed.
pub fn is_special_device(raw: &str) -> bool {
    let posix = raw.replace('\\', "/");
    if posix == "/dev/null" {
        return false;
    }
    if posix == "/dev" || posix.starts_with("/dev/") {
        return true;
    }
    let mut parts = posix.strip_prefix("/proc/").unwrap_or_default().split('/');
    parts.next().is_some_and(|pid| !pid.is_empty()) && parts.next() == Some("fd")
}

/// Windows names that mean something else than they say: device namespaces, alternate
/// data streams, short names, reserved names, trailing dots and spaces.
pub fn has_windows_hazard(raw: &str) -> bool {
    if !cfg!(windows) && !uses_windows_style(raw) {
        return false;
    }
    let raw = raw.replace('/', "\\");
    if raw.starts_with("\\\\?\\") || raw.starts_with("\\\\.\\") {
        return true;
    }
    raw.split('\\').filter(|p| !p.is_empty()).enumerate().any(|(i, part)| {
        if part == "." || part == ".." {
            return false;
        }
        let upper = part.to_uppercase();
        let drive = i == 0 && matches!(upper.as_bytes(), [d, b':'] if d.is_ascii_uppercase());
        part.ends_with(['.', ' '])
            || upper.contains(':') && !drive
            || is_short_name(part)
            || is_reserved_device(upper.split('.').next().unwrap_or(&upper))
    })
}

/// `PROGRA~1`, with an optional extension.
fn is_short_name(part: &str) -> bool {
    let Some((stem, rest)) = part.split_once('~') else { return false };
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let extension = &rest[digits..];
    (1..=7).contains(&utf16_len(stem))
        && digits > 0
        && (extension.is_empty()
            || extension.strip_prefix('.').is_some_and(|e| !e.is_empty() && !e.contains('.')))
}

fn is_reserved_device(stem: &str) -> bool {
    matches!(stem, "CON" | "PRN" | "AUX" | "NUL")
        || matches!(stem.as_bytes(), [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9'])
}

pub fn check_boundary(raw: &str) -> Result<()> {
    let refused = if raw.contains('\0') {
        "null byte in path refused"
    } else if is_remote_share(raw) {
        "remote share path refused before filesystem access"
    } else if is_special_device(raw) {
        "special device path refused"
    } else if has_windows_hazard(raw) {
        "unsafe Windows path syntax refused"
    } else {
        return Ok(());
    };
    Err(Error::new(format!("{refused}: {raw}")))
}

/// The absolute path of `relative` inside `root`. Refuses anything that could leave it.
pub fn safe_child(root: &str, relative: &str) -> Result<String> {
    if relative.is_empty() || relative.contains('\0') {
        return Err(Error::new(format!("Invalid relative path: {relative}")));
    }
    let escapes = || Error::new(format!("Relative path escapes containment root: {relative}"));
    let posix = relative.replace('\\', "/");
    let has_drive = matches!(posix.as_bytes(), [d, b':', ..] if d.is_ascii_alphabetic());
    if posix.starts_with('/') || has_drive || posix.split('/').any(|p| p == "..") {
        return Err(escapes());
    }
    check_boundary(relative)?;
    let base = absolute(root)?;
    let target = path::resolve(&base, &posix);
    // Without `..` the result can only be the root itself or something below it.
    if target == base { Err(escapes()) } else { Ok(target) }
}

/// A path as seen from the current folder.
pub fn absolute(raw: &str) -> Result<String> {
    let raw = plain(raw);
    if path::is_absolute(&raw) {
        return Ok(path::resolve("/", &raw));
    }
    let current = std::env::current_dir()
        .map_err(|e| Error::new(format!("The current folder is not accessible: {e}")))?;
    let current =
        text(&current).ok_or_else(|| Error::new("The current folder's name is not valid UTF-8."))?;
    Ok(path::resolve(&current, &raw))
}

/// The folder to scan, as an absolute path.
pub fn validate_target(target: &str) -> Result<String> {
    check_boundary(target)?;
    let resolved = absolute(target)?;
    check_boundary(&resolved)?;
    // Only a root still ends with a slash here.
    if resolved.ends_with('/') {
        return Err(Error::new("Refusing to scan an entire filesystem root. Select a project directory."));
    }
    if !Path::new(&resolved).is_dir() {
        return Err(Error::new(format!("Target is not an accessible directory: {resolved}")));
    }
    Ok(resolved)
}

/// The report folder, as an absolute path. `target` is already absolute.
pub fn validate_output(target: &str, output: &str) -> Result<String> {
    check_boundary(output)?;
    let resolved = absolute(output)?;
    check_boundary(&resolved)?;
    if resolved == target {
        return Err(Error::new("Output directory must not be the scan target itself."));
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_paths_get_the_form_used_here() {
        assert_eq!(from_windows(r"C:\work\app\a.py"), "C:/work/app/a.py");
        assert_eq!(from_windows(r"\\?\C:\work\app"), "C:/work/app");
        assert_eq!(from_windows(r"app\a.py"), "app/a.py");
        // A network share stays one, and is refused.
        assert!(is_remote_share(&from_windows(r"\\?\UNC\server\share")));
        assert!(is_remote_share(&from_windows(r"\\server\share")));
    }

    #[cfg(windows)]
    #[test]
    fn full_windows_paths() {
        assert_eq!(absolute(r"C:\a\.\b\..\c\").unwrap(), "C:/a/c");
        assert_eq!(safe_child(r"C:\a", r"b\c.py").unwrap(), "C:/a/b/c.py");
        assert!(safe_child("C:/a", r"D:\b").is_err() && safe_child("C:/a", r"..\b").is_err());
        assert_eq!(path::relative("C:/a", "C:/a/b/c.py"), "b/c.py");
        assert_eq!(path::dirname("C:/a"), "C:/");
        let here = absolute("src").unwrap();
        assert!(path::is_absolute(&here) && here.ends_with("/src") && !here.contains('\\'), "{here}");
        assert_eq!(validate_target("src").unwrap(), here);
        assert!(validate_target(r"C:\").unwrap_err().to_string().contains("entire filesystem root"));
        assert!(validate_target(r"\\?\C:\Windows").is_err(), "nobody types this form by accident");
        assert!(validate_target(&temp_dir().to_string_lossy()).is_ok());
    }
}
