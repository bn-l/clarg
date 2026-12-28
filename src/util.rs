use std::path::Path;

/// Truncate a string to a maximum number of characters, respecting UTF-8 boundaries.
pub fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        s
    } else {
        &s[..s.floor_char_boundary(max)]
    }
}

/// Does the filesystem holding `path` (which must exist) ignore letter
/// case, as macOS disks do by default? Then `/ETC/hosts` is `/etc/hosts`.
pub fn ignores_case(path: &Path) -> bool {
    let flipped: String = path
        .to_string_lossy()
        .chars()
        .map(|c| if c.is_ascii_lowercase() { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() })
        .collect();
    Path::new(&flipped) != path && Path::new(&flipped).exists()
}

/// `path.starts_with(prefix)`, optionally ignoring ASCII case.
pub fn path_starts_with(path: &Path, prefix: &Path, ignore_case: bool) -> bool {
    if !ignore_case {
        return path.starts_with(prefix);
    }
    let mut components = path.components();
    prefix
        .components()
        .all(|p| components.next().is_some_and(|c| c.as_os_str().eq_ignore_ascii_case(p.as_os_str())))
}
