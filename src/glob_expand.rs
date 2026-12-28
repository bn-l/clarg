//! Expand an unquoted glob the way the shell will, so rules can check the
//! files it really names: `cat .e*` opens `.env`.

use crate::system_paths::contains_glob_meta;
use bstr::BStr;
use gix_ignore::glob::{wildmatch, wildmatch::Mode};
use std::path::{Component, Path, PathBuf};

/// Directory entries read per glob. A slow hook can time out, and a
/// timed-out hook doesn't block, so a huge tree is only partly expanded.
const MAX_ENTRIES: usize = 20_000;

/// Existing paths matched by the absolute, normalized `pattern`.
///
/// Like the shell, a wildcard skips dotfiles unless its component starts
/// with `.`. `**` also matches nested folders (zsh, bash `globstar`).
pub fn expand_glob(pattern: &Path) -> Vec<PathBuf> {
    let mut budget = MAX_ENTRIES;
    let mut current = vec![PathBuf::new()];
    for component in pattern.components() {
        let name = match component {
            Component::Normal(name) => name.to_string_lossy(),
            other => {
                current.iter_mut().for_each(|p| p.push(other));
                continue;
            }
        };
        current = if name == "**" {
            let mut found = Vec::new();
            while let Some(dir) = current.pop() {
                let children = matching_children(&dir, "*", &mut budget);
                current.extend(children.iter().filter(|c| is_real_dir(c)).cloned());
                found.extend(children.into_iter().filter(|c| !is_real_dir(c)));
                found.push(dir);
            }
            found
        } else if contains_glob_meta(&name) {
            current.iter().flat_map(|dir| matching_children(dir, &name, &mut budget)).collect()
        } else {
            current.iter().map(|dir| dir.join(&*name)).collect()
        };
    }
    current.retain(|p| p.symlink_metadata().is_ok());
    if budget == 0 {
        log::debug!("glob '{}': too many entries, only partly expanded", pattern.display());
    }
    current
}

fn is_real_dir(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_dir())
}

fn matching_children(dir: &Path, pattern: &str, budget: &mut usize) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let name = entry.file_name();
        let bytes = name.as_encoded_bytes();
        if bytes.starts_with(b".") && !pattern.starts_with('.') {
            continue;
        }
        if wildmatch(BStr::new(pattern), BStr::new(bytes), Mode::empty()) {
            out.push(dir.join(&name));
        }
    }
    out
}
