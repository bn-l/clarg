//! Argument parsers for commands whose arguments are partly text, or
//! partly paths on another machine: `git`, `gh`, `awk`, `ssh`, containers.

use crate::bash_analyzer::{
    GREP_SYNTAX, PathContext, command_name, looks_like_path, pattern_search_paths,
    unknown_command_args,
};
use regex::Regex;
use std::sync::LazyLock;

type Found = Vec<(String, PathContext)>;

fn push_if_path(found: &mut Found, value: &str) {
    if looks_like_path(value) {
        found.push((value.to_string(), PathContext::UnknownCommandArg));
    }
}

/// The path in a `file:` URL, percent-decoded.
pub fn file_url_path(url: &str) -> Option<String> {
    let rest = url.get(..5).filter(|s| s.eq_ignore_ascii_case("file:")).map(|_| &url[5..])?;
    let path = match rest.strip_prefix("//") {
        Some(after) => &after[after.find('/')?..], // skip the host
        None => rest,
    };
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = (bytes[i] == b'%')
            .then(|| path.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(hex.unwrap_or(bytes[i]));
        i += if hex.is_some() { 3 } else { 1 };
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

// ---------------------------------------------------------------------------
// git / gh / awk / calculators
// ---------------------------------------------------------------------------

/// `git grep PATTERN [PATH…]`; everything else is handled generically.
pub fn git_args(args: &[String]) -> Found {
    let mut sub = 0;
    while let Some(a) = args.get(sub).filter(|a| a.starts_with('-')) {
        let takes_value = matches!(a.as_str(), "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace");
        sub += 1 + takes_value as usize;
    }
    if args.get(sub).is_none_or(|a| a != "grep") {
        return unknown_command_args("git", args);
    }
    let mut found = unknown_command_args("git", &args[..sub]);
    let (paths, files) = pattern_search_paths(&GREP_SYNTAX, &args[sub + 1..]);
    for path in paths.iter().chain(&files) {
        push_if_path(&mut found, path);
    }
    found
}

/// `gh api ENDPOINT`: the endpoint is a URL path. Files come only from
/// `--input FILE` and `-F key=@FILE`.
pub fn gh_args(args: &[String]) -> Found {
    if args.first().is_none_or(|a| a != "api") {
        return unknown_command_args("gh", args);
    }
    let mut found = Found::new();
    for (i, arg) in args.iter().enumerate() {
        if let Some((_, path)) = arg.split_once("=@") {
            push_if_path(&mut found, path);
        } else if let Some(path) = arg.strip_prefix("--input=") {
            push_if_path(&mut found, path);
        } else if arg == "--input"
            && let Some(path) = args.get(i + 1)
        {
            push_if_path(&mut found, path);
        }
    }
    found
}

/// Files an awk program opens by name: `getline < "f"`, `print > "f"`.
static AWK_FILE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"[<>]\s*"([^"]+)""#).unwrap());

/// `awk [-F fs] [-v n=v] 'program' [n=v | FILE]…`, or `-f FILE` for the
/// program.
pub fn awk_args(args: &[String]) -> Found {
    let mut found = Found::new();
    let mut program_seen = false;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        i += 1;
        if arg == "--" {
            continue;
        }
        if let Some(path) = arg.strip_prefix("--file=") {
            program_seen = true;
            found.push((path.to_string(), PathContext::HelperFile));
        } else if matches!(arg, "-f" | "--file") {
            program_seen = true;
            found.extend(args.get(i).map(|p| (p.clone(), PathContext::HelperFile)));
            i += 1;
        } else if matches!(arg, "-F" | "-v" | "--field-separator" | "--assign") {
            i += 1;
        } else if let Some(path) = arg.strip_prefix("-f") {
            program_seen = true;
            found.push((path.to_string(), PathContext::HelperFile));
        } else if arg.starts_with('-') && arg.len() > 1 {
            continue;
        } else if !program_seen {
            program_seen = true;
            for file in AWK_FILE_RE.captures_iter(arg) {
                found.push((file[1].to_string(), PathContext::UnknownCommandArg));
            }
        } else if !arg.contains('=') || arg.starts_with(['/', '.', '~']) {
            found.push((arg.to_string(), PathContext::FileCommandArg));
        }
    }
    found
}

/// `qalc -f FILE`; other operands of calculators are expressions.
pub fn calculator_args(args: &[String]) -> Found {
    let mut found = Found::new();
    for pair in args.windows(2) {
        if matches!(pair[0].as_str(), "-f" | "--file") {
            push_if_path(&mut found, &pair[1]);
        }
    }
    for arg in args {
        if let Some(path) = arg.strip_prefix("--file=").or_else(|| arg.strip_prefix("-file=")) {
            push_if_path(&mut found, path);
        }
        // An unquoted glob is expanded by the shell, whatever the command.
        if crate::system_paths::contains_glob_meta(arg) {
            push_if_path(&mut found, arg);
        }
    }
    found
}

// ---------------------------------------------------------------------------
// Commands run somewhere else
// ---------------------------------------------------------------------------

/// Commands too destructive to wave through, even on another machine.
const DESTRUCTIVE: &[&str] = &[
    "rm", "rmdir", "mv", "dd", "chmod", "chown", "shred", "truncate", "mkfs", "tee",
];

/// Paths in a command that runs on another machine or in a container
/// aren't local, so they're only checked when the command is destructive.
fn remote_command(words: &[String]) -> Found {
    let destructive = words
        .iter()
        .flat_map(|w| w.split_whitespace())
        .any(|w| DESTRUCTIVE.contains(&command_name(w)));
    if destructive { unknown_command_args("", words) } else { Found::new() }
}

/// `ssh [options] HOST [command…]`
pub fn ssh_args(args: &[String]) -> Found {
    const VALUE_FLAGS: &str = "BbcDEeFIiJLlmOoPpQRSWw";
    let mut found = Found::new();
    let mut i = 0;
    while let Some(arg) = args.get(i).filter(|a| a.starts_with('-')) {
        i += 1;
        if let Some(pos) = arg[1..].find(|c| VALUE_FLAGS.contains(c)) {
            let glued = &arg[pos + 2..];
            if !glued.is_empty() {
                push_if_path(&mut found, glued);
            } else if let Some(value) = args.get(i) {
                push_if_path(&mut found, value);
                i += 1;
            }
        }
    }
    let Some(host) = args.get(i) else {
        return found;
    };
    let name = host.rsplit('@').next().unwrap_or(host);
    let command = &args[i + 1..];
    if name == "localhost" || name == "::1" || name.starts_with("127.") {
        found.extend(unknown_command_args("", command));
    } else {
        found.extend(remote_command(command));
    }
    found
}

/// `kubectl exec POD -- command…`
pub fn kubectl_args(args: &[String]) -> Found {
    match args.iter().position(|a| a == "--") {
        Some(split) if args[..split].iter().any(|a| a == "exec") => {
            let mut found = unknown_command_args("", &args[..split]);
            found.extend(remote_command(&args[split + 1..]));
            found
        }
        _ => unknown_command_args("", args),
    }
}

/// `docker [compose] exec|run|create [options] CONTAINER|IMAGE [command…]`
pub fn container_args(args: &[String]) -> Found {
    const GLOBAL_VALUE_FLAGS: &[&str] = &[
        "-H", "--host", "-c", "--context", "--config", "-l", "--log-level", "-f", "--file", "-p",
        "--project-name", "--env-file", "--profile", "--project-directory",
    ];
    // Every other option of exec / run / create takes a value.
    const BOOL_FLAGS: &[&str] = &[
        "--detach", "--interactive", "--tty", "--no-tty", "--no-TTY", "--privileged", "--rm", "--init",
        "--read-only", "--publish-all", "--no-healthcheck", "--oom-kill-disable", "--sig-proxy",
        "--disable-content-trust", "--quiet", "--quiet-pull", "--quiet-build", "--no-deps",
        "--build", "--service-ports", "--use-aliases", "--remove-orphans", "--help",
    ];
    // Values that are paths inside the container, or not paths at all.
    const CONTAINER_FLAGS: &[&str] = &[
        "-w", "--workdir", "--entrypoint", "-e", "--env", "--name", "-l", "--label", "--tmpfs",
        "--health-cmd", "-u", "--user",
    ];

    let mut found = Found::new();
    let mut i = 0;
    loop {
        match args.get(i).map(String::as_str) {
            Some("compose" | "container") => i += 1,
            Some(a) if a.starts_with('-') => {
                if let Some((_, value)) = a.split_once('=') {
                    push_if_path(&mut found, value);
                } else if GLOBAL_VALUE_FLAGS.contains(&a) {
                    i += 1;
                    if let Some(value) = args.get(i) {
                        push_if_path(&mut found, value);
                    }
                }
                i += 1;
            }
            Some("exec" | "run" | "create") => {
                i += 1;
                break;
            }
            _ => return unknown_command_args("", args),
        }
    }
    while let Some(arg) = args.get(i).filter(|a| a.starts_with('-')) {
        i += 1;
        let bool_cluster = !arg.starts_with("--") && arg[1..].chars().all(|c| "ditPTq".contains(c));
        if bool_cluster || BOOL_FLAGS.contains(&arg.as_str()) {
            continue;
        }
        let (flag, value) = if arg.starts_with("--") {
            match arg.split_once('=') {
                Some((flag, value)) => (flag, value),
                None => (arg.as_str(), ""),
            }
        } else {
            let flag_len = 1 + arg[1..].chars().next().map_or(0, char::len_utf8);
            arg.split_at(flag_len)
        };
        let value = if value.is_empty() && !arg.contains('=') {
            i += 1;
            args.get(i - 1).map_or("", String::as_str)
        } else {
            value
        };
        match flag {
            "-v" | "--volume" => {
                // `HOST:CONTAINER[:opts]`; without a `:` it's container-only.
                if let Some((host, _)) = value.split_once(':') {
                    push_if_path(&mut found, host);
                }
            }
            "--mount" => {
                for field in value.split(',') {
                    if let Some(("src" | "source", host)) = field.split_once('=') {
                        push_if_path(&mut found, host);
                    }
                }
            }
            f if CONTAINER_FLAGS.contains(&f) => {}
            _ => push_if_path(&mut found, value),
        }
    }
    found.extend(remote_command(args.get(i + 1..).unwrap_or_default()));
    found
}
