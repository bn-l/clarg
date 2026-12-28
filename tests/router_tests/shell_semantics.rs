//! Shell-semantics regression tables: command boundaries, command
//! substitution, working-directory and variable tracking, quoted globs,
//! inline-code precision, operands that are never paths, and tools that
//! run shell commands. Each case names the verdict it must produce.

use clarg::config::Config;
use clarg::hook_input::HookInput;
use clarg::router::{RuleSet, Verdict};
use serde_json::json;
use std::path::Path;
use tempfile::TempDir;

fn config(internal_only: bool, blocked: &[&str]) -> Config {
    Config {
        block_access_to: blocked.iter().map(|s| s.to_string()).collect(),
        commands_forbidden: vec![],
        log_dir: None,
        internal_access_only: internal_only,
        no_root: !internal_only,
        no_system_dirs: !internal_only,
        no_unknown_tools: false,
        no_broad_search: false,
    }
}

fn input(tool: &str, tool_input: serde_json::Value, cwd: &Path) -> HookInput {
    serde_json::from_value(json!({
        "session_id": "test-session",
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
    }))
    .unwrap()
}

/// Evaluate each `(command, expect_deny)` and report every mismatch.
fn check_bash(cfg: &Config, cases: &[(&str, bool)]) {
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir(tmp.path().join("sub")).unwrap();
    // Real files for globs to match.
    for file in [".env", "a.txt", "sub/.env", "sub/b.txt"] {
        std::fs::write(tmp.path().join(file), "").unwrap();
    }
    let ruleset = RuleSet::build(cfg, tmp.path()).unwrap();
    let mut failures = Vec::new();
    for (cmd, expect_deny) in cases {
        let verdict = ruleset.evaluate(&input("Bash", json!({ "command": cmd }), tmp.path()));
        let denied = matches!(verdict, Verdict::Deny(_));
        if denied != *expect_deny {
            failures.push(format!("{cmd:?}: expected {}, got {verdict:?}", if *expect_deny { "deny" } else { "allow" }));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

const DENY: bool = true;
const ALLOW: bool = false;

// ============================================================================
// S1: newlines, background `&`, comments
// ============================================================================

#[test]
fn test_newlines_and_background_separate_commands() {
    check_bash(&config(false, &[]), &[
        ("cd src\nrm -rf /", DENY),
        ("bash build.sh\nrm -rf /*", DENY),
        ("python3 x.py\ncat /etc/passwd", DENY),
        ("node x.js\nls /", DENY),
        ("python3 x.py & cat /etc/passwd", DENY),
        ("ls 2>&1 > /etc/x", DENY),
        ("ls &> /etc/x", DENY),
        ("echo a & wait", ALLOW),
        ("cat a \\\n  b", ALLOW),
    ]);
    check_bash(&config(true, &[]), &[("cd src\ncat /etc/passwd", DENY)]);
}

#[test]
fn test_comments_are_inert() {
    check_bash(&config(false, &[]), &[
        ("# usage: cat <<EOF\nrm -rf /", DENY),
        ("# don't\ncat /{etc,var}/passwd", DENY),
        ("# don't\nrm -rf /*", DENY),
        ("cat a # then > /etc/x", ALLOW),
        ("# header: /* section */\ncat a.css", ALLOW),
        ("echo foo # comment with 'quote", ALLOW),
    ]);
}

// ============================================================================
// S2: command substitution
// ============================================================================

#[test]
fn test_command_substitution_bodies_are_checked() {
    check_bash(&config(false, &[]), &[
        ("echo \"$(rm -rf /*)\"", DENY),
        ("x=$(cat /etc/passwd)", DENY),
        ("x=`cat /etc/passwd`", DENY),
        ("diff <(cat /etc/passwd) a.txt", DENY),
        ("cat $(echo /etc/passwd)", DENY),
        ("cat > notes.txt <<EOF\n$(rm -rf /)\nEOF", DENY),
        // Quoted heredoc delimiter: the body is literal.
        ("cat > notes.txt <<'EOF'\n$(rm -rf /)\nEOF", ALLOW),
        // Single quotes: not a substitution.
        ("echo '$(rm -rf /)'", ALLOW),
        ("x=$(( 1 + 2 )); echo $x", ALLOW),
        ("echo $(pwd)/foo", ALLOW),
    ]);
}

// ============================================================================
// S3: working directory
// ============================================================================

#[test]
fn test_cd_is_followed_within_a_command() {
    check_bash(&config(false, &[]), &[
        ("cd .. && cd .. && cd .. && cd .. && cd .. && cd .. && cd .. && cd .. && cd .. && cd .. && rm -rf *", DENY),
        ("cd /Users && rm -rf ../*", DENY),
        ("cd /tmp && rm -rf ../etc", DENY),
        ("cd -P / && rm -rf *", DENY),
        ("cd -L /etc && cat passwd", DENY),
        ("pushd /tmp && popd && cd /tmp && cat ../etc/hosts", DENY),
        // After reserved words and inside groups.
        ("if true; then cd /tmp; fi; rm -rf ../etc", DENY),
        ("(cd /tmp && rm -rf ../etc)", DENY),
        ("{ cd /tmp; rm -rf ../etc; }", DENY),
        ("for d in a; do cd /tmp && rm -rf ../etc; done", DENY),
        ("! cd /tmp || rm -rf ../etc", DENY),
        // Inside a loop, echo output may be piped at `done`: still checked.
        ("while true; do echo /etc/x; done", DENY),
        ("cd /tmp/research && rg foo src/", ALLOW),
        ("cd sub && cd - && ls", ALLOW),
        ("cd \"$(git rev-parse --show-toplevel)\" && rm -rf build", ALLOW),
    ]);
    check_bash(&config(true, &[]), &[
        ("cd sub && cat ../a.txt", ALLOW),
        ("cd /tmp && ls", DENY),
    ]);
    check_bash(&config(false, &["id_rsa*", "*.pem"]), &[
        ("cd ~/.ssh && cat id_rsa", DENY),
        ("cd keys && cat server.pem", DENY),
    ]);
}

#[test]
fn test_relative_paths_resolve_from_hook_cwd() {
    let tmp = TempDir::new().unwrap();
    let sub = tmp.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    let ruleset = RuleSet::build(&config(true, &[]), tmp.path()).unwrap();
    // `../a.txt` from <root>/sub is <root>/a.txt — inside the project.
    let verdict = ruleset.evaluate(&input("Bash", json!({ "command": "cat ../a.txt" }), &sub));
    assert!(matches!(verdict, Verdict::Allow), "got {verdict:?}");
    let verdict = ruleset.evaluate(&input("Bash", json!({ "command": "cat ../../a.txt" }), &sub));
    assert!(matches!(verdict, Verdict::Deny(_)), "got {verdict:?}");
}

// ============================================================================
// S4: variables
// ============================================================================

#[test]
fn test_variables_assigned_in_the_command_are_expanded() {
    check_bash(&config(false, &[]), &[
        ("D=/; rm -rf $D*", DENY),
        ("D=/etc; cat $D/passwd", DENY),
        ("export D=/etc && cat \"$D/passwd\"", DENY),
        ("D='/*'; rm -rf $D", DENY),
        ("D=/etc bash -c 'cat $D/passwd'", DENY),
        ("export D=/etc; bash -c 'cat $D/passwd'", DENY),
        ("for d in /etc/*; do cat $d; done", DENY),
        // Not exported: the child shell sees an empty $D.
        ("D=/etc; bash -c 'cat $D/passwd'", ALLOW),
        // Single quotes: no expansion.
        ("D=/etc; cat '$D/passwd'", ALLOW),
        // Prefix assignment: `$D` is expanded with the old (unset) value.
        ("D=/etc cat $D/passwd", ALLOW),
    ]);
}

// ============================================================================
// F1: quoted glob characters are literal
// ============================================================================

#[test]
fn test_quoted_globs_are_literal() {
    check_bash(&config(false, &[]), &[
        ("printf '%s\\n' '/* Landing, slot 1 */' > h.css", ALLOW),
        ("git commit -m '/* fix */'", ALLOW),
        ("rg -n '/\\*\\*' src", ALLOW),
        ("rm -rf /\"*\"", ALLOW),
        ("sed 's/a/b/' a.css >> h.css\nprintf '%s\\n' \"/* today's stack */\" >> h.css", ALLOW),
        ("rm -rf /*", DENY),
        ("rm -rf \"/\"*", DENY),
        ("rm -rf /'x'*", DENY),
        ("bash -c 'rm -rf /*'", DENY),
        ("eval rm -rf '/*'", DENY),
        ("bash -c 'cat /{etc,var}/passwd'", DENY),
    ]);
    check_bash(&config(true, &[]), &[("printf '/* x */' > a.css", ALLOW)]);
}

// ============================================================================
// F2: inline code
// ============================================================================

#[test]
fn test_inline_code_string_operations_are_not_root_targets() {
    check_bash(&config(false, &[]), &[
        ("node -e 'const p = x.split(\"/\").pop()'", ALLOW),
        ("node -e 'x.replace(\"../../\", \"\")'", ALLOW),
        ("python3 -c 'print(\"/\".join(parts))'", ALLOW),
        ("python3 -c 'print(p.endswith(\"/\") or p == \"/\")'", ALLOW),
        ("node -e 'const s = a + \"/\" + b'", ALLOW),
        ("python3 -c 'p = \"src/usr/lib\"'", ALLOW),
        ("python3 -c \"import os; os.chdir('/')\"", DENY),
        ("python3 -c 'import subprocess; subprocess.run(c, cwd=\"/\")'", DENY),
        ("node -e 'require(\"fs\").readdirSync(\"/\")'", DENY),
        ("python3 -c 'open(\"//etc/passwd\")'", DENY),
        ("node -e 'readFileSync(\"../../../../../../../../../../etc/passwd\")'", DENY),
    ]);
}

// ============================================================================
// Phase 3: operands that are never paths
// ============================================================================

#[test]
fn test_text_operands_are_not_paths() {
    check_bash(&config(false, &[]), &[
        ("echo /", ALLOW),
        ("echo '/* ===== g-label.css ===== */'", ALLOW),
        ("tr '/' '_' < f.txt", ALLOW),
        ("cut -d / -f2 f.txt", ALLOW),
        ("awk -F '/' '{print $2}' f.txt", ALLOW),
        ("sed -n '/etc/p' notes.txt", ALLOW),
        ("sed -i '' 's/foo/bar/' src/a.ts", ALLOW),
        ("grep -rn \"/\" src", ALLOW),
        ("rg -n '/usr/local' docs", ALLOW),
        // Still checked:
        ("echo /*", DENY),
        ("echo / | xargs rm -rf", DENY),
        ("rm -rf $(echo /)", DENY),
        ("printf -v D '%s' /etc", DENY),
        ("sed -i '' 's/x/y/' /etc/hosts", DENY),
        ("sed -i '' -e 's/x/y/' /etc/hosts", DENY),
        ("rg --files /etc", DENY),
        ("grep -E 'a|b' /etc/passwd", DENY),
        ("grep -e foo /etc/passwd", DENY),
        ("rg -e foo -e bar /etc", DENY),
        ("rg -i foo /", DENY),
    ]);
}

#[test]
fn test_raw_devices_blocked_but_safe_devices_allowed() {
    check_bash(&config(false, &[]), &[
        ("echo x > /dev/disk2", DENY),
        ("dd if=img of=/dev/disk2", DENY),
        ("dd if=/dev/zero of=out.bin bs=1k count=1", ALLOW),
        ("ls > /dev/null 2>&1; echo hi > /dev/stderr", ALLOW),
    ]);
    check_bash(&config(true, &[]), &[
        ("curl -o /dev/null https://example.com", ALLOW),
        ("ls > /dev/null 2>&1", ALLOW),
    ]);
}

// ============================================================================
// S5: tools that run shell commands or open files
// ============================================================================

#[test]
fn test_monitor_command_is_checked_like_bash() {
    let tmp = TempDir::new().unwrap();
    let ruleset = RuleSet::build(&config(false, &[]), tmp.path()).unwrap();
    let deny = input("Monitor", json!({ "command": "rm -rf /*", "description": "x", "timeout_ms": 1000 }), tmp.path());
    assert!(matches!(ruleset.evaluate(&deny), Verdict::Deny(_)));
    let allow = input("Monitor", json!({ "command": "tail -f app.log", "description": "x", "timeout_ms": 1000 }), tmp.path());
    assert!(matches!(ruleset.evaluate(&allow), Verdict::Allow));
    let ws = input("Monitor", json!({ "ws": { "url": "wss://x" }, "description": "x", "timeout_ms": 1000 }), tmp.path());
    assert!(matches!(ruleset.evaluate(&ws), Verdict::Allow));
}

#[test]
fn test_lsp_file_path_is_checked() {
    let tmp = TempDir::new().unwrap();
    let ruleset = RuleSet::build(&config(false, &[".env"]), tmp.path()).unwrap();
    let lsp = |path: &str| {
        input("LSP", json!({ "operation": "hover", "filePath": path, "line": 1, "character": 1 }), tmp.path())
    };
    assert!(matches!(ruleset.evaluate(&lsp(".env")), Verdict::Deny(_)));
    assert!(matches!(ruleset.evaluate(&lsp("src/main.rs")), Verdict::Allow));
}

#[test]
fn test_current_builtin_tools_are_known() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = config(false, &[]);
    cfg.no_unknown_tools = true;
    let ruleset = RuleSet::build(&cfg, tmp.path()).unwrap();
    for tool in ["Agent", "ToolSearch", "SubagentHandback", "ScheduleWakeup", "ListAgents", "CronCreate", "EnterWorktree"] {
        let verdict = ruleset.evaluate(&input(tool, json!({}), tmp.path()));
        assert!(matches!(verdict, Verdict::Allow), "{tool}: {verdict:?}");
    }
}

// ============================================================================
// Heredocs / here-strings fed to a shell or interpreter are code
// ============================================================================

#[test]
fn test_heredoc_fed_to_shell_or_interpreter_is_checked() {
    check_bash(&config(false, &[]), &[
        ("bash <<'EOF'\nrm -rf /\nEOF", DENY),
        ("sh -s <<EOF\ncat /etc/passwd\nEOF", DENY),
        ("bash <<< 'rm -rf /*'", DENY),
        ("cd /tmp && bash <<'EOF'\nrm -rf ../etc\nEOF", DENY),
        ("python3 - <<'EOF'\nimport shutil; shutil.rmtree('/')\nEOF", DENY),
        ("python3 <<'EOF'\nprint(open('/etc/passwd').read())\nEOF", DENY),
        // Plain data on stdin is not code.
        ("cat > notes.md <<'EOF'\nrm -rf /\nEOF", ALLOW),
        ("python3 script.py <<'EOF'\n/etc/passwd\nEOF", ALLOW),
        ("bash -c 'cat' <<'EOF'\nrm -rf /\nEOF", ALLOW),
        ("bash <<'EOF'\necho done\nEOF", ALLOW),
    ]);
    // Under `-i`, stdin code is as unverifiable as `python3 -c`.
    check_bash(&config(true, &[]), &[("python3 - <<'EOF'\nprint(1)\nEOF", DENY)]);
}

// ============================================================================
// Review findings: regressions caught by an independent bypass review
// ============================================================================

#[test]
fn test_heredoc_inside_quoted_substitution_does_not_hide_the_rest() {
    check_bash(&config(false, &[]), &[
        ("git commit -m \"$(cat <<'EOF'\nfix: don't crash\nEOF\n)\" && git push && rm -rf /usr/local/lib/foo", DENY),
        ("gh pr create --body \"$(cat <<'EOF'\nDon't merge\nEOF\n)\" && echo done > /etc/hosts", DENY),
        ("git commit -m \"$(cat <<'EOF'\nAdd retry (max 3 attempts\nEOF\n)\" && rm -rf /", DENY),
        ("git commit -m \"$(cat <<'EOF'\n12\" pipes\nEOF\n)\" && rm -rf /", DENY),
        ("git commit -m \"$(cat <<'EOF'\nfix: don't crash (max 3\nEOF\n)\" && git push", ALLOW),
    ]);
    check_bash(&config(false, &[".env"]), &[
        ("git commit -m \"$(cat <<'EOF'\nuser's fix\nEOF\n)\" && cat .env", DENY),
    ]);
}

#[test]
fn test_arithmetic_shift_is_not_a_heredoc() {
    check_bash(&config(false, &[]), &[
        ("echo $((1<<2))\nrm -rf /", DENY),
        ("x=$((1<<20))\nrm -rf /*", DENY),
        ("echo $(( 1 << 2 ))\nrm -rf /", DENY),
        ("(( x <<= 1 ))\nrm -rf /", DENY),
        ("x=$((rm -rf /) )", DENY),
        ("echo $((1<<2)); echo ok", ALLOW),
    ]);
}

#[test]
fn test_echo_output_piped_through_compounds_and_nested_code() {
    check_bash(&config(false, &[]), &[
        ("{ echo /; } | xargs rm -rf", DENY),
        ("while true; do echo /; done | xargs rm -rf", DENY),
        ("for f in a b; do echo \"/etc/$f\"; done | xargs cat", DENY),
        ("if true; then echo /etc/hosts; fi | xargs cat", DENY),
        ("{ printf '%s\\n' /usr/local/foo; } | xargs rm -rf", DENY),
        ("bash -c 'echo /etc/hosts' | xargs cat", DENY),
        ("eval echo /etc/hosts | xargs cat", DENY),
    ]);
    check_bash(&config(true, &[]), &[("{ echo /tmp/x; } | xargs rm -rf", DENY)]);
}

#[test]
fn test_ampersand_and_noclobber_redirections() {
    check_bash(&config(false, &[]), &[
        ("echo hi >& /etc/x", DENY),
        ("printf 'x\\n' >& /etc/x", DENY),
        ("echo hi >&/etc/x", DENY),
        ("echo hi >| /etc/hosts", DENY),
        ("ls >&2", ALLOW),
        ("ls >& 2", ALLOW),
        ("make >& build.log", ALLOW),
    ]);
}

#[test]
fn test_path_builders_and_walkers_are_not_string_functions() {
    check_bash(&config(false, &[]), &[
        ("perl -MFile::Find -e 'find(sub { print }, \"/\")'", DENY),
        ("ruby -rfind -e 'Find.find(\"/\") { |f| puts f }'", DENY),
        ("python3 -c 'import os; os.listdir(os.path.join(\"/\"))'", DENY),
        ("python3 -c 'print(parts.join(\"/\") or s.find(\"/\"))'", ALLOW),
        ("python3 -c 'open(\"%s/etc/passwd\" % \"\")'", DENY),
    ]);
}

#[test]
fn test_sed_empty_script_and_dev_fd_traversal() {
    check_bash(&config(false, &[]), &[
        ("sed '' /etc/passwd", DENY),
        ("cat /dev/fd/../../etc/passwd", DENY),
        ("cd /dev/fd && rm -rf ../../*", DENY),
    ]);
    check_bash(&config(false, &[".env"]), &[("sed '' .env", DENY), ("sed -i '' 's/a/b/' .env", DENY)]);
}

#[test]
fn test_pathological_nesting_stays_fast() {
    // A slow hook can time out, and a timed-out hook doesn't block.
    let started = std::time::Instant::now();
    for cmd in ["$((".repeat(20000), "((".repeat(20000), "\"$(".repeat(10000), "((a) ".repeat(10000)] {
        let _ = clarg::bash_analyzer::extract_paths(&cmd);
    }
    assert!(started.elapsed().as_secs() < 10, "took {:?}", started.elapsed());
}

// ============================================================================
// Command shape must not change the verdict
//
// Each test crosses ways of writing a command with payloads of known
// verdict, so a shape is only right if it blocks the dangerous payloads
// *and* allows the harmless ones.
// ============================================================================

/// Substitute every payload for `@` in every shape and check them all.
fn check_shapes(cfg: &Config, shapes: &[&str], payloads: &[(&str, bool)]) {
    let cases: Vec<(String, bool)> = shapes
        .iter()
        .flat_map(|shape| payloads.iter().map(move |(p, verdict)| (shape.replace('@', p), *verdict)))
        .collect();
    let cases: Vec<(&str, bool)> = cases.iter().map(|(c, v)| (c.as_str(), *v)).collect();
    check_bash(cfg, &cases);
}

#[test]
fn test_subshell_parens_are_not_part_of_arguments() {
    let shapes = [
        "(@)",
        "( @ )",
        "(@) 2>&1",
        "(@)2>&1 | tail -5",
        "(@) > out.txt",
        "(@) && ls",
        "(cd sub && @) 2>&1",
        "( (@) 2>&1 ) 2>&1",
        "if (@) 2>&1; then ls; fi",
        "f() (@) 2>&1",
    ];
    check_shapes(&config(false, &[]), &shapes, &[
        ("rm -rf /", DENY),
        ("cat /etc/passwd", DENY),
        ("cat /dev/null", ALLOW),
        ("cat a.txt", ALLOW),
    ]);
    check_shapes(&config(false, &[".env"]), &shapes, &[("cat .env", DENY), ("cat .envrc", ALLOW)]);
    // Quoted or escaped parens really are part of the name.
    check_shapes(&config(false, &[".env"]), &["@", "(@) 2>&1"], &[
        ("cat '.env)'", ALLOW),
        ("cat .env\\)", ALLOW),
        ("cat 'notes (1).txt'", ALLOW),
    ]);
}

#[test]
fn test_input_redirections_are_checked_like_output_ones() {
    let shapes = [
        "cat <@",
        "cat < @",
        "cat 0<@",
        "<@ cat",
        "cat <\"@\"",
        "cat <>@",
        "(cat <@)",
        "x=$(<@)",
        "while read -r l; do echo \"$l\"; done <@",
        "exec 3<@",
        "cd sub && cat <../@",
    ];
    let relative = [(".env", DENY), ("a.txt", ALLOW)];
    check_shapes(&config(false, &[".env"]), &shapes, &relative);
    let absolute = [("/etc/passwd", DENY), ("/dev/null", ALLOW)];
    check_shapes(&config(false, &[]), &shapes[..10], &absolute);
    check_shapes(&config(true, &[]), &shapes[..10], &absolute);
    // `<` forms that don't open a named file.
    check_bash(&config(true, &[]), &[
        ("cat <&3", ALLOW),
        ("exec 3<&-", ALLOW),
        ("cat <<< /etc/passwd", ALLOW),
        ("cat <<EOF\n/etc/passwd\nEOF", ALLOW),
        ("diff <(sort a) <(sort b)", ALLOW),
        ("while read -r l; do :; done < <(sort a)", ALLOW),
        ("echo 'a </etc/passwd'", ALLOW),
    ]);
}

#[test]
fn test_command_wrappers_are_transparent() {
    let shapes = [
        "@",
        "sudo @",
        "sudo -n -u root @",
        "env @",
        "env -i A=b @",
        "/usr/bin/env -u HOME @",
        "nohup @",
        "timeout 5 @",
        "timeout -k 1 --signal=KILL 5s @",
        "nice -n 10 @",
        "time -p @",
        "command @",
        "exec @",
        "stdbuf -oL @",
        "xargs -0 -n 1 @",
        "nohup timeout 5 nice @",
        "find . -type f -exec @ \\;",
    ];
    check_shapes(&config(false, &[]), &shapes, &[
        ("bash -c 'rm -rf /*'", DENY),
        ("/bin/sh -c 'cat /etc/passwd'", DENY),
        ("cat /etc/passwd", DENY),
        ("bash -c 'cat a.txt 2>/dev/null'", ALLOW),
        ("/bin/bash -lc 'ls src'", ALLOW),
        ("sed -n '/etc/p' a.txt", ALLOW),
    ]);
    check_shapes(&config(true, &[]), &shapes, &[("bash -c 'cat /tmp/x'", DENY), ("bash -c 'cat a.txt'", ALLOW)]);
}

#[test]
fn test_wrapper_options_are_still_checked() {
    check_bash(&config(false, &[]), &[
        ("env -C /etc cat passwd", DENY),
        ("sudo --chdir=/etc cat passwd", DENY),
        ("xargs -a /etc/passwd echo", DENY),
        ("env -C sub cat passwd", ALLOW),
    ]);
    // A script that shares a builtin's name is an ordinary command.
    check_bash(&config(false, &[]), &[("./export /etc/passwd", DENY), ("./export a.txt", ALLOW)]);
}

// ============================================================================
// Ways of spelling a path
// ============================================================================

/// Commands that read the path `@`.
const READERS: &[&str] = &["cat @", "head -5 @", "cat <@", "(cat @) 2>&1", "timeout 5 cat @", "base64 @"];

#[test]
fn test_globs_are_checked_by_what_they_match() {
    check_shapes(&config(false, &[".env"]), READERS, &[
        (".e*", DENY),
        (".en?", DENY),
        (".[e]nv", DENY),
        ("./.e*", DENY),
        ("s*/.e*", DENY),
        // Match nothing blocked: a plain `*` skips dotfiles.
        ("*", ALLOW),
        ("*.txt", ALLOW),
        ("sub/*", ALLOW),
        (".x*", ALLOW),
        ("'.e*'", ALLOW),
    ]);
    check_shapes(&config(false, &[]), READERS, &[("/et?/hosts", DENY), ("/us*/bin/env", DENY), ("/tm?/x", ALLOW)]);
}

#[test]
fn test_parameter_expansion_forms() {
    check_shapes(&config(false, &[]), READERS, &[
        ("${CLARG_UNSET:-/etc}/hosts", DENY),
        ("${CLARG_UNSET-/etc/hosts}", DENY),
        ("\"${CLARG_UNSET:-/etc}/hosts\"", DENY),
        ("${CLARG_UNSET:=/etc}/hosts", DENY),
        ("${CLARG_A:-${CLARG_B:-/etc}}/hosts", DENY),
        ("${CLARG_UNSET:-sub}/b.txt", ALLOW),
        ("'${CLARG_UNSET:-/etc}/hosts'", ALLOW),
    ]);
    check_shapes(&config(false, &[]), &["D=@; cat \"${D}/x\"", "D=@; cat ${D}/x", "D=@; cat ${D:-sub}/x"], &[
        ("/etc", DENY),
        ("sub", ALLOW),
    ]);
    // A known value wins over the default.
    check_bash(&config(false, &[]), &[("D=sub; cat ${D:-/etc}/x", ALLOW)]);
}

#[test]
fn test_letter_case_does_not_matter_when_the_filesystem_ignores_it() {
    // Same file under another spelling, exactly when the disk says so.
    let folds = Path::new("/USR").exists();
    check_shapes(&config(false, &[]), READERS, &[("/USR/bin/env", folds), ("/Usr2/x", ALLOW)]);
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("probe"), "").unwrap();
    let folds = tmp.path().join("PROBE").exists();
    check_shapes(&config(false, &[".env"]), READERS, &[(".ENV", folds), (".environment", ALLOW)]);
}

// ============================================================================
// Subshells don't leak their directory
// ============================================================================

#[test]
fn test_cd_in_a_subshell_ends_with_it() {
    let shapes = ["(cd @); ls ../etc", "(cd @ && ls) 2>&1; ls ../etc", "((cd @); ls); ls ../etc", "if (cd @); then ls ../etc; fi"];
    // From the project, `../etc` is a harmless sibling, whatever the subshell did.
    check_shapes(&config(false, &[]), &shapes, &[("/tmp", ALLOW), ("sub", ALLOW)]);
    check_bash(&config(false, &[]), &[
        // Still in effect inside it, and after a brace group.
        ("(cd /tmp; ls; ls ../etc)", DENY),
        ("(cd /tmp; (cd sub); ls ../etc)", DENY),
        ("{ cd /tmp; }; ls ../etc", DENY),
        ("cd /tmp; (cd sub); ls ../etc", DENY),
        ("(case x in a) cd /tmp;; esac; cd /tmp; ls ../etc)", DENY),
    ]);
    // `../` escapes the project again once the subshell is over.
    check_bash(&config(true, &[]), &[("(cd sub && ls ..); ls", ALLOW), ("(cd sub && ls ..); ls ..", DENY)]);
}

#[test]
fn test_text_after_a_finished_group_is_only_text() {
    check_shapes(&config(false, &[]), &["(@); echo /", "{ @; }; echo /", "if @; then @; fi; echo /", "f() { @; }; echo /"], &[
        ("ls", ALLOW),
        ("cat /etc/hosts", DENY),
    ]);
    check_bash(&config(false, &[]), &[
        ("if a; then for x in y; do ls; done; echo /; fi | xargs rm", DENY),
        ("(f() { ls; }; echo /) | xargs rm", DENY),
    ]);
}

// ============================================================================
// Paths carried by options, URLs and inline code
// ============================================================================

#[test]
fn test_paths_glued_to_options() {
    check_shapes(
        &config(false, &[]),
        &[
            "tar -C@ -czf a.tgz .",
            "tar --directory=@ -czf a.tgz .",
            "cp -t@ a.txt",
            "cp --target-directory=@ a.txt",
            "rg -f @/x src",
            "rg -f@/x src",
            "grep --file=@/x a.txt",
            "node --env-file=@/x a.js",
            "docker run -v @:/data img ls",
            "docker run --volume=@:/data img ls",
            "docker run --mount type=bind,src=@,dst=/data img",
        ],
        &[("/etc", DENY), ("/usr/x", DENY), ("/tmp/x", ALLOW)],
    );
    check_bash(&config(false, &[]), &[
        ("sort -t / -k2 a.txt", ALLOW),
        ("sort -t/ -k2 a.txt", ALLOW),
        ("rsync -a --exclude=/etc/x sub/ out/", ALLOW),
        ("rg -e /etc src", ALLOW),
    ]);
}

#[test]
fn test_file_urls_are_paths() {
    check_shapes(&config(false, &[]), &["curl @", "curl -s '@' -o out", "curl --url @", "git clone @"], &[
        ("file:///etc/passwd", DENY),
        ("file://localhost/etc/passwd", DENY),
        ("FILE:///%65tc/passwd", DENY),
        ("file:///tmp/x", ALLOW),
        ("https://example.com/etc/passwd", ALLOW),
    ]);
}

#[test]
fn test_inline_code_is_found_behind_versions_and_runners() {
    let shapes = [
        "python3 -c '@'",
        "python3.12 -c '@'",
        ".venv/bin/python -c '@'",
        "uv run python -c '@'",
        "uv run --with requests --no-project python3 -c '@'",
        "poetry run python -c '@'",
        "uv run python - <<'EOF'\n@\nEOF",
    ];
    check_shapes(&config(false, &[".env", "credentials.json"]), &shapes, &[
        ("open(\"/etc/passwd\")", DENY),
        ("open(\".env\")", DENY),
        ("open(\"sub/credentials.json\")", DENY),
        ("open(\"a.txt\")", ALLOW),
        ("print(\"x.env.y\")", ALLOW),
        ("print(10 / 2)", ALLOW),
    ]);
}

// ============================================================================
// Arguments that aren't local paths
// ============================================================================

#[test]
fn test_arithmetic_is_not_the_filesystem_root() {
    check_bash(&config(false, &[]), &[
        ("qalc 10 / 2", ALLOW),
        ("qalc '10 / 2'", ALLOW),
        ("x=$(expr 10 / 2)", ALLOW),
        ("if (( a / b > 2 )); then ls; fi", ALLOW),
        ("qalc -f /etc/passwd", DENY),
        ("qalc 1 / 2; ls /", DENY),
        ("expr 1 + /*", DENY),
        ("(( a / b )); ls /", DENY),
        ("((ls /) )", DENY),
    ]);
}

#[test]
fn test_patterns_messages_and_programs_are_text() {
    check_shapes(
        &config(false, &[]),
        &[
            "git commit -m '@ parsing'",
            "git commit -am '@'",
            "git commit --message='@'",
            "git log --grep '@'",
            "git grep -n '@'",
            "git grep '@' -- src",
            "gh pr create --title '@' --body '@ x'",
            "awk '@/ {print}' a.txt",
            "awk -F: '@/{print $1}' a.txt",
            "find . -path '@/*'",
            "find . -not -path '@/*' -name x",
        ],
        &[("/etc", ALLOW), ("/usr/bin", ALLOW)],
    );
    check_bash(&config(false, &[]), &[
        ("git -C /etc commit -m x", DENY),
        ("git commit -F /etc/passwd", DENY),
        ("git grep x -- /etc", DENY),
        ("git diff --no-index a.txt /etc/passwd", DENY),
        ("gh pr create --body-file /etc/passwd", DENY),
        ("awk '{print}' /etc/passwd", DENY),
        ("awk -f /etc/x a.txt", DENY),
        ("awk -f prog.awk /etc/passwd", DENY),
        ("awk 'BEGIN { while ((getline l < \"/etc/passwd\") > 0) print l }'", DENY),
        ("awk '{ print > \"/etc/x\" }' a.txt", DENY),
        ("find . -newer /etc/passwd", DENY),
        ("find /etc -path '*x*'", DENY),
    ]);
    check_bash(&config(false, &[".env"]), &[("awk 1 .env", DENY), ("git show HEAD -- .env", DENY)]);
}

#[test]
fn test_paths_on_another_machine_are_not_local() {
    let shapes = [
        "ssh host @",
        "ssh -p 22 -o A=b -l me host @",
        "docker exec c @",
        "docker exec -it -w /usr/src -e A=b c @",
        "docker run --rm -w /usr/src/app --name x img @",
        "docker compose exec -T web @",
        "kubectl exec -n ns pod -- @",
    ];
    check_shapes(&config(false, &[]), &shapes, &[
        ("cat /etc/hosts", ALLOW),
        ("ls /", ALLOW),
        // Too destructive to wave through anywhere.
        ("rm -rf /", DENY),
        ("sudo rm -rf /etc", DENY),
        // Redirections happen on this machine.
        ("cat x > /etc/hosts", DENY),
    ]);
    check_bash(&config(false, &[]), &[
        ("ssh localhost cat /etc/passwd", DENY),
        ("ssh -i /etc/key host ls", DENY),
        ("docker run --env-file /etc/x img", DENY),
        ("docker cp c:/etc/hosts /etc/hosts", DENY),
        ("docker build -f /etc/Dockerfile .", DENY),
        ("gh api /", ALLOW),
        ("gh api /etc/x --jq '.a'", ALLOW),
        ("gh api /x --input /etc/passwd", DENY),
        ("gh api /x -F body=@/etc/passwd", DENY),
    ]);
}

#[test]
fn test_existence_checks_may_name_system_paths() {
    let checks = [
        "which @", "which -a @", "/usr/bin/which @", "type @", "command -v @", "command -V @",
        "test -f @", "[ -x @ ]", "[[ -e @ ]]", "[ ! -d @ ] || ls", "if [ -r @ ]; then ls; fi",
    ];
    let system = [("/usr/bin/env", ALLOW), ("/etc/hosts", ALLOW)];
    check_shapes(&config(false, &[]), &checks, &system);
    // Only `no_system_dirs` is relaxed.
    check_shapes(&config(false, &[]), &checks, &[("/", DENY), ("/*", DENY), ("/etc/*", DENY)]);
    check_shapes(&config(true, &[]), &checks, &[("/usr/bin/env", DENY)]);
    check_shapes(&config(false, &[".env"]), &checks, &[(".env", DENY)]);
    // Only the check itself: not what runs next to it, nor lookalikes.
    let others = [
        "[ -f @ ] && cat @", "[ -n \"$(cat @)\" ]", "[ -f a.txt ] > @", "which ls; cat @",
        "./test @", "bin/which @", "command cat @",
    ];
    check_shapes(&config(false, &[]), &others, &[("/etc/hosts", DENY), ("a.txt", ALLOW)]);
}
