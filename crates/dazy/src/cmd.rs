//! Running other programs.

use std::process::{Command, Output};

fn execute(program: &str, args: &[&str]) -> Result<Output, String> {
    Command::new(program).args(args).output().map_err(|e| format!("{program}: {e}"))
}

/// Standard output, trimmed; an error carrying standard error when the program fails.
pub fn checked(command: &mut Command) -> Result<String, String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let out = command.output().map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(format!("{program}: {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

pub fn output(program: &str, args: &[&str]) -> Result<String, String> {
    checked(Command::new(program).args(args))
}

pub fn run(program: &str, args: &[&str]) -> Result<(), String> {
    output(program, args).map(drop)
}

pub fn succeeds(program: &str, args: &[&str]) -> bool {
    execute(program, args).is_ok_and(|out| out.status.success())
}

pub fn installed(program: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
}
