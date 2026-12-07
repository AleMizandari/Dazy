mod admin;
mod cmd;
mod doctor;
mod fleet;
mod host;
mod install;
mod paths;
mod release;
mod service;
mod settings;
mod setup;
mod slot;
mod tune;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(version, about = "Installs and runs Dazy on this machine")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Install or upgrade to the release this program came with, without dropping connections
    Install {
        /// An unpacked release, if not the folder this program is in
        #[arg(long)]
        from: Option<PathBuf>,
    },
    /// Apply a changed configuration without dropping connections
    Reload,
    /// Go back to the release that served before the last upgrade
    Rollback,
    /// What is running
    Status,
    /// Check that this machine can run Dazy
    Doctor,
    /// Apply the kernel and network card settings (done at install and at every boot)
    Tune,
    /// Work with other Dazy servers: shared bans and IP lookups
    #[command(subcommand)]
    Fleet(FleetCommand),
    /// Remove Dazy and put the kernel settings back
    Uninstall {
        /// Also remove the configuration, learned state and cache
        #[arg(long)]
        purge: bool,
    },
}

#[derive(Subcommand)]
enum FleetCommand {
    /// Start a fleet with this server, and invite the next
    Init {
        #[arg(long, default_value_t = waf_fleet::DEFAULT_PORT)]
        port: u16,
    },
    /// Invite another server
    Invite,
    /// Join the fleet of the server that invited this one
    Join {
        /// The inviting server, as the invitation printed it
        address: String,
        token: String,
        #[arg(long, default_value_t = waf_fleet::DEFAULT_PORT)]
        port: u16,
    },
    /// The other servers, and which are connected
    Status,
    /// Leave the fleet
    Leave,
    /// Take another server out of the fleet, such as one that was taken over
    Remove { id: String },
}

fn own_folder() -> Result<PathBuf, String> {
    let program = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(program.parent().expect("a program is in a folder").to_path_buf())
}

fn run(command: Command) -> Result<(), String> {
    if !matches!(command, Command::Status | Command::Doctor) {
        host::require_root()?;
    }
    match command {
        Command::Install { from } => install::install(&from.map_or_else(own_folder, Ok)?),
        Command::Reload => install::reload(),
        Command::Rollback => install::rollback(),
        Command::Status => install::status(),
        Command::Doctor => doctor::run(),
        Command::Tune => tune::apply(),
        Command::Fleet(FleetCommand::Init { port }) => fleet::init(port),
        Command::Fleet(FleetCommand::Invite) => fleet::invite(),
        Command::Fleet(FleetCommand::Join { address, token, port }) => fleet::join(&address, &token, port),
        Command::Fleet(FleetCommand::Status) => fleet::status(),
        Command::Fleet(FleetCommand::Leave) => fleet::leave(),
        Command::Fleet(FleetCommand::Remove { id }) => fleet::remove(&id),
        Command::Uninstall { purge } => install::uninstall(purge),
    }
}

fn main() {
    // SAFETY: restores the default before any output; a closed pipe then ends the program quietly
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    if let Err(e) = run(Cli::parse().command) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
