mod acme;
mod admin;
mod agent;
mod cmd;
mod conf;
mod dashboard;
mod doctor;
mod fleet;
mod host;
mod install;
mod paths;
mod release;
mod service;
mod settings;
mod setup;
mod shared;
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
    /// The fleet's shared settings: sites, rules, protection
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Who may use the dashboard and the API
    #[command(subcommand)]
    Dashboard(DashboardCommand),
    /// Runs this server's part of the fleet's shared configuration (started by systemd)
    #[command(hide = true)]
    Agent,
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

#[derive(Subcommand)]
enum ConfigCommand {
    /// Make this server's settings the fleet's first version
    Init,
    /// Print the current version, or another
    Show {
        #[arg(long)]
        version: Option<u64>,
        /// The rules instead of the settings
        #[arg(long)]
        rules: bool,
    },
    /// Change the settings (or --rules) in $EDITOR, and save them for the whole fleet
    Edit {
        #[arg(long)]
        rules: bool,
        #[arg(short, long, default_value = "")]
        message: String,
    },
    /// Save the settings (or --rules) from a file for the whole fleet; it starts from what `show` printed
    Apply {
        file: PathBuf,
        #[arg(long)]
        rules: bool,
        /// The version the file was made from, if its first line does not say
        #[arg(long)]
        base: Option<u64>,
        #[arg(short, long, default_value = "")]
        message: String,
    },
    /// The shared files: certificates, keys
    Files,
    /// Add or replace a file the settings name as "file:NAME", such as a certificate
    SetFile {
        name: String,
        path: PathBuf,
        #[arg(short, long, default_value = "")]
        message: String,
    },
    /// Remove a shared file
    RemoveFile {
        name: String,
        #[arg(short, long, default_value = "")]
        message: String,
    },
    /// The versions, newest first
    History,
    /// What changed between two versions (the second is the current one if left out)
    Diff { from: u64, to: Option<u64> },
    /// Make an earlier version current again
    Rollback { version: u64 },
    /// Which version each server runs
    Status,
    /// When more than half of the servers are lost for good: go on with this one alone
    Force,
    /// On a server left out by `force`: take the fleet's configuration again
    Reset,
}

#[derive(Subcommand)]
enum DashboardCommand {
    /// Invite someone: they set their own password and second factor with the token
    Invite {
        name: String,
        /// owner, admin or viewer
        #[arg(long, default_value = "owner")]
        role: String,
    },
    /// Start a user over: password, second factors, sessions and keys go, and a new invitation is made
    Reset { name: String },
    /// Let a user locked out by failed sign-ins in again
    Unlock { name: String },
    /// The users
    Users,
}

fn own_folder() -> Result<PathBuf, String> {
    let program = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(program.parent().expect("a program is in a folder").to_path_buf())
}

fn run(command: Command) -> Result<(), String> {
    if !matches!(command, Command::Status | Command::Doctor | Command::Agent) {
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
        Command::Config(command) => config(command),
        Command::Dashboard(DashboardCommand::Invite { name, role }) => dashboard::invite(&name, &role),
        Command::Dashboard(DashboardCommand::Reset { name }) => dashboard::reset(&name),
        Command::Dashboard(DashboardCommand::Unlock { name }) => dashboard::unlock(&name),
        Command::Dashboard(DashboardCommand::Users) => dashboard::users(),
        Command::Agent => agent::run(),
        Command::Uninstall { purge } => install::uninstall(purge),
    }
}

fn config(command: ConfigCommand) -> Result<(), String> {
    match command {
        ConfigCommand::Init => conf::init(),
        ConfigCommand::Show { version, rules } => conf::show(version, rules),
        ConfigCommand::Edit { rules, message } => conf::edit(rules, &message),
        ConfigCommand::Apply { file, rules, base, message } => conf::apply(&file, base, rules, &message),
        ConfigCommand::Files => conf::files(),
        ConfigCommand::SetFile { name, path, message } => conf::set_file(&name, Some(&path), &message),
        ConfigCommand::RemoveFile { name, message } => conf::set_file(&name, None, &message),
        ConfigCommand::History => conf::history(),
        ConfigCommand::Diff { from, to } => conf::diff(from, to),
        ConfigCommand::Rollback { version } => conf::rollback(version),
        ConfigCommand::Status => conf::status(),
        ConfigCommand::Force => conf::force(),
        ConfigCommand::Reset => conf::reset(),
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
