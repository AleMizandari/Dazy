//! `dazy dashboard`: users, from a server's root account, which stays the final say.

use crate::agent::{ask, Ask};
use waf_control::admin::Role;

fn role(name: &str) -> Result<Role, String> {
    match name {
        "owner" => Ok(Role::Owner),
        "admin" => Ok(Role::Admin),
        "viewer" => Ok(Role::Viewer),
        other => Err(format!("{other}: a role is owner, admin or viewer")),
    }
}

fn print_invite(answer: &serde_json::Value) {
    println!("Invitation for {} ({}), good for 24 hours and once:\n", answer["name"].as_str().unwrap_or("?"), answer["role"].as_str().unwrap_or("?"));
    println!("  {}\n", answer["token"].as_str().unwrap_or("?"));
    println!("They set their password and authenticator app with it on the dashboard's sign-in page.");
}

pub fn invite(name: &str, role_name: &str) -> Result<(), String> {
    print_invite(&ask(&Ask::Invite { name: name.into(), role: Some(role(role_name)?), reset: false })?);
    Ok(())
}

pub fn reset(name: &str) -> Result<(), String> {
    let answer = ask(&Ask::Invite { name: name.into(), role: None, reset: true })?;
    println!("{name}'s password, second factors, sessions and keys are gone.");
    print_invite(&answer);
    Ok(())
}

pub fn unlock(name: &str) -> Result<(), String> {
    ask(&Ask::Unlock { name: name.into() })?;
    println!("{name} may sign in again.");
    Ok(())
}

pub fn users() -> Result<(), String> {
    let users = ask(&Ask::Users)?;
    let now = waf_api::now();
    for user in users.as_array().into_iter().flatten() {
        let state = if user["locked_until"].as_u64().unwrap_or(0) > now {
            "locked"
        } else if user["active"] == true {
            "active"
        } else if user["invited_until"].as_u64().unwrap_or(0) > now {
            "invited"
        } else {
            "invitation expired"
        };
        println!("{:<32} {:<7} {state}", user["name"].as_str().unwrap_or("?"), user["role"].as_str().unwrap_or("?"));
    }
    Ok(())
}
