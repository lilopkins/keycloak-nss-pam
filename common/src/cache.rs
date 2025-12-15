use std::fs;

use serde::{Deserialize, Serialize};

pub const CACHE_PATH: &str = "/var/cache/auth_keycloak.toml";

#[derive(Serialize, Deserialize, Default)]
pub struct Cache {
    pub user: Vec<User>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct User {
    pub uid: libc::uid_t,
    pub username: String,
    pub name: String,
    pub gid: libc::uid_t,
    pub home_dir: String,
    pub shell: String,
}

pub fn cache() -> Option<Cache> {
    if let Ok(data) = fs::read_to_string(CACHE_PATH) {
        toml::from_str(&data).ok()
    } else {
        None
    }
}
