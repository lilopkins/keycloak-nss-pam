use std::{fs, os::unix::fs::PermissionsExt};

use libnss::passwd::Passwd;

pub use common::cache::*;

pub trait ToFromPasswd {
    fn from_passwd(passwd: &Passwd) -> Self;
    fn as_passwd(&self) -> Passwd;
}

impl ToFromPasswd for User {
    fn from_passwd(passwd: &Passwd) -> Self {
        User {
            uid: passwd.uid,
            username: passwd.name.clone(),
            gid: passwd.gid,
            home_dir: passwd.dir.clone(),
            name: passwd.gecos.clone(),
            shell: passwd.shell.clone(),
        }
    }

    fn as_passwd(&self) -> Passwd {
        Passwd {
            uid: self.uid,
            gecos: self.name.clone(),
            name: self.username.clone(),
            gid: self.gid,
            passwd: "x".to_string(),
            dir: self.home_dir.clone(),
            shell: self.shell.clone(),
        }
    }
}

pub fn update_cache(users: &[User]) {
    let mut cache = cache().unwrap_or_default();
    for user in users {
        // Remove this UID
        let mut new_users = cache
            .user
            .into_iter()
            .filter(|u| u.uid != user.uid)
            .collect::<Vec<_>>();

        // Add this user back
        new_users.push(user.clone());

        // Continue
        cache.user = new_users;
    }
    let toml = toml::to_string_pretty(&cache).unwrap();
    let _ = fs::write(CACHE_PATH, toml);
    let _ = fs::set_permissions(CACHE_PATH, fs::Permissions::from_mode(0o644));
}
