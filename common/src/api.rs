use std::collections::HashMap;

use anyhow::Context;
use reqwest::blocking::Client;

use crate::{api::types::UserRepresentation, config::Config, token};

pub fn get_users<T, F>(
    config: &Config,
    query_parameters: HashMap<&str, T>,
    debug_log: F,
) -> anyhow::Result<Vec<UserRepresentation>>
where
    T: serde::Serialize + Sized,
    F: FnOnce(String),
{
    let token = token::get_client_access_token(
        &config.token_url,
        &config.client_id,
        &config.client_secret,
    )?;

    let client = Client::new();

    if cfg!(debug_assertions) {
        let res = client
            .get(format!("{}/realms/{}/users", config.api_url, config.realm))
            .bearer_auth(&token)
            .query(&query_parameters)
            .send()
            .context("Failed to get user list")?;
        debug_log(res.text().unwrap());
    }

    let res = client
        .get(format!("{}/realms/{}/users", config.api_url, config.realm))
        .bearer_auth(token)
        .query(&query_parameters)
        .send()
        .context("Failed to get user list")?;

    Ok(res.json::<Vec<UserRepresentation>>()?)
}

pub mod types {
    use std::collections::HashMap;

    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize, Clone, Debug)]
    #[serde(rename_all = "camelCase")]
    pub struct UserRepresentation {
        pub id: String,
        pub username: String,
        pub first_name: String,
        pub last_name: String,
        pub attributes: HashMap<String, Vec<String>>,

        #[serde(flatten)]
        pub _the_rest: HashMap<String, serde_json::Value>,
    }
}
