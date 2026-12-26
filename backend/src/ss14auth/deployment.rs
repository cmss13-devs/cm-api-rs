use super::*;
use rocket::response::status::Custom;
use serde_json::{Value, json};

/// Existing CM13 installations can continue to run with the broker disabled.
pub fn validate_config(config: &Config) -> Result<(), &'static str> {
    let Some(cfg) = &config.ss14auth else {
        return Ok(());
    };
    let auth = config.authentik.as_ref().ok_or("Authentik is required")?;
    if auth.token.trim().is_empty() {
        return Err("missing Authentik service token");
    }
    if cfg.allowed_server_ips.is_empty() {
        return Err("set allowed_server_ips to the game server or MultiAuthProxy addresses");
    }
    if !cfg.trust.is_finite() || !(0.0..=1.0).contains(&cfg.trust) {
        return Err("trust must be between zero and one");
    }
    for raw in [
        Some(&auth.base_url),
        cfg.userinfo_url.as_ref(),
        cfg.profile_url.as_ref(),
        cfg.wizden_url.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        let url = reqwest::Url::parse(raw).map_err(|_| "invalid provider URL")?;
        let local_test =
            cfg!(debug_assertions) && url.scheme() == "http" && url.host_str() == Some("127.0.0.1");
        if (url.scheme() != "https" && !local_test)
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("use HTTPS provider URLs without credentials, query strings or fragments");
        }
    }
    Ok(())
}

// Validate the installed columns, even on empty tables. No ticket or account data
// leaves the database. No external provider requests are made by health probes.
async fn check_schema(db: &mut sqlx::MySqlConnection) -> Result<bool, sqlx::Error> {
    for stmt in [
        "SELECT ckey,source,ss14_user_id,cm_user_id,pending_user_id,suspended,user_name,
         profile_created_at,last_login_at,next_check_at,created_at FROM ss14_identities LIMIT 0",
        "SELECT digest,ss14_user_id,user_name,ckey,created_at FROM ss14_launch_tickets LIMIT 0",
        "SELECT hash,ss14_user_id,user_name,ckey,hwid,created_at FROM ss14_sessions LIMIT 0",
        "SELECT ss14_user_id,old_name,changed_at FROM ss14_name_history LIMIT 0",
        "SELECT token,steam_id,expires_at FROM steam_tokens LIMIT 0",
    ] {
        sqlx::query(stmt).execute(&mut *db).await?;
    }
    Ok(
        sqlx::query("SELECT 1 FROM ss14_identities WHERE cm_user_id IS NULL LIMIT 1")
            .fetch_optional(&mut *db)
            .await?
            .is_none(),
    )
}

#[utoipa::path(
    get, path = "/api/ss14auth/ready", tag = "SS14 Auth",
    responses(
        (status=200, description="Broker enabled and database schema available"),
        (status=503, description="Disabled, incomplete schema, unbound legacy identities or unavailable database"),
    )
)]
#[get("/ready")]
pub async fn ready(config: &State<Config>, db: Option<Connection<Cmapi>>) -> Custom<Json<Value>> {
    let ok = match db {
        Some(mut db) if config.ss14auth.is_some() => check_schema(&mut db).await.unwrap_or(false),
        _ => false,
    };
    Custom(
        if ok {
            Status::Ok
        } else {
            Status::ServiceUnavailable
        },
        Json(json!({"ready":ok})),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_enabled_settings_only() {
        let mut cfg = Config::default();
        assert!(validate_config(&cfg).is_ok());
        cfg.ss14auth = Some(serde_json::from_value(json!({})).unwrap());
        assert!(validate_config(&cfg).is_err());
        cfg.authentik = Some(
            serde_json::from_value(json!({
                "base_url":"https://login.example.org","token":"fixture"
            }))
            .unwrap(),
        );
        assert!(validate_config(&cfg).is_err());
        cfg.ss14auth
            .as_mut()
            .unwrap()
            .allowed_server_ips
            .push("127.0.0.1".parse().unwrap());
        assert!(validate_config(&cfg).is_ok());
        cfg.ss14auth.as_mut().unwrap().profile_url = Some("http://unsafe.example.org".into());
        assert!(validate_config(&cfg).is_err());
    }
}
