//! Account ownership is established by Authentik. The public Wizden lookup is
//! used for display only, and can never create or change a link.
use super::*;
use crate::authentik::{self, AuthentikUserDetailed, UserOAuthSourceConnection};
use crate::utils::normalize_uuid;
use rocket_db_pools::Database;
use std::time::Duration;

type ResultOf<T> = Result<T, (Status, Json<Ss14AuthError>)>;

pub(super) fn invalid() -> (Status, Json<Ss14AuthError>) {
    error(Status::Unauthorized, "invalid_account", "Sign in again")
}
pub(super) fn missing() -> (Status, Json<Ss14AuthError>) {
    error(Status::NotFound, "not_found", "No active CM14 identity")
}
fn unavailable() -> (Status, Json<Ss14AuthError>) {
    error(
        Status::BadGateway,
        "provider_unavailable",
        "Unable to verify account with the identity provider",
    )
}
fn conflict() -> (Status, Json<Ss14AuthError>) {
    error(
        Status::Conflict,
        "identity_conflict",
        "Account ownership needs review",
    )
}
fn migration() -> (Status, Json<Ss14AuthError>) {
    error(
        Status::Locked,
        "migration_required",
        "Existing CM14 progress requires staff review",
    )
}
fn revoked() -> (Status, Json<Ss14AuthError>) {
    error(
        Status::Gone,
        "link_changed",
        "Reconnect the original SS14 account",
    )
}

fn client() -> ResultOf<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| unavailable())
}

fn uuid(value: &str) -> ResultOf<String> {
    normalize_uuid(value)
        .filter(|s| s != "00000000-0000-0000-0000-000000000000")
        .ok_or_else(invalid)
}

fn linked_uuid(pk: i64, sources: &[UserOAuthSourceConnection]) -> ResultOf<Option<String>> {
    if sources.iter().any(|s| s.user != pk) {
        return Err(conflict());
    }
    let mut matches = sources.iter().filter(|s| s.source.slug == "ss14");
    let linked = matches.next().map(|s| uuid(&s.identifier)).transpose()?;
    if matches.next().is_some() {
        return Err(conflict());
    }
    Ok(linked)
}

struct Account {
    owner: String,
    ckey: String,
    linked: Option<String>,
    name: String,
}

async fn account(
    config: &Config,
    user: AuthentikUserDetailed,
    steam: Option<&str>,
) -> ResultOf<Account> {
    if !user.is_active {
        return Err(invalid());
    }
    let owner = uuid(user.uuid.as_deref().ok_or_else(invalid)?)?;
    let auth = config.authentik.as_ref().ok_or_else(unavailable)?;
    let sources = authentik::get_user_oauth_sources(&client()?, auth, user.pk)
        .await
        .map_err(|_| unavailable())?;
    let linked = linked_uuid(user.pk, &sources)?;
    if let Some(id) = steam {
        if !sources.iter().any(|s| {
            s.source.slug == "steam"
                && authentik::parse_steam_id(&s.identifier).as_deref() == Some(id)
        }) {
            return Err(invalid());
        }
    }
    let ckey = user.attributes["ckey"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| owner.replace('-', ""), str::to_ascii_lowercase);
    if ckey.len() > 64 || !ckey.is_ascii() {
        return Err(invalid());
    }
    let name = ss14_username(
        user.attributes["ckey"].as_str(),
        Some(&user.username),
        &owner,
    );
    Ok(Account {
        owner,
        ckey,
        linked,
        name,
    })
}

async fn by_uuid(config: &Config, id: &str) -> ResultOf<Account> {
    let auth = config.authentik.as_ref().ok_or_else(unavailable)?;
    let user = authentik::get_user_by_uuid(&client()?, auth, id)
        .await
        .map_err(|_| unavailable())?;
    let result = account(config, user, None).await?;
    if result.owner != id {
        return Err(invalid());
    }
    Ok(result)
}

async fn authenticated_account(
    config: &Config,
    ss14: &Ss14AuthConfig,
    db: &mut Connection<Cmapi>,
    token: &str,
) -> ResultOf<Account> {
    if let Some(token) = token.strip_prefix("steam:") {
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let steam = crate::token::validate_token(db, token)
            .await
            .map_err(|_| invalid())?;
        let auth = config.authentik.as_ref().ok_or_else(unavailable)?;
        let user = authentik::get_user_by_attribute(&client()?, auth, "steam_id", &steam)
            .await
            .map_err(|_| unavailable())?;
        if user.attributes["steam_id"].as_str() != Some(&steam) {
            return Err(invalid());
        }
        account(config, user, Some(&steam)).await
    } else {
        if token.starts_with("cm14_") {
            return Err(invalid());
        }
        let info = fetch_userinfo(&userinfo_url(config, ss14)?, token).await?;
        by_uuid(config, &uuid(&info.sub)?).await
    }
}

pub(super) async fn inspect(
    config: &Config,
    cfg: &Ss14AuthConfig,
    db: &mut Connection<Cmapi>,
    sub: Option<String>,
    token: Option<String>,
) -> ResultOf<LinkStatus> {
    let a = if let Some(token) = token {
        authenticated_account(config, cfg, db, &token).await?
    } else {
        by_uuid(config, &uuid(&sub.ok_or_else(invalid)?)?).await?
    };
    let id = a.linked.ok_or_else(|| {
        error(
            Status::PreconditionRequired,
            "link_required",
            "Link Space Station 14 in CM account settings",
        )
    })?;
    let registered: Option<(String, String, bool)> = sqlx::query_as(
        "SELECT ss14_user_id,CAST(source AS CHAR),suspended FROM ss14_identities
         WHERE cm_user_id=?",
    )
    .bind(&a.owner)
    .fetch_optional(&mut ***db)
    .await
    .map_err(storage_error)?;
    if let Some((current, source, suspended)) = &registered {
        if source == "cm" {
            return Err(migration());
        }
        if current != &id || *suspended {
            return Err(conflict());
        }
    }
    let conflict_row = sqlx::query(
        "SELECT 1 FROM ss14_identities WHERE cm_user_id IS NULL OR
         (cm_user_id<>? AND (ss14_user_id=? OR pending_user_id=? OR ckey=?)) LIMIT 1",
    )
    .bind(&a.owner)
    .bind(&id)
    .bind(&id)
    .bind(&a.ckey)
    .fetch_optional(&mut ***db)
    .await
    .map_err(storage_error)?;
    if conflict_row.is_some() {
        return Err(conflict());
    }
    let p = profile(cfg, &id).await?;
    Ok(LinkStatus {
        user_id: id,
        user_name: p.user_name,
        registered: registered.is_some(),
    })
}

pub(super) async fn account_for_token(
    config: &Config,
    ss14: &Ss14AuthConfig,
    db: &mut Connection<Cmapi>,
    token: &str,
    create_cm: bool,
) -> ResultOf<(Identity, String)> {
    let account = authenticated_account(config, ss14, db, token).await?;
    let identity = resolve(db, ss14, &account, create_cm).await?;
    let name = identity.user_name.clone();
    Ok((identity, name))
}

fn valid_name(s: &str) -> bool {
    (MIN_USERNAME_LENGTH..=MAX_USERNAME_LENGTH).contains(&s.len())
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
    user_id: String,
    user_name: String,
    created_time: chrono::DateTime<chrono::Utc>,
}

async fn profile(cfg: &Ss14AuthConfig, id: &str) -> ResultOf<Profile> {
    let base = cfg
        .profile_url
        .as_deref()
        .unwrap_or("https://auth.spacestation14.com/")
        .trim_end_matches('/');
    let url =
        reqwest::Url::parse(&format!("{base}/api/query/userid")).map_err(|_| unavailable())?;
    if url.scheme() != "https" && !(cfg!(debug_assertions) && url.host_str() == Some("127.0.0.1")) {
        return Err(unavailable());
    }
    let p: Profile = client()?
        .get(url)
        .query(&[("userid", id)])
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| unavailable())?
        .json()
        .await
        .map_err(|_| unavailable())?;
    if uuid(&p.user_id)? != id || !valid_name(&p.user_name) {
        return Err(unavailable());
    }
    Ok(p)
}

// A changed source never moves gameplay records automatically. Lock the old
// login and expire issued credentials before making the pair reviewable.
async fn suspend(
    db: &mut Connection<Cmapi>,
    owner: &str,
    id: &str,
    pending: Option<&str>,
) -> ResultOf<()> {
    let mut tx = db.begin().await.map_err(storage_error)?;
    sqlx::query("UPDATE ss14_identities SET suspended=TRUE, last_login_at=NULL WHERE cm_user_id=? AND ss14_user_id=?")
        .bind(owner).bind(id).execute(&mut *tx).await.map_err(storage_error)?;
    for sql in [
        "DELETE FROM ss14_launch_tickets WHERE ss14_user_id=?",
        "DELETE FROM ss14_sessions WHERE ss14_user_id=?",
    ] {
        sqlx::query(sql)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(storage_error)?;
    }
    tx.commit().await.map_err(storage_error)?;
    if let Some(target) = pending {
        // Keep the first requested pair until review, including after an unlink.
        // Only a fresh verified launch for that exact pair renews the proof.
        let mut tx = db.begin().await.map_err(storage_error)?;
        let in_use = sqlx::query("SELECT 1 FROM ss14_identities WHERE ss14_user_id=? FOR UPDATE")
            .bind(target)
            .fetch_optional(&mut *tx)
            .await
            .map_err(storage_error)?;
        if in_use.is_some() {
            return Err(conflict());
        }
        let updated = sqlx::query(
            "UPDATE ss14_identities SET pending_user_id=?,last_login_at=NOW()
             WHERE cm_user_id=? AND ss14_user_id=? AND suspended AND source='cm'
             AND (pending_user_id IS NULL OR pending_user_id=?)",
        )
        .bind(target)
        .bind(owner)
        .bind(id)
        .bind(target)
        .execute(&mut *tx)
        .await
        .map_err(|_| conflict())?;
        if updated.rows_affected() != 1 {
            return Err(conflict());
        }
        tx.commit().await.map_err(storage_error)?;
    }
    Ok(())
}

pub(crate) async fn revoke_link(db: &mut Connection<Cmapi>, owner: &str) -> ResultOf<()> {
    let owner = uuid(owner)?;
    let id: Option<String> = sqlx::query_scalar(
        "SELECT ss14_user_id FROM ss14_identities WHERE cm_user_id=?
         AND (source='wizden' OR pending_user_id IS NOT NULL)",
    )
    .bind(&owner)
    .fetch_optional(&mut ***db)
    .await
    .map_err(storage_error)?;
    if let Some(id) = id {
        suspend(db, &owner, &id, None).await?;
    }
    Ok(())
}

async fn resolve(
    db: &mut Connection<Cmapi>,
    cfg: &Ss14AuthConfig,
    a: &Account,
    create: bool,
) -> ResultOf<Identity> {
    let existing: Option<(String, String, bool, Option<String>)> = sqlx::query_as(
        "SELECT ss14_user_id,CAST(source AS CHAR),suspended,user_name
         FROM ss14_identities WHERE cm_user_id=?",
    )
    .bind(&a.owner)
    .fetch_optional(&mut ***db)
    .await
    .map_err(storage_error)?;
    if let Some((id, source, suspended, stored)) = existing {
        if source == "cm" && (a.linked.is_some() || suspended) {
            suspend(db, &a.owner, &id, a.linked.as_deref()).await?;
            return Err(migration());
        }
        if source == "wizden" && a.linked.as_deref() != Some(&id) {
            suspend(db, &a.owner, &id, None).await?;
            return Err(revoked());
        }
        let (name, created) = if source == "cm" {
            (a.name.clone(), None)
        } else if let Some(name) = stored.filter(|_| !suspended) {
            (name, None)
        } else {
            let p = profile(cfg, &id).await?;
            (p.user_name, Some(p.created_time))
        };
        // A pending migration can only be finalized by the offline tool.
        sqlx::query("UPDATE ss14_identities SET ckey=?,user_name=IF(source='cm' OR user_name IS NULL OR suspended,?,user_name),
            profile_created_at=COALESCE(?,profile_created_at),
            next_check_at=IF(next_check_at IS NULL OR suspended,NOW()+INTERVAL 1 DAY,next_check_at),
            last_login_at=NOW(),suspended=FALSE
            WHERE cm_user_id=? AND ss14_user_id=? AND suspended=? AND pending_user_id IS NULL")
            .bind(&a.ckey).bind(name).bind(created).bind(&a.owner).bind(&id).bind(suspended)
            .execute(&mut ***db).await.map_err(|_|conflict())?;
    } else {
        let (id, name, created, source) = match &a.linked {
            Some(id) => {
                let p = profile(cfg, id).await?;
                (id.clone(), p.user_name, Some(p.created_time), "wizden")
            }
            None if create => (cm_identity_id(&a.owner), a.name.clone(), None, "cm"),
            None => {
                return Err(error(
                    Status::PreconditionRequired,
                    "link_required",
                    "Link SS14 or explicitly choose a new CM profile",
                ));
            }
        };
        // Bind legacy rows offline first. A renamed, unbound account must never
        // accidentally start a second history or take a pending destination.
        let mut tx = db.begin().await.map_err(storage_error)?;
        if sqlx::query("SELECT 1 FROM ss14_identities WHERE cm_user_id IS NULL OR pending_user_id=? LIMIT 1 FOR UPDATE")
            .bind(&id).fetch_optional(&mut *tx).await.map_err(storage_error)?.is_some() {
            return Err(conflict());
        }
        sqlx::query("INSERT INTO ss14_identities(cm_user_id,ckey,ss14_user_id,source,user_name,profile_created_at,last_login_at,next_check_at)
            VALUES(?,?,?,?,?,?,NOW(),NOW()+INTERVAL 1 DAY)")
            .bind(&a.owner).bind(&a.ckey).bind(id).bind(source).bind(name).bind(created)
            .execute(&mut *tx).await.map_err(|_|conflict())?;
        tx.commit().await.map_err(storage_error)?;
    }
    let identity = find_identity(db, "cm_user_id", &a.owner)
        .await?
        .ok_or_else(conflict)?;
    if (identity.source == "wizden").then_some(&identity.ss14_user_id) != a.linked.as_ref() {
        return Err(conflict());
    }
    Ok(identity)
}

pub(super) async fn verify_current(
    db: &mut Connection<Cmapi>,
    config: &Config,
    id: &str,
) -> ResultOf<()> {
    let (owner, source): (String, String) = sqlx::query_as(
        "SELECT cm_user_id,CAST(source AS CHAR) FROM ss14_identities
         WHERE ss14_user_id=? AND NOT suspended AND cm_user_id IS NOT NULL",
    )
    .bind(id)
    .fetch_optional(&mut ***db)
    .await
    .map_err(storage_error)?
    .ok_or_else(invalid)?;
    if source == "cm" && config.authentik.is_some() {
        if let Some(target) = by_uuid(config, &owner).await?.linked {
            suspend(db, &owner, id, Some(&target)).await?;
            return Err(migration());
        }
    }
    if source == "wizden" && by_uuid(config, &owner).await?.linked.as_deref() != Some(id) {
        suspend(db, &owner, id, None).await?;
        return Err(revoked());
    }
    Ok(())
}

pub(super) async fn check_active(
    tx: &mut sqlx::Transaction<'_, sqlx::MySql>,
    id: &str,
    ckey: &str,
) -> ResultOf<()> {
    sqlx::query("SELECT 1 FROM ss14_identities WHERE ss14_user_id=? AND ckey=? AND NOT suspended AND cm_user_id IS NOT NULL FOR UPDATE")
        .bind(id).bind(ckey).fetch_optional(&mut **tx).await.map_err(storage_error)?.ok_or_else(invalid)?;
    Ok(())
}

async fn refresh_one(pool: &sqlx::MySqlPool, cfg: &Ss14AuthConfig) -> ResultOf<()> {
    let due = sqlx::query_as::<_, (String, String, String)>(
        "SELECT cm_user_id,ss14_user_id,user_name FROM ss14_identities
         WHERE source='wizden' AND NOT suspended AND cm_user_id IS NOT NULL AND user_name IS NOT NULL
         AND next_check_at<=NOW() AND last_login_at>NOW()-INTERVAL 30 DAY ORDER BY next_check_at LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(storage_error)?;
    let Some((owner, id, name)) = due else {
        return Ok(());
    };
    // Claim before network I/O. A failed or interrupted check retries in 15 minutes.
    let claim = sqlx::query(
        "UPDATE ss14_identities SET next_check_at=NOW()+INTERVAL 15 MINUTE
         WHERE cm_user_id=? AND ss14_user_id=? AND next_check_at<=NOW() AND NOT suspended",
    )
    .bind(&owner)
    .bind(&id)
    .execute(pool)
    .await
    .map_err(storage_error)?;
    if claim.rows_affected() == 0 {
        return Ok(());
    }
    let latest = profile(cfg, &id).await?;
    let mut tx = pool.begin().await.map_err(storage_error)?;
    let changed = sqlx::query(
        "UPDATE ss14_identities SET user_name=?,profile_created_at=?,next_check_at=NOW()+INTERVAL 1 DAY
         WHERE cm_user_id=? AND ss14_user_id=? AND BINARY user_name=? AND NOT suspended",
    )
    .bind(&latest.user_name)
    .bind(latest.created_time)
    .bind(owner)
    .bind(&id)
    .bind(&name)
    .execute(&mut *tx)
    .await
    .map_err(storage_error)?;
    if changed.rows_affected() > 0 && name != latest.user_name {
        sqlx::query("INSERT INTO ss14_name_history(ss14_user_id,old_name) VALUES(?,?)")
            .bind(id)
            .bind(name)
            .execute(&mut *tx)
            .await
            .map_err(storage_error)?;
    }
    tx.commit().await.map_err(storage_error)
}

pub fn refresh_names(
    rocket: &rocket::Rocket<rocket::Orbit>,
) -> rocket::futures::future::BoxFuture<'_, ()> {
    Box::pin(async move {
        let Some(config) = rocket.state::<Config>().and_then(|c| c.ss14auth.clone()) else {
            return;
        };
        let Some(db) = Cmapi::fetch(rocket) else {
            return;
        };
        let pool = db.0.clone();
        let mut shutdown = rocket.shutdown();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown => break,
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {
                        if let Err((_, error)) = refresh_one(&pool, &config).await {
                            eprintln!("CM14 profile refresh failed: {}", error.error);
                        }
                    }
                }
            }
        });
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(user: i64, id: &str) -> UserOAuthSourceConnection {
        serde_json::from_value(serde_json::json!({
            "pk": 1, "user": user, "identifier": id,
            "source_obj": {"pk":"2", "slug":"ss14", "name":"Space Wizards"}
        }))
        .unwrap()
    }

    #[test]
    fn only_one_verified_connection_can_supply_the_uuid() {
        let id = "CC91E25932FE45B39AF9EA95DAA46005";
        assert_eq!(
            linked_uuid(1, &[source(1, id)]).ok().flatten().as_deref(),
            Some("cc91e259-32fe-45b3-9af9-ea95daa46005")
        );
        assert!(linked_uuid(1, &[source(2, id)]).is_err());
        assert!(linked_uuid(1, &[source(1, id), source(1, id)]).is_err());
        assert!(linked_uuid(1, &[source(1, "Marine")]).is_err());
        assert!(linked_uuid(1, &[source(1, "00000000000000000000000000000000")]).is_err());
        let mut other = source(1, id);
        other.source.slug = "steam".to_string();
        assert!(matches!(linked_uuid(1, &[other]), Ok(None)));
    }

    #[test]
    fn profile_names_are_validated_without_rewriting_them() {
        assert!(valid_name("Marine_12"));
        for bad in ["ab", "Marine Name", "Marine\n", "ééé", &"A".repeat(33)] {
            assert!(!valid_name(bad));
        }
    }
}
