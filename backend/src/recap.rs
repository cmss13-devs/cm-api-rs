use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use rocket::{State, http::Status, serde::json::Json};
use serde::Serialize;
use sqlx::{FromRow, query_as, query_scalar};

use crate::{
    Cmdb, Config,
    admin::{AuthenticatedUser, Player},
    appeal::resolve_user,
    authentik::AuthentikError,
};

const CACHE_TTL: Duration = Duration::from_secs(60 * 60);
const TOP_COUNT: usize = 8;
const TUTORIAL_FACTION: &str = "Tutorial Hive";

#[derive(Default)]
pub struct RecapCache {
    entries: RwLock<HashMap<String, (Instant, Recap)>>,
}

impl RecapCache {
    fn get(&self, ckey: &str) -> Option<Recap> {
        let entries = self.entries.read().ok()?;
        let (cached_at, recap) = entries.get(ckey)?;
        (cached_at.elapsed() < CACHE_TTL).then(|| recap.clone())
    }

    fn insert(&self, recap: &Recap) {
        if let Ok(mut entries) = self.entries.write() {
            entries.retain(|_, (cached_at, _)| cached_at.elapsed() < CACHE_TTL);
            entries.insert(recap.ckey.clone(), (Instant::now(), recap.clone()));
        }
    }
}

#[derive(Debug, Serialize, Clone, PartialEq)]
pub struct Count {
    name: String,
    count: i64,
}

#[derive(Debug, Serialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DeadliestArea {
    area: String,
    map: Option<String>,
    count: i64,
}

/// A life that ended in death. Kills carry over when a player is revived, time alive does not.
#[derive(Debug, Serialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Life {
    mob_name: String,
    role: Option<String>,
    cause: Option<String>,
    round_id: Option<i64>,
    kills: i64,
    minutes_alive: i64,
}

#[derive(Debug, Serialize, Clone, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct Medal {
    medal_type: Option<String>,
    recipient_name: Option<String>,
    citation: Option<String>,
    round_id: Option<i64>,
}

/// What can be worked out from the rows of the death log a player appears in.
#[derive(Debug, Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct CombatRecap {
    deaths: i64,
    top_causes: Vec<Count>,
    deadliest_area: Option<DeadliestArea>,
    steps: i64,
    damage_taken: i64,
    most_kills: Option<Life>,
    longest_life: Option<Life>,
    kills: i64,
    team_kills: i64,
    top_weapons: Vec<Count>,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Recap {
    ckey: String,
    minutes_alive: i64,
    minutes_ghosting: i64,
    /// Percentage of players with less time alive than this one
    ahead_of_percent: f64,
    /// Minutes in each of the most played roles
    top_roles: Vec<Count>,
    #[serde(flatten)]
    combat: CombatRecap,
    medals: i64,
    latest_medal: Option<Medal>,
}

#[derive(Debug, FromRow, Clone, Default)]
struct DeathRow {
    player_id: Option<i64>,
    cause_player_id: Option<i64>,
    faction_name: Option<String>,
    cause_faction_name: Option<String>,
    mob_name: Option<String>,
    role_name: Option<String>,
    cause_name: Option<String>,
    area_name: Option<String>,
    map_name: Option<String>,
    round_id: Option<i64>,
    total_kills: Option<i64>,
    total_steps: Option<i64>,
    total_time_alive: Option<i64>,
    total_damage_taken: Option<i64>,
}

impl DeathRow {
    fn life(&self) -> Life {
        Life {
            mob_name: self.mob_name.clone().unwrap_or_else(|| "Unknown".into()),
            role: self.role_name.clone(),
            cause: self.cause_name.clone(),
            round_id: self.round_id,
            kills: self.total_kills.unwrap_or(0),
            // recorded in deciseconds
            minutes_alive: self.total_time_alive.unwrap_or(0) / 600,
        }
    }
}

/// Highest counts first, ties in name order so that the result is stable
fn ranked<K: Ord>(counts: HashMap<K, i64>) -> Vec<(K, i64)> {
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    counts
}

fn top_counts(counts: HashMap<&str, i64>) -> Vec<Count> {
    ranked(counts)
        .into_iter()
        .take(TOP_COUNT)
        .map(|(name, count)| Count {
            name: name.to_string(),
            count,
        })
        .collect()
}

fn summarise(player_id: i64, rows: &[DeathRow]) -> CombatRecap {
    let mut recap = CombatRecap::default();
    let mut causes: HashMap<&str, i64> = HashMap::new();
    let mut weapons: HashMap<&str, i64> = HashMap::new();
    let mut areas: HashMap<(&str, Option<&str>), i64> = HashMap::new();

    for row in rows {
        if row.faction_name.as_deref() == Some(TUTORIAL_FACTION) {
            continue;
        }

        if row.player_id == Some(player_id) {
            recap.deaths += 1;
            recap.steps += row.total_steps.unwrap_or(0);
            recap.damage_taken += row.total_damage_taken.unwrap_or(0);
            if let Some(cause) = row.cause_name.as_deref() {
                *causes.entry(cause).or_default() += 1;
            }
            if let Some(area) = row.area_name.as_deref() {
                *areas.entry((area, row.map_name.as_deref())).or_default() += 1;
            }

            let life = row.life();
            if life.kills > recap.most_kills.as_ref().map_or(0, |best| best.kills) {
                recap.most_kills = Some(life.clone());
            }
            if life.minutes_alive > recap.longest_life.as_ref().map_or(0, |l| l.minutes_alive) {
                recap.longest_life = Some(life);
            }
        } else if row.cause_player_id == Some(player_id) {
            recap.kills += 1;
            if row.faction_name.is_some() && row.faction_name == row.cause_faction_name {
                recap.team_kills += 1;
            }
            if let Some(weapon) = row.cause_name.as_deref() {
                *weapons.entry(weapon).or_default() += 1;
            }
        }
    }

    recap.top_causes = top_counts(causes);
    recap.top_weapons = top_counts(weapons);
    recap.deadliest_area = ranked(areas)
        .into_iter()
        .next()
        .map(|((area, map), count)| DeadliestArea {
            area: area.to_string(),
            map: map.map(str::to_string),
            count,
        });
    recap
}

async fn build_recap(db: &Cmdb, ckey: String) -> Result<Option<Recap>, sqlx::Error> {
    let mut conn = db.acquire().await?;

    let Some(player_id) =
        query_scalar::<_, i64>("SELECT CAST(id AS SIGNED) FROM players WHERE ckey = ?")
            .bind(&ckey)
            .fetch_optional(&mut *conn)
            .await?
    else {
        return Ok(None);
    };

    let playtimes: Vec<(String, i64)> = query_as(
        "SELECT CAST(role_id AS CHAR), CAST(SUM(total_minutes) AS SIGNED) AS minutes
         FROM player_playtime
         WHERE player_id = ? AND role_id IS NOT NULL AND total_minutes IS NOT NULL
         GROUP BY role_id
         ORDER BY minutes DESC",
    )
    .bind(player_id)
    .fetch_all(&mut *conn)
    .await?;

    let (ghosting, roles): (Vec<_>, Vec<_>) = playtimes
        .into_iter()
        .partition(|(role, _)| role == "Observer");
    let minutes_ghosting = ghosting.iter().map(|(_, minutes)| minutes).sum();
    let minutes_alive: i64 = roles.iter().map(|(_, minutes)| minutes).sum();

    let (players, behind): (i64, i64) = query_as(
        "SELECT COUNT(*), CAST(COALESCE(SUM(minutes < ?), 0) AS SIGNED) FROM (
            SELECT SUM(total_minutes) AS minutes FROM player_playtime
            WHERE role_id <> 'Observer' GROUP BY player_id
         ) AS totals",
    )
    .bind(minutes_alive)
    .fetch_one(&mut *conn)
    .await?;

    let deaths: Vec<DeathRow> = query_as(
        "SELECT CAST(d.player_id AS SIGNED) AS player_id,
                CAST(d.cause_player_id AS SIGNED) AS cause_player_id,
                CAST(d.faction_name AS CHAR) AS faction_name,
                CAST(d.cause_faction_name AS CHAR) AS cause_faction_name,
                CAST(d.mob_name AS CHAR) AS mob_name,
                CAST(d.role_name AS CHAR) AS role_name,
                CAST(d.cause_name AS CHAR) AS cause_name,
                CAST(d.area_name AS CHAR) AS area_name,
                CAST(r.map_name AS CHAR) AS map_name,
                CAST(d.round_id AS SIGNED) AS round_id,
                CAST(d.total_kills AS SIGNED) AS total_kills,
                CAST(d.total_steps AS SIGNED) AS total_steps,
                CAST(d.total_time_alive AS SIGNED) AS total_time_alive,
                CAST(d.total_damage_taken AS SIGNED) AS total_damage_taken
         FROM log_player_statistic_death d
         LEFT JOIN rounds r ON r.round_id = d.round_id
         WHERE d.player_id = ? OR d.cause_player_id = ?",
    )
    .bind(player_id)
    .bind(player_id)
    .fetch_all(&mut *conn)
    .await?;

    let medals: Vec<Medal> = query_as(
        "SELECT CAST(medal_type AS CHAR) AS medal_type,
                CAST(recipient_name AS CHAR) AS recipient_name,
                CAST(citation AS CHAR) AS citation,
                CAST(round_id AS SIGNED) AS round_id
         FROM log_player_statistic_medal
         WHERE player_id = ?
         ORDER BY id DESC",
    )
    .bind(player_id)
    .fetch_all(&mut *conn)
    .await?;

    Ok(Some(Recap {
        ckey,
        minutes_alive,
        minutes_ghosting,
        ahead_of_percent: if players > 0 {
            100.0 * behind as f64 / players as f64
        } else {
            0.0
        },
        top_roles: roles
            .into_iter()
            .take(TOP_COUNT)
            .map(|(name, count)| Count { name, count })
            .collect(),
        combat: summarise(player_id, &deaths),
        medals: medals.len() as i64,
        latest_medal: medals.into_iter().next(),
    }))
}

fn error(status: Status, error: &str, message: &str) -> (Status, Json<AuthentikError>) {
    (
        status,
        Json(AuthentikError {
            error: error.to_string(),
            message: message.to_string(),
        }),
    )
}

/// GET /Recap/Mine - all-time statistics for the current user's own ckey
#[get("/Mine")]
pub async fn get_my_recap(
    user: AuthenticatedUser<Player>,
    config: &State<Config>,
    cache: &State<RecapCache>,
    db: &Cmdb,
) -> Result<Json<Recap>, (Status, Json<AuthentikError>)> {
    let authentik_config = config.authentik.as_ref().ok_or_else(|| {
        error(
            Status::InternalServerError,
            "not_configured",
            "Authentik is not configured",
        )
    })?;
    let ckey = resolve_user(&user, authentik_config).await?.ckey;

    if let Some(recap) = cache.get(&ckey) {
        return Ok(Json(recap));
    }

    let recap = build_recap(db, ckey)
        .await
        .map_err(|e| {
            eprintln!("Failed to build recap: {e}");
            error(
                Status::InternalServerError,
                "database_error",
                "Failed to load your statistics",
            )
        })?
        .ok_or_else(|| {
            error(
                Status::NotFound,
                "player_not_found",
                "No player record found for your account",
            )
        })?;
    cache.insert(&recap);
    Ok(Json(recap))
}
