use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rocket::{
    Request, State,
    http::{ContentType, Header, Status},
    response::{self, Redirect, Responder, Response},
    serde::json::Json,
};
use rocket_db_pools::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{query_as, query_scalar};
use std::io::{Seek, SeekFrom};
use tokio::io::AsyncReadExt;
use utoipa::ToSchema;

use crate::{
    Cmdb, Config,
    admin::{AuthenticatedUser, Staff},
};

/// Where the game's `data/replay` is mounted, and the key its recorder hides ckeys with (the game's `REPLAY_CKEY_KEY`)
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ReplayConfig {
    pub dir: String,
    pub ckey_key: Option<String>,
    /// Where public rounds are also served from
    pub public_url: Option<String>,
}

const ICON_PACK: &str = "icons.pack";
/// Bucket files per `rclone lsjson`
const BUCKET_INDEX: &str = "index.json";

#[derive(Deserialize)]
struct Uploaded {
    #[serde(rename = "Path")]
    path: String,
    #[serde(rename = "Size")]
    size: u64,
    #[serde(rename = "ModTime")]
    mod_time: chrono::DateTime<chrono::Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Replay {
    round_id: i64,
    /// The file to fetch from `/api/Replay/{file}`
    file: String,
    /// Where the viewer should fetch it from once the round is public and in the bucket, when
    /// `public_url` is set, otherwise from `/api/Replay/{file}`
    url: Option<String>,
    map_name: Option<String>,
    size: u64,
    /// Unix seconds the file last changed
    modified: i64,
    /// The round is still being played
    live: bool,
}

/// `round-<id>.replay`, or `round-<id>-<n>.replay` for a restart in the same round.
fn round_of(file: &str) -> Option<i64> {
    let stem = file.strip_prefix("round-")?.strip_suffix(".replay")?;
    let (id, restart) = stem.split_once('-').unwrap_or((stem, "1"));
    restart.parse::<u32>().ok()?;
    id.parse().ok()
}

async fn bucket_index(dir: &str) -> Vec<Uploaded> {
    let Ok(index) = tokio::fs::read(PathBuf::from(dir).join(BUCKET_INDEX)).await else {
        return Vec::new();
    };
    serde_json::from_slice(&index).unwrap_or_default()
}

/// The newest round; every older one has ended, which is when its replay goes public.
async fn current_round(db: &mut Connection<Cmdb>) -> Option<i64> {
    query_scalar::<_, Option<i64>>("SELECT MAX(id) FROM mc_round")
        .fetch_one(&mut ***db)
        .await
        .ok()
        .flatten()
}

fn visible(round_id: i64, current: Option<i64>, staff: bool) -> bool {
    staff || current.is_some_and(|current| round_id < current)
}

/// List replays: ones from rounds that have ended for everyone, and the round being played  for staff.
#[utoipa::path(
    get,
    path = "/api/Replay",
    tag = "replay",
    responses(
        (status = 200, description = "Replays, newest round first", body = Vec<Replay>),
        (status = 404, description = "Replays are not configured")
    )
)]
#[get("/")]
pub async fn list(
    mut db: Connection<Cmdb>,
    config: &State<Config>,
    staff: Option<AuthenticatedUser<Staff>>,
) -> Option<Json<Vec<Replay>>> {
    let replay_config = config.replay.as_ref()?;
    let dir = &replay_config.dir;
    let current = current_round(&mut db).await;

    let mut files: HashMap<String, (u64, i64)> = HashMap::new();
    let mut in_bucket = HashSet::new();
    if replay_config.public_url.is_some() {
        for file in bucket_index(dir).await {
            files.insert(file.path.clone(), (file.size, file.mod_time.timestamp()));
            in_bucket.insert(file.path);
        }
    }
    let mut entries = tokio::fs::read_dir(dir).await.ok()?;
    while let Ok(Some(entry)) = entries.next_entry().await {
        let Ok(meta) = entry.metadata().await else {
            continue;
        };
        let modified = meta
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |since| since.as_secs() as i64);
        files.insert(
            entry.file_name().to_string_lossy().into_owned(),
            (meta.len(), modified),
        );
    }

    let mut replays = Vec::new();
    for (file, (size, modified)) in files {
        let Some(round_id) = round_of(&file) else {
            continue;
        };
        if !visible(round_id, current, staff.is_some()) {
            continue;
        }
        let live = current.is_none_or(|current| round_id >= current);
        let url = replay_config
            .public_url
            .as_ref()
            .filter(|_| !live && in_bucket.contains(&file))
            .map(|public| format!("{}/{file}", public.trim_end_matches('/')));
        replays.push(Replay {
            round_id,
            file,
            url,
            map_name: None,
            size,
            modified,
            live,
        });
    }
    replays.sort_by(|a, b| b.round_id.cmp(&a.round_id).then(b.file.cmp(&a.file)));

    if let (Some(newest), Some(oldest)) = (replays.first(), replays.last()) {
        let maps: Vec<(i64, Option<String>)> =
            query_as(
                "SELECT CAST(round_id AS SIGNED), CAST(map_name AS CHAR) FROM rounds WHERE round_id BETWEEN ? AND ?",
            )
                .bind(oldest.round_id)
                .bind(newest.round_id)
                .fetch_all(&mut **db)
                .await
                .unwrap_or_default();
        let maps: HashMap<i64, Option<String>> = maps.into_iter().collect();
        for replay in &mut replays {
            replay.map_name = maps.get(&replay.round_id).cloned().flatten();
        }
    }

    Some(Json(replays))
}

/// A file, or the part of it a `Range` header asks for, sent with exactly the length it had
/// when the request came: a live round's file keeps growing while it is read.
pub struct FileWindow {
    path: PathBuf,
}

impl<'r> Responder<'r, 'static> for FileWindow {
    fn respond_to(self, request: &'r Request<'_>) -> response::Result<'static> {
        let range = request.headers().get_one("Range").map(str::to_owned);
        let file = std::fs::File::open(&self.path).map_err(|_| Status::NotFound)?;
        let len = file.metadata().map_err(|_| Status::NotFound)?.len();

        let mut response = Response::build();
        response
            .header(ContentType::Binary)
            .header(Header::new("Cache-Control", "no-store"))
            .header(Header::new("Accept-Ranges", "bytes"));

        let (start, end) = match range.as_deref().map(|range| parse_range(range, len)) {
            None => (0, len),
            Some(Some(window)) => {
                response.status(Status::PartialContent).header(Header::new(
                    "Content-Range",
                    format!("bytes {}-{}/{len}", window.0, window.1 - 1),
                ));
                window
            }
            Some(None) => {
                return Response::build()
                    .status(Status::RangeNotSatisfiable)
                    .header(Header::new("Content-Range", format!("bytes */{len}")))
                    .ok();
            }
        };

        // (Rocket reads a body to its end whatever its length says, so it gets only the window)
        let mut file = file;
        file.seek(SeekFrom::Start(start))
            .map_err(|_| Status::InternalServerError)?;
        response
            .header(Header::new("Content-Length", (end - start).to_string()))
            .streamed_body(tokio::fs::File::from_std(file).take(end - start));
        response.ok()
    }
}

/// `bytes=a-b`, `bytes=a-` or `bytes=-n` as a half-open window into a file of `len` bytes;
/// None when it is not one of those or starts past the end.
fn parse_range(range: &str, len: u64) -> Option<(u64, u64)> {
    let (from, to) = range.strip_prefix("bytes=")?.split_once('-')?;
    let (start, end) = match (from.trim(), to.trim()) {
        ("", suffix) => (len.saturating_sub(suffix.parse().ok()?), len),
        (from, "") => (from.parse().ok()?, len),
        (from, to) => (
            from.parse().ok()?,
            to.parse::<u64>().ok()?.saturating_add(1).min(len),
        ),
    };
    (start < end).then_some((start, end))
}

/// Fetch a replay, or the icon pack every replay shares. A round's replay is public once the
/// next round has started, before that only staff can fetch it. Answers `Range` requests,
/// which is how the viewer follows a round still being recorded. A replay moved to the bucket
/// redirects there.
#[utoipa::path(
    get,
    path = "/api/Replay/{file}",
    tag = "replay",
    params(("file" = String, Path, description = "`round-<id>.replay` or `icons.pack`")),
    responses(
        (status = 200, description = "The file"),
        (status = 206, description = "The range asked for"),
        (status = 301, description = "The replay has moved to the bucket"),
        (status = 404, description = "No such replay, or not public yet")
    )
)]
#[get("/<file>")]
pub async fn file(
    mut db: Connection<Cmdb>,
    config: &State<Config>,
    staff: Option<AuthenticatedUser<Staff>>,
    file: &str,
) -> Option<Result<FileWindow, Redirect>> {
    let replay_config = config.replay.as_ref()?;
    let dir = &replay_config.dir;
    let path = PathBuf::from(dir).join(file);
    if file != ICON_PACK {
        let round_id = round_of(file)?;
        if !visible(round_id, current_round(&mut db).await, staff.is_some()) {
            return None;
        }
        if let Some(public) = &replay_config.public_url
            && !tokio::fs::try_exists(&path).await.unwrap_or(false)
            && bucket_index(dir)
                .await
                .iter()
                .any(|uploaded| uploaded.path == file)
        {
            return Some(Err(Redirect::moved(format!(
                "{}/{file}",
                public.trim_end_matches('/')
            ))));
        }
    }
    Some(Ok(FileWindow { path }))
}

#[derive(Deserialize, ToSchema)]
pub struct SealedCkey {
    alias: String,
    /// The Alias record's sealed ckey, base64
    sealed: String,
}

#[derive(Deserialize, ToSchema)]
pub struct UnsealRequest {
    pairs: Vec<SealedCkey>,
}

/// Open the ckeys a replay hides behind aliases, with the key only the API holds. The viewer
/// sends each `(alias, sealed ckey)` its file names and shows what comes back. **Staff only.**
#[utoipa::path(
    post,
    path = "/api/Replay/Unseal",
    tag = "replay",
    security(("session_cookie" = [])),
    request_body = UnsealRequest,
    responses(
        (status = 200, description = "Alias to ckey, for the pairs the key opened", body = HashMap<String, String>),
        (status = 401, description = "Not authorized"),
        (status = 404, description = "No ckey key is configured")
    )
)]
#[post("/Unseal", format = "json", data = "<request>")]
pub async fn unseal(
    config: &State<Config>,
    _staff: AuthenticatedUser<Staff>,
    request: Json<UnsealRequest>,
) -> Option<Json<HashMap<String, String>>> {
    let key = config.replay.as_ref()?.ckey_key.as_deref()?;
    let cipher = XChaCha20Poly1305::new(&Sha256::digest(key.as_bytes()));
    let opened = request
        .pairs
        .iter()
        .filter_map(|pair| {
            let sealed = STANDARD.decode(&pair.sealed).ok()?;
            let (nonce, ciphertext) = sealed.split_first_chunk::<24>()?;
            let ckey = cipher
                .decrypt(
                    &XNonce::from(*nonce),
                    Payload {
                        msg: ciphertext,
                        aad: pair.alias.as_bytes(),
                    },
                )
                .ok()?;
            Some((pair.alias.clone(), String::from_utf8(ckey).ok()?))
        })
        .collect();
    Some(Json(opened))
}
