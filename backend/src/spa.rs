use rocket::fairing::{Fairing, Info, Kind};
use rocket::fs::NamedFile;
use rocket::http::Header;
use rocket::{Request, Response};
use std::path::{Path, PathBuf};

const STATIC_DIR: &str = "/var/www/static";

#[get("/")]
pub async fn index() -> Option<NamedFile> {
    NamedFile::open(Path::new(STATIC_DIR).join("index.html"))
        .await
        .ok()
}

#[get("/<path..>", rank = 100)]
pub async fn fallback(path: PathBuf) -> Option<NamedFile> {
    let static_dir = Path::new(STATIC_DIR);

    // Try to serve the actual file first, or a folder's own index.html
    let mut file_path = static_dir.join(&path);
    if file_path.is_dir() {
        file_path.push("index.html");
    }
    if file_path.is_file() {
        return NamedFile::open(file_path).await.ok();
    }

    // Fallback to index.html for SPA routing
    NamedFile::open(static_dir.join("index.html")).await.ok()
}

pub struct ViewerIsolation;

#[rocket::async_trait]
impl Fairing for ViewerIsolation {
    fn info(&self) -> Info {
        Info {
            name: "Replay viewer cross-origin isolation",
            kind: Kind::Response,
        }
    }

    async fn on_response<'r>(&self, request: &'r Request<'_>, response: &mut Response<'r>) {
        if request.uri().path().starts_with("/replay-viewer/") {
            response.set_header(Header::new("Cross-Origin-Opener-Policy", "same-origin"));
            response.set_header(Header::new("Cross-Origin-Embedder-Policy", "require-corp"));
        }
    }
}
