use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: SocketAddr,
    pub mongo_uri: String,
    pub database: String,
    pub encryption_key: String,
    pub write_token: Option<String>,
    pub cors_origins: Vec<String>,
    pub ndjson_dir: Option<PathBuf>,
    pub spool_dir: PathBuf,
    pub spool_max_bytes: u64,
    pub queue_size: usize,
    pub batch_size: usize,
    pub flush_ms: u64,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        load_env_file();
        let bind = env::var("BLACKBOX_BIND")
            .unwrap_or_else(|_| "127.0.0.1:4319".into())
            .parse()
            .map_err(|e| format!("BLACKBOX_BIND is invalid: {e}"))?;
        let encryption_key = env::var("BLACKBOX_ENCRYPTION_KEY")
            .or_else(|_| env::var("Blackbox__Encryption__Key"))
            .map_err(|_| "BLACKBOX_ENCRYPTION_KEY or Blackbox__Encryption__Key is required.".to_string())?;
        crate::crypto::parse_key(&encryption_key)?;

        let mongo_uri = env::var("BLACKBOX_MONGO_URI")
            .or_else(|_| env::var("Blackbox__MongoDB__ConnectionString"))
            .unwrap_or_default();
        let database = env::var("BLACKBOX_MONGO_DATABASE")
            .or_else(|_| env::var("Blackbox__MongoDB__Database"))
            .unwrap_or_else(|_| "BlackboxLogs".into());
        let write_token = env::var("BLACKBOX_WRITE_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let cors_origins = env::var("BLACKBOX_CORS_ORIGINS")
            .or_else(|_| env::var("Blackbox__CollectorCorsOrigins"))
            .unwrap_or_else(|_| {
                "http://localhost:4200,http://localhost:4201,https://dev-online.otto1890.com,https://dev-internal.otto1890.com".into()
            })
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let ndjson_dir = env::var("BLACKBOX_NDJSON_DIR").ok().filter(|s| !s.is_empty()).map(PathBuf::from);
        let spool_dir = env::var("BLACKBOX_SPOOL_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir().join("blackbox-spool"));
        Ok(Self {
            bind,
            mongo_uri,
            database,
            encryption_key,
            write_token,
            cors_origins,
            ndjson_dir,
            spool_dir,
            spool_max_bytes: 2 * 1024 * 1024 * 1024,
            queue_size: 50_000,
            batch_size: 500,
            flush_ms: 500,
        })
    }

    pub fn collector_url() -> String {
        env::var("BLACKBOX_COLLECTOR_URL")
            .or_else(|_| env::var("Blackbox__CollectorUrl"))
            .unwrap_or_else(|_| "http://127.0.0.1:4319".into())
    }
}

fn load_env_file() {
    let mut candidates = Vec::new();
    if let Ok(path) = env::var("BLACKBOX_ENV_FILE") {
        candidates.push(PathBuf::from(path));
    }
    candidates.push(PathBuf::from("blackbox.env"));
    candidates.push(PathBuf::from(r"E:\Services\Blackbox\blackbox.env"));
    for path in candidates {
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in raw.lines() {
            let line = line.trim().trim_start_matches('\u{feff}');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            if key.is_empty() || env::var_os(key).is_some() {
                continue;
            }
            env::set_var(key, value.trim().trim_matches('"'));
        }
        break;
    }
}
