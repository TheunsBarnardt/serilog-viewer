use crate::config::Config;
use crate::crypto;
use crate::map;
use crate::spool::DiskSpool;
use mongodb::bson::{doc, Document};
use mongodb::options::ClientOptions;
use mongodb::{Client, Database};
use serde_json::{Map, Value};
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;

#[derive(Clone)]
pub struct Store {
    tx: mpsc::Sender<Value>,
    dropped: Arc<AtomicU64>,
    written: Arc<AtomicU64>,
    mongo_ok: Arc<std::sync::atomic::AtomicBool>,
}

impl Store {
    pub async fn start(config: Config) -> Result<Self, String> {
        let key = crypto::parse_key(&config.encryption_key)?;
        let (tx, rx) = mpsc::channel(config.queue_size);
        let dropped = Arc::new(AtomicU64::new(0));
        let written = Arc::new(AtomicU64::new(0));
        let mongo_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let store = Self {
            tx,
            dropped: dropped.clone(),
            written: written.clone(),
            mongo_ok: mongo_ok.clone(),
        };
        tokio::spawn(run_writer(config, key, rx, dropped, written, mongo_ok));
        Ok(store)
    }

    pub fn try_record(&self, event: Value) -> bool {
        if map::is_ingest_event(&event) {
            return true;
        }
        match self.tx.try_send(event) {
            Ok(()) => true,
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    pub fn health(&self) -> Value {
        serde_json::json!({
            "mongoAvailable": self.mongo_ok.load(Ordering::Relaxed),
            "droppedEvents": self.dropped.load(Ordering::Relaxed),
            "writtenEvents": self.written.load(Ordering::Relaxed),
            "queueDepth": self.tx.max_capacity() - self.tx.capacity()
        })
    }
}

async fn run_writer(
    config: Config,
    key: Vec<u8>,
    mut rx: mpsc::Receiver<Value>,
    _dropped: Arc<AtomicU64>,
    written: Arc<AtomicU64>,
    mongo_ok: Arc<std::sync::atomic::AtomicBool>,
) {
    let spool = DiskSpool::new(config.spool_dir.clone(), config.spool_max_bytes);
    let db = connect_db(&config).await;
    mongo_ok.store(db.is_some(), Ordering::Relaxed);
    if let Some(db) = db.as_ref() {
        let _ = ensure_indexes(db).await;
    }

    let mut batch = Vec::new();
    loop {
        let timeout = tokio::time::sleep(std::time::Duration::from_millis(config.flush_ms));
        tokio::pin!(timeout);
        tokio::select! {
            item = rx.recv() => {
                match item {
                    Some(event) => {
                        batch.push(event);
                        if batch.len() >= config.batch_size {
                            flush_batch(&config, &key, db.as_ref(), &spool, &mut batch, &written, &mongo_ok).await;
                        }
                    }
                    None => {
                        if !batch.is_empty() {
                            flush_batch(&config, &key, db.as_ref(), &spool, &mut batch, &written, &mongo_ok).await;
                        }
                        break;
                    }
                }
            }
            _ = &mut timeout => {
                if !batch.is_empty() {
                    flush_batch(&config, &key, db.as_ref(), &spool, &mut batch, &written, &mongo_ok).await;
                }
                replay(&spool, db.as_ref(), &mongo_ok).await;
            }
        }
    }
}

async fn flush_batch(
    config: &Config,
    key: &[u8],
    db: Option<&Database>,
    spool: &DiskSpool,
    batch: &mut Vec<Value>,
    written: &AtomicU64,
    mongo_ok: &std::sync::atomic::AtomicBool,
) {
    let mut grouped: std::collections::BTreeMap<String, Vec<Value>> = std::collections::BTreeMap::new();
    for event in batch.drain(..) {
        if map::is_ingest_event(&event) {
            continue;
        }
        match map::to_blackbox_document(&event) {
            Ok((collection, mut doc)) => {
                if let Some(dir) = &config.ndjson_dir {
                    write_ndjson(dir, &doc);
                }
                if crypto::encrypt_document(&mut doc, key).is_err() {
                    continue;
                }
                grouped.entry(collection).or_default().push(Value::Object(doc));
            }
            Err(err) => eprintln!("blackbox map failed: {err}"),
        }
    }

    for (collection, docs) in grouped {
        let inserted = if let Some(db) = db {
            insert_docs(db, &collection, &docs).await
        } else {
            false
        };
        if inserted {
            written.fetch_add(docs.len() as u64, Ordering::Relaxed);
            mongo_ok.store(true, Ordering::Relaxed);
        } else if spool.try_append(&collection, &docs) {
            mongo_ok.store(false, Ordering::Relaxed);
            eprintln!("blackbox Mongo unavailable; spooled {} event(s)", docs.len());
        } else {
            eprintln!("blackbox dropped {} event(s)", docs.len());
        }
    }
}

async fn replay(spool: &DiskSpool, db: Option<&Database>, mongo_ok: &std::sync::atomic::AtomicBool) {
    let Some(db) = db else { return };
    for file in spool.list_files() {
        match DiskSpool::read(&file) {
            Ok((collection, docs)) => {
                if insert_docs(db, &collection, &docs).await {
                    DiskSpool::delete(&file);
                    mongo_ok.store(true, Ordering::Relaxed);
                } else {
                    break;
                }
            }
            Err(err) => eprintln!("blackbox spool read failed: {err}"),
        }
    }
}

async fn connect_db(config: &Config) -> Option<Database> {
    if config.mongo_uri.trim().is_empty() {
        eprintln!("blackbox Mongo URI is empty; events will spool");
        return None;
    }
    match ClientOptions::parse(&config.mongo_uri).await {
        Ok(options) => {
            let client = Client::with_options(options).ok()?;
            Some(client.database(&config.database))
        }
        Err(err) => {
            eprintln!("blackbox Mongo connect failed: {err}");
            None
        }
    }
}

async fn insert_docs(db: &Database, collection: &str, docs: &[Value]) -> bool {
    let mut bson_docs = Vec::new();
    for doc in docs {
        match bson_from_json(doc) {
            Ok(document) => bson_docs.push(document),
            Err(err) => eprintln!("blackbox bson convert failed: {err}"),
        }
    }
    if bson_docs.is_empty() {
        return true;
    }
    db.collection::<Document>(collection)
        .insert_many(bson_docs)
        .await
        .is_ok()
}

fn bson_from_json(value: &Value) -> Result<Document, String> {
    let bson = mongodb::bson::to_bson(value).map_err(|e| e.to_string())?;
    match bson {
        mongodb::bson::Bson::Document(doc) => Ok(doc),
        _ => Err("document expected".into()),
    }
}

async fn ensure_indexes(db: &Database) -> Result<(), String> {
    use mongodb::IndexModel;
    use mongodb::options::IndexOptions;
    for name in [
        map::COL_API_REQUESTS,
        map::COL_API_EXCEPTIONS,
        map::COL_DATABASE,
        map::COL_SECURITY,
        map::COL_METRICS,
    ] {
        let collection = db.collection::<Document>(name);
        let model = IndexModel::builder()
            .keys(doc! { "EventId": 1 })
            .options(IndexOptions::builder().unique(true).name("UX_EventId".to_string()).build())
            .build();
        let _ = collection.create_index(model).await;
        let _ = collection
            .create_index(IndexModel::builder().keys(doc! { "TimestampUtc": -1 }).build())
            .await;
        let _ = collection
            .create_index(IndexModel::builder().keys(doc! { "TraceId": 1 }).build())
            .await;
    }
    Ok(())
}

fn write_ndjson(dir: &std::path::Path, doc: &Map<String, Value>) {
    let _ = std::fs::create_dir_all(dir);
    let path = dir.join(format!("blackbox-{}.json", chrono::Utc::now().format("%Y%m%d")));
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(file, "{}", Value::Object(doc.clone()));
    }
}
