mod config;
mod crypto;
mod map;
mod server;
mod spool;
mod store;

use config::Config;
use serde_json::Value;
use std::io::{self, Read};

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "serve".into());
    let result = match command.as_str() {
        "serve" => serve().await,
        "emit" => emit().await,
        "health" => health().await,
        other => Err(format!("unknown command '{other}'. Use serve, emit, or health.")),
    };
    if let Err(err) = result {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

async fn serve() -> Result<(), String> {
    let config = Config::from_env()?;
    let store = store::Store::start(config.clone()).await?;
    server::serve(config, store).await
}

async fn emit() -> Result<(), String> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| e.to_string())?;
    let url = format!("{}/v1/events", Config::collector_url().trim_end_matches('/'));
    let client = reqwest_post(&url, input.trim()).await?;
    if !(200..300).contains(&client) {
        return Err(format!("collector returned HTTP {client}"));
    }
    Ok(())
}

async fn health() -> Result<(), String> {
    let url = format!("{}/health", Config::collector_url().trim_end_matches('/'));
    let body = http_get(&url).await?;
    println!("{body}");
    Ok(())
}

async fn reqwest_post(url: &str, body: &str) -> Result<u16, String> {
    let payload = if body.starts_with('{') || body.starts_with('[') {
        if body.contains('\n') {
            let events: Vec<Value> = body
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(serde_json::from_str)
                .collect::<Result<_, _>>()
                .map_err(|e| e.to_string())?;
            serde_json::json!({ "events": events }).to_string()
        } else if body.starts_with('[') {
            format!("{{\"events\":{body}}}")
        } else {
            format!("{{\"events\":[{body}]}}")
        }
    } else {
        return Err("emit expects JSON or NDJSON on stdin.".into());
    };
    http_post(url, &payload).await
}

async fn http_post(url: &str, body: &str) -> Result<u16, String> {
    let uri: axum::http::Uri = url.parse().map_err(|e| format!("{e}"))?;
    let host = uri.host().unwrap_or("127.0.0.1");
    let port = uri.port_u16().unwrap_or(4319);
    let path = uri.path();
    let mut stream = tokio::net::TcpStream::connect((host, port))
        .await
        .map_err(|e| format!("collector unavailable: {e}"))?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .await
        .map_err(|e| e.to_string())?;
    parse_status(&response)
}

async fn http_get(url: &str) -> Result<String, String> {
    let uri: axum::http::Uri = url.parse().map_err(|e| format!("{e}"))?;
    let host = uri.host().unwrap_or("127.0.0.1");
    let port = uri.port_u16().unwrap_or(4319);
    let path = uri.path();
    let mut stream = tokio::net::TcpStream::connect((host, port))
        .await
        .map_err(|e| format!("collector unavailable: {e}"))?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .await
        .map_err(|e| e.to_string())?;
    Ok(response.split("\r\n\r\n").nth(1).unwrap_or("").to_string())
}

fn parse_status(response: &str) -> Result<u16, String> {
    let line = response.lines().next().unwrap_or("");
    line.split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "collector response was not HTTP.".into())
}
