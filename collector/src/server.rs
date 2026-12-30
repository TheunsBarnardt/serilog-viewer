use crate::config::Config;
use crate::store::Store;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use tower_http::cors::{AllowOrigin, CorsLayer};

#[derive(Clone)]
struct AppState {
    store: Store,
    token: Option<String>,
}

pub async fn serve(config: Config, store: Store) -> Result<(), String> {
    let origins = config.cors_origins.clone();
    let cors = CorsLayer::new()
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers(tower_http::cors::Any)
        .allow_origin(AllowOrigin::predicate(move |origin, _| {
            origins.iter().any(|allowed| origin.as_bytes() == allowed.as_bytes())
                || origin.as_bytes().starts_with(b"http://127.0.0.1")
                || origin.as_bytes().starts_with(b"http://localhost")
        }));

    let state = AppState {
        store,
        token: config.write_token.clone(),
    };
    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/events", post(events))
        .route("/v1/clef", post(clef))
        .layer(cors)
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .map_err(|e| format!("blackbox bind failed: {e}"))?;
    eprintln!("blackbox collector listening on http://{}", config.bind);
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .map_err(|e| format!("blackbox server failed: {e}"))
}

async fn health(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.store.health())
}

async fn events(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    if !authorized(&state, &headers) {
        return StatusCode::UNAUTHORIZED;
    }
    let browser_ip = browser_ip(&headers, peer.ip());
    let items = extract_events(&body);
    for mut event in items {
        if let (Some(ip), Some(obj)) = (browser_ip, event.as_object_mut()) {
            obj.insert("ClientIp".into(), Value::String(ip.to_string()));
        }
        let _ = state.store.try_record(event);
    }
    StatusCode::ACCEPTED
}

async fn clef(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> impl IntoResponse {
    if !authorized(&state, &headers) {
        return StatusCode::UNAUTHORIZED;
    }
    let text = String::from_utf8_lossy(&body);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(event) = serde_json::from_str::<Value>(trimmed) {
            let _ = state.store.try_record(event);
        }
    }
    StatusCode::ACCEPTED
}

fn extract_events(body: &Value) -> Vec<Value> {
    if let Some(events) = body.get("events").and_then(|v| v.as_array()) {
        return events.clone();
    }
    if let Some(events) = body.as_array() {
        return events.clone();
    }
    vec![body.clone()]
}

/// Address of the browser that sent these events. A page cannot know its own address,
/// so take it from the forwarding proxy, or from the connection when the browser posts directly.
/// `None` for server loggers: they report the caller themselves, and their own address is not a client.
fn browser_ip(headers: &HeaderMap, peer: IpAddr) -> Option<IpAddr> {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    ["cf-connecting-ip", "x-forwarded-for"]
        .iter()
        .find_map(|name| parse_ip(header(name)?.split(',').next()?))
        .or_else(|| header("origin").map(|_| peer))
        .map(|ip| ip.to_canonical())
}

fn parse_ip(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    text.parse::<IpAddr>()
        .ok()
        .or_else(|| text.parse::<SocketAddr>().ok().map(|a| a.ip()))
}

fn authorized(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(expected) = &state.token else {
        return true;
    };
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim_start_matches("Bearer ").trim() == expected)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolve(pairs: &[(&'static str, &'static str)]) -> Option<String> {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(*name, value.parse().unwrap());
        }
        browser_ip(&headers, "10.0.0.4".parse().unwrap()).map(|ip| ip.to_string())
    }

    #[test]
    fn browser_ip_comes_from_the_proxy_or_the_connection() {
        assert_eq!(
            resolve(&[("x-forwarded-for", "203.0.113.5:51000, 172.68.0.1"), ("origin", "https://x")]),
            Some("203.0.113.5".into())
        );
        assert_eq!(resolve(&[("origin", "https://x")]), Some("10.0.0.4".into()));
    }

    #[test]
    fn server_loggers_keep_the_client_ip_they_sent() {
        assert_eq!(resolve(&[]), None);
    }
}
