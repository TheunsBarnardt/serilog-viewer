use crate::config::Config;
use crate::store::Store;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::Value;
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
    axum::serve(listener, app)
        .await
        .map_err(|e| format!("blackbox server failed: {e}"))
}

async fn health(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.store.health())
}

async fn events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    if !authorized(&state, &headers) {
        return StatusCode::UNAUTHORIZED;
    }
    let items = extract_events(&body);
    for event in items {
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
