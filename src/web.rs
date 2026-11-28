use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use axum::{
    Router,
    extract::{Path, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
};
use serde::Deserialize;
use snafu::prelude::*;
use tracing::error;

use crate::blocklist::{self, FetchOutcome};
use crate::model::{BlockMode, Blocklist, ClientPolicy, ListFormat, ListId};
use crate::state::AppState;

const INDEX_HTML: &str = include_str!("../ui/index.html");

type Result<T, E = snafu::Whatever> = std::result::Result<T, E>;

#[derive(Clone)]
struct WebState {
    state: Arc<AppState>,
}

pub async fn serve(state: Arc<AppState>, addr: std::net::SocketAddr) -> Result<()> {
    let web_state = WebState { state };
    let app = Router::new()
        .route("/", get(index))
        .merge(api_routes())
        .layer(middleware::from_fn_with_state(
            web_state.clone(),
            auth_middleware,
        ))
        .with_state(web_state);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .whatever_context("errorr binding to listening socket for UI")?;
    tracing::info!(%addr, "web ui listening");
    axum::serve(listener, app)
        .await
        .whatever_context("Error serving UI")?;
    Ok(())
}

fn api_routes() -> Router<WebState> {
    Router::new()
        .route("/api/bootstrap", get(api_bootstrap))
        .route("/api/peers", get(api_peers))
        .route(
            "/api/policy",
            get(api_default_policy).put(api_set_default_policy),
        )
        .route(
            "/api/policy/{ip}",
            put(api_set_policy).delete(api_delete_policy),
        )
        .route(
            "/api/blocklists",
            get(api_list_blocklists).post(api_create_blocklist),
        )
        .route(
            "/api/blocklists/{id}",
            delete(api_delete_blocklist).put(api_update_blocklist),
        )
        .route("/api/blocklists/{id}/refresh", post(api_refresh_blocklist))
        .route("/api/settings", put(api_update_settings))
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn auth_middleware(
    State(web): State<WebState>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if path == "/" {
        return next.run(request).await;
    }
    let expected = web.state.config.web.auth_token.clone();
    let provided = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|s| s.to_string());
    match provided {
        Some(token) if token == expected => next.run(request).await,
        _ => (StatusCode::UNAUTHORIZED, "unauthorized\n").into_response(),
    }
}

// ---------- bootstrap ----------

async fn api_bootstrap(
    State(web): State<WebState>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let state = &web.state;
    let config = &state.config;
    let peers = state.peers.read().await;
    let body = serde_json::json!({
        "upstream": config.dns.upstream,
        "block_mode": format!("{:?}", *state.block_mode.read().unwrap()),
        "magic_suffix": peers.magic_suffix(),
        "tailnet": peers.tailnet(),
        "self_ips": peers.self_ips(),
    });
    drop(peers);
    Ok((StatusCode::OK, axum::Json(body)))
}

// ---------- peers ----------

async fn api_peers(State(web): State<WebState>) -> Result<impl IntoResponse, (StatusCode, String)> {
    let state = &web.state;
    let peers = state.peers.read().await;
    let policies = state.policies.read().unwrap();
    let list_state = state.lists_state.load();
    let external: HashMap<ListId, &str> = list_state
        .lists
        .iter()
        .map(|list| (list.key, list.id.as_str()))
        .collect();
    let to_ids = |keys: &[ListId]| -> Vec<String> {
        keys.iter()
            .filter_map(|key| external.get(key).map(|id| id.to_string()))
            .collect()
    };
    let default_lists = AppState::default_policy_lists(&policies);
    let default_ids = to_ids(default_lists);

    let mut peers_json: Vec<serde_json::Value> = Vec::new();
    for info in peers.peers() {
        let explicit = info
            .addrs
            .iter()
            .find_map(|ip| policies.iter().find(|p| p.client_ip == Some(*ip)));
        let list_ids = explicit
            .map(|p| to_ids(&p.blocklist_ids))
            .unwrap_or_else(|| default_ids.clone());
        peers_json.push(serde_json::json!({
            "ips": info.addrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "hostname": info.hostname,
            "os": info.os,
            "user": info.user,
            "online": info.online,
            "list_ids": list_ids,
            "explicit": explicit.is_some(),
        }));
    }
    let body = serde_json::json!({
        "default_list_ids": default_ids,
        "peers": peers_json,
    });
    Ok((StatusCode::OK, axum::Json(body)))
}

// ---------- policies ----------

#[derive(Deserialize)]
struct PolicyBody {
    blocklist_ids: Vec<String>,
}

async fn api_default_policy(
    State(web): State<WebState>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let state = &web.state;
    let policies = state.policies.read().unwrap();
    let list_state = state.lists_state.load();
    let ids: Vec<String> = AppState::default_policy_lists(&policies)
        .iter()
        .filter_map(|key| list_state.id_for_key(*key).map(str::to_string))
        .collect();
    Ok((
        StatusCode::OK,
        axum::Json(serde_json::json!({ "blocklist_ids": ids })),
    ))
}

async fn api_set_default_policy(
    State(web): State<WebState>,
    axum::extract::Json(body): axum::extract::Json<PolicyBody>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let state = &web.state;
    let blocklist_ids = resolve_list_ids(state, &body.blocklist_ids)?;
    let policy = ClientPolicy {
        client_ip: None,
        blocklist_ids,
    };
    state.upsert_policy(&policy);
    Ok((
        StatusCode::OK,
        axum::Json(serde_json::json!({ "ok": true })),
    ))
}

async fn api_set_policy(
    State(web): State<WebState>,
    Path(ip): Path<IpAddr>,
    axum::extract::Json(body): axum::extract::Json<PolicyBody>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let state = &web.state;
    let blocklist_ids = resolve_list_ids(state, &body.blocklist_ids)?;
    let policy = ClientPolicy {
        client_ip: Some(ip),
        blocklist_ids,
    };
    state.upsert_policy(&policy);
    Ok((
        StatusCode::OK,
        axum::Json(serde_json::json!({ "ok": true })),
    ))
}

async fn api_delete_policy(
    State(web): State<WebState>,
    Path(ip): Path<IpAddr>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let state = &web.state;
    state.delete_policy(&Some(ip));
    Ok((
        StatusCode::OK,
        axum::Json(serde_json::json!({ "ok": true })),
    ))
}

fn resolve_list_ids(
    state: &AppState,
    ids: &[String],
) -> Result<Vec<ListId>, (StatusCode, String)> {
    let list_state = state.lists_state.load();
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        match list_state.key_for_id(id) {
            Some(key) => out.push(key),
            None => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("unknown blocklist id: {id}"),
                ));
            }
        }
    }
    Ok(out)
}

// ---------- blocklists ----------

#[derive(Deserialize)]
struct CreateListBody {
    name: String,
    url: String,
    #[serde(default)]
    format: Option<String>,
    #[serde(default = "default_enabled")]
    enabled: bool,
}

fn default_enabled() -> bool {
    true
}

#[derive(Deserialize)]
struct UpdateListBody {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
}

async fn api_list_blocklists(
    State(web): State<WebState>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let list_state = web.state.lists_state.load();
    let mut out: Vec<serde_json::Value> = Vec::new();
    for l in list_state.lists.iter() {
        out.push(serde_json::json!({
            "id": l.id,
            "name": l.name,
            "url": l.url,
            "format": format!("{:?}", l.format).to_lowercase(),
            "enabled": l.enabled,
            "last_fetched": l.last_fetched,
            "entry_count": l.entry_count,
            "loaded_entries": l.loaded_entries,
        }));
    }
    Ok((StatusCode::OK, axum::Json(serde_json::Value::Array(out))))
}

fn parse_format(s: Option<&str>) -> Result<ListFormat, (StatusCode, String)> {
    match s {
        None => Ok(ListFormat::Auto),
        Some(s) => blocklist::parse_format(s)
            .ok_or_else(|| (StatusCode::BAD_REQUEST, format!("unknown format: {s}"))),
    }
}

async fn api_create_blocklist(
    State(web): State<WebState>,
    body: axum::Json<CreateListBody>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let state = &web.state;
    let format = parse_format(body.format.as_deref())?;
    let mut list = Blocklist {
        id: uuid::Uuid::new_v4().to_string(),
        key: 0,
        name: body.name.clone(),
        url: body.url.clone(),
        format,
        enabled: body.enabled,
        last_fetched: None,
        entry_count: None,
        loaded_entries: 0,
        refresh_interval: None,
        next_refresh_at: None,
        etag: None,
        last_modified: None,
    };
    let id = list.id.clone();
    if list.enabled {
        let config_interval = state.config.list_refresh_interval;
        match blocklist::fetch_list(&list.url, list.format, None, None).await {
            Ok(FetchOutcome::Fetched {
                entries,
                count,
                meta,
            }) => {
                list.entry_count = Some(count);
                blocklist::apply_fetch_meta(&mut list, &meta, config_interval);
                state.add_blocklist(list, Arc::new(entries));
            }
            Ok(FetchOutcome::NotModified) => {
                blocklist::reschedule(&mut list, config_interval);
                state.add_blocklist(list, Arc::new(Default::default()));
            }
            Err(e) => {
                error!(list = %list.name, error = %e, "initial blocklist fetch failed");
                list.enabled = false;
                list.next_refresh_at = None;
                state.add_blocklist(list, Arc::new(Default::default()));
            }
        }
    } else {
        state.add_blocklist(list, Arc::new(Default::default()));
    }

    Ok((
        StatusCode::CREATED,
        axum::Json(serde_json::json!({ "id": id })),
    ))
}

async fn api_refresh_blocklist(
    State(web): State<WebState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let state = &web.state;
    let list = {
        let list_state = state.lists_state.load();
        list_state.lists.iter().find(|l| l.id == id).cloned()
    };
    let Some(mut list) = list else {
        return Err((StatusCode::NOT_FOUND, "blocklist not found".to_string()));
    };
    let config_interval = state.config.list_refresh_interval;
    match blocklist::fetch_list(
        &list.url,
        list.format,
        list.etag.as_deref(),
        list.last_modified.as_deref(),
    )
    .await
    {
        Ok(FetchOutcome::NotModified) => {
            blocklist::reschedule(&mut list, config_interval);
            state.update_blocklist_meta(&list);
            Ok((
                StatusCode::OK,
                axum::Json(serde_json::json!({
                    "ok": true,
                    "not_modified": true,
                    "entry_count": list.entry_count,
                })),
            ))
        }
        Ok(FetchOutcome::Fetched {
            entries,
            count,
            meta,
        }) => {
            list.entry_count = Some(count);
            blocklist::apply_fetch_meta(&mut list, &meta, config_interval);
            state.upsert_blocklist(&list, Arc::new(entries));
            Ok((
                StatusCode::OK,
                axum::Json(serde_json::json!({ "ok": true, "entry_count": count })),
            ))
        }
        Err(e) => Err((StatusCode::BAD_GATEWAY, format!("fetch failed: {e}"))),
    }
}

async fn api_delete_blocklist(
    State(web): State<WebState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    web.state.delete_blocklist(&id);
    Ok((
        StatusCode::OK,
        axum::Json(serde_json::json!({ "ok": true })),
    ))
}

async fn api_update_blocklist(
    State(web): State<WebState>,
    Path(id): Path<String>,
    axum::extract::Json(body): axum::extract::Json<UpdateListBody>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let state = &web.state;
    let list_state = state.lists_state.load();
    let Some(list) = list_state.lists.iter().find(|l| l.id == id).cloned() else {
        return Err((StatusCode::NOT_FOUND, "blocklist not found".to_string()));
    };
    drop(list_state);

    let mut updated = list.clone();
    if let Some(name) = body.name {
        updated.name = name;
    }
    if body.format.is_some() {
        updated.format = parse_format(body.format.as_deref())?;
    }
    if let Some(enabled) = body.enabled {
        updated.enabled = enabled;
        if enabled {
            // Fetch so a toggled-enabled list is immediately usable. Skip the
            // conditional request because the in-memory parsed entries were
            // cleared when the list was disabled.
            let config_interval = state.config.list_refresh_interval;
            match blocklist::fetch_list(&updated.url, updated.format, None, None).await {
                Ok(FetchOutcome::Fetched {
                    entries,
                    count,
                    meta,
                }) => {
                    updated.entry_count = Some(count);
                    blocklist::apply_fetch_meta(&mut updated, &meta, config_interval);
                    state.upsert_blocklist(&updated, Arc::new(entries));
                }
                Ok(FetchOutcome::NotModified) => {
                    blocklist::reschedule(&mut updated, config_interval);
                    state.upsert_blocklist(&updated, Arc::new(Default::default()));
                }
                Err(e) => {
                    updated.enabled = false;
                    updated.next_refresh_at = None;
                    state.upsert_blocklist(&updated, Arc::new(Default::default()));

                    error!(list = %updated.name, error = %e, "enable triggered blocklist fetch failed");
                }
            }
        } else if !enabled {
            updated.next_refresh_at = None;
            state.upsert_blocklist(&updated, Arc::new(Default::default()));
        }
    }
    Ok((
        StatusCode::OK,
        axum::Json(serde_json::json!({ "ok": true })),
    ))
}

// ---------- settings ----------

#[derive(Deserialize)]
struct SettingsBody {
    block_mode: Option<String>,
}

async fn api_update_settings(
    State(web): State<WebState>,
    body: axum::Json<SettingsBody>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let state = &web.state;
    if let Some(mode) = body.block_mode.as_deref() {
        let mode = match mode {
            "nxdomain" => BlockMode::NXDomain,
            "sinkhole" => BlockMode::Sinkhole,
            other => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("unknown block mode: {other}"),
                ));
            }
        };
        state.set_block_mode(mode);
    }
    Ok((
        StatusCode::OK,
        axum::Json(serde_json::json!({ "ok": true })),
    ))
}
