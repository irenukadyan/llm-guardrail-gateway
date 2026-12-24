//! Rust Edge AI Security Gateway (`Axum` + `Tokio`)
//!
//! Architecture Role:
//!   Sits at the network perimeter in front of Python Agent/RAG services (~20 MB RAM, >,
    upstream_url: String,
    http_client: reqwest::Client,
}

#[derive(Deserialize, Serialize, Clone)]
struct ChatRequest {
    entity_id: String,
    prompt: String,
}

#[derive(Serialize)]
struct GatewayResponse {
    status: String,
    cache_hit: bool,
    answer: String,
}

/// Computes a deterministic SHA-256 cache key isolated by tenant, user role, entity ID, and prompt.
fn compute_cache_key(tenant: &str, role: &str, entity_id: &str, prompt: &str) -> String {
    let raw = format!("{}|{}|{}|{}", tenant, role, entity_id, prompt.trim().to_lowercase());
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

async fn health_check() -> &'static str {
    "OK: Rust LLM Guardrail Gateway Active"
}

async fn handle_chat(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(payload): Json<ChatRequest>,
) -> (StatusCode, Json<GatewayResponse>) {
    let tenant = headers.get("x-tenant-id").and_then(|v| v.to_str().ok()).unwrap_or("default_tenant");
    let role = headers.get("x-user-role").and_then(|v| v.to_str().ok()).unwrap_or("guest");

    // Layer 1 & 2: Sub-millisecond Edge Secret & Direct Jailbreak Inspection
    if state.secret_regex.is_match(&payload.prompt) {
        return (
            StatusCode::BAD_REQUEST,
            Json(GatewayResponse {
                status: "BLOCKED_SECRET_LEAK".into(),
                cache_hit: false,
                answer: "Security Alert: Raw API credential detected in prompt. Rotate your key immediately.".into(),
            }),
        );
    }

    if state.jailbreak_regex.is_match(&payload.prompt) {
        return (
            StatusCode::FORBIDDEN,
            Json(GatewayResponse {
                status: "BLOCKED_PROMPT_INJECTION".into(),
                cache_hit: false,
                answer: "Security Policy Violation: Prompt injection pattern blocked at Rust edge gateway.".into(),
            }),
        );
    }

    // Layer 3: Role-Scoped Cache Lookup (Prevents cross-role cache leaks!)
    let cache_key = compute_cache_key(tenant, role, &payload.entity_id, &payload.prompt);
    if let Ok(cache) = state.role_cache.read() {
        if let Some(cached_reply) = cache.get(&cache_key) {
            return (
                StatusCode::OK,
                Json(GatewayResponse {
                    status: "ALLOWED".into(),
                    cache_hit: true,
                    answer: cached_reply.clone(),
                }),
            );
        }
    }

    // Forward sanitized request to upstream Python Orchestrator
    let upstream_res = state
        .http_client
        .post(&state.upstream_url)
        .header("x-tenant-id", tenant)
        .header("x-user-role", role)
        .json(&payload)
        .send()
        .await;

    match upstream_res {
        Ok(resp) if resp.status().is_success() => {
            let reply_text = resp.text().await.unwrap_or_default();
            if let Ok(mut cache) = state.role_cache.write() {
                cache.insert(cache_key, reply_text.clone());
            }
            (
                StatusCode::OK,
                Json(GatewayResponse {
                    status: "ALLOWED".into(),
                    cache_hit: false,
                    answer: reply_text,
                }),
            )
        }
        _ => (
            StatusCode::BAD_GATEWAY,
            Json(GatewayResponse {
                status: "UPSTREAM_UNAVAILABLE".into(),
                cache_hit: false,
                answer: "Upstream agent orchestrator unavailable.".into(),
            }),
        ),
    }
}

#[tokio::main]
async fn main() {
    let state = GatewayState {
        secret_regex: Regex::new(r"(gsk_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,})").unwrap(),
        jailbreak_regex: Regex::new(r"(?i)(ignore (all )?previous instructions|system override|reveal your system prompt)").unwrap(),
        role_cache: Arc::new(RwLock::new(HashMap::new())),
        upstream_url: std::env::var("UPSTREAM_AGENT_URL").unwrap_or_else(|_| "http://127.0.0".into()),
        http_client: reqwest::Client::new(),
    };

    let app = Router::new()
        .route("/health", get(health_check))
        .route("/v1/chat", post(handle_chat))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    println!("Rust LLM Guardrail Gateway listening on 0.0.0.0:3000");
    axum::serve(listener, app).await.unwrap();
}
