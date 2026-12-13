//! Manage local users and backend federation from the administrative UI.
use askama::Template;
use axum::{
    extract::{Path, State},
    http::{header::HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    Form,
};
use jellyfin_api::JellyfinClient;
use serde::Deserialize;
use std::collections::HashMap;
use tracing::{error, info};

use crate::{
    application::admin::users::{DiscoveredBackendUser, ServerUserDiscoveryStatus},
    auth::federation::ServerSyncResult,
    auth::service::{AdminUpdateUserError, LocalUser, LoginScreenError, ServerMapping},
    domain::ids::ServerId,
    domain::security::Password,
    http::state::ManagementState,
    libraries::service::{normalize_discovered_collection_type, normalize_library_id},
    servers::storage::Server,
};

pub(crate) struct MergeServerOption {
    pub(crate) id: i64,
    pub(crate) name: String,
    pub(crate) has_admin: bool,
}

#[derive(Template)]
#[template(path = "admin/users.html")]
pub(crate) struct UsersPageTemplate {
    pub(crate) ui_route: String,
    pub(crate) servers: Vec<MergeServerOption>,
}

pub(crate) struct MergeTargetOption {
    pub(crate) id: String,
    pub(crate) username: String,
}

pub(crate) struct LibraryAccessOptionView {
    pub(crate) library_id: String,
    pub(crate) name: String,
    pub(crate) collection_type: String,
    pub(crate) allowed: bool,
}

pub(crate) struct ServerMappingView {
    pub(crate) mapping: ServerMapping,
    pub(crate) server: Server,
    pub(crate) session_count: i64,
    pub(crate) allow_all_libraries: bool,
    pub(crate) allowed_count: usize,
    pub(crate) total_libraries: usize,
    pub(crate) libraries: Vec<LibraryAccessOptionView>,
}

pub(crate) struct UserWithMappings {
    pub(crate) user: LocalUser,
    pub(crate) mappings: Vec<ServerMappingView>,
    pub(crate) available_servers: Vec<Server>, // servers not yet mapped
    pub(crate) other_users: Vec<MergeTargetOption>,
    pub(crate) total_sessions: i64,
    pub(crate) show_on_login_screen: Option<bool>,
}

#[derive(Template)]
#[template(path = "admin/user_list.html")]
pub(crate) struct UserListTemplate {
    pub(crate) users: Vec<UserWithMappings>,
    pub(crate) ui_route: String,
    pub(crate) sync_report: Option<Vec<ServerSyncResult>>,
}

#[derive(Template)]
#[template(path = "admin/user_item.html")]
pub(crate) struct UserItemTemplate {
    pub(crate) uwm: UserWithMappings,
    pub(crate) ui_route: String,
}

#[derive(Template)]
#[template(path = "admin/discovered_users.html")]
pub(crate) struct DiscoveredUsersTemplate {
    pub(crate) discovered_users: Vec<DiscoveredBackendUser>,
    pub(crate) server_statuses: Vec<ServerUserDiscoveryStatus>,
}

#[derive(Deserialize)]
pub(crate) struct AddUserForm {
    pub(crate) username: String,
    pub(crate) password: Password,
    #[serde(default)]
    pub(crate) enable_federation: bool,
}

#[derive(Deserialize)]
pub(crate) struct AddMappingForm {
    pub(crate) user_id: String,
    pub(crate) server_id: ServerId,
    pub(crate) mapped_username: String,
    pub(crate) mapped_password: Password,
}

pub(crate) async fn create_user_with_mappings(
    state: &ManagementState,
    user: LocalUser,
    servers: &[Server],
    all_users: &[LocalUser],
) -> UserWithMappings {
    // Session counts keyed by canonical server URL for template display.
    let mut session_counts: HashMap<String, i64> = HashMap::new();
    if let Ok(rows) = state
        .user_authorization
        .session_counts_by_server(&user.id)
        .await
    {
        for (url, cnt) in rows {
            session_counts.insert(url, cnt);
        }
    }

    let policies = state
        .virtual_library_service
        .list_user_library_policies(&user.id)
        .await
        .unwrap_or_default();
    let discovered_libraries = state
        .virtual_library_service
        .list_discovered_libraries()
        .await
        .unwrap_or_default();

    let mappings_fetch = state
        .user_authorization
        .list_server_mappings(&user.id)
        .await;
    let mut mappings_vec: Vec<ServerMappingView> = Vec::new();
    let mut mapped_server_ids: Vec<ServerId> = Vec::new();
    match mappings_fetch {
        Ok(mappings) => {
            for mapping in mappings {
                if let Some(server) = servers.iter().find(|srv| srv.id == mapping.server_id) {
                    let count = session_counts
                        .get(server.url.as_str())
                        .cloned()
                        .unwrap_or(0);
                    let policy = policies.get(&server.id).cloned().unwrap_or_default();
                    let server_libs: Vec<LibraryAccessOptionView> = discovered_libraries
                        .iter()
                        .filter(|lib| lib.server_id == server.id)
                        .map(|lib| {
                            let norm_id = normalize_library_id(&lib.original_library_id);
                            let allowed = policy.allow_all_libraries
                                || policy.allowed_library_ids.contains(&norm_id);
                            LibraryAccessOptionView {
                                library_id: norm_id,
                                name: lib.name.clone(),
                                collection_type: normalize_discovered_collection_type(Some(
                                    &lib.collection_type,
                                )),
                                allowed,
                            }
                        })
                        .collect();
                    let total_libraries = server_libs.len();
                    let allowed_count = server_libs.iter().filter(|l| l.allowed).count();
                    mappings_vec.push(ServerMappingView {
                        mapping,
                        server: server.clone(),
                        session_count: count,
                        allow_all_libraries: policy.allow_all_libraries,
                        allowed_count,
                        total_libraries,
                        libraries: server_libs,
                    });
                    mapped_server_ids.push(server.id);
                }
            }
        }
        Err(e) => {
            error!("Failed to list mappings: {}", e);
        }
    }
    let available_servers: Vec<Server> = servers
        .iter()
        .filter(|srv| !mapped_server_ids.contains(&srv.id))
        .cloned()
        .collect();
    let user_total_sessions: i64 = mappings_vec.iter().map(|mv| mv.session_count).sum();
    let show_on_login_screen = state
        .user_authorization
        .is_shown_on_login_screen(&user.id)
        .await
        .inspect_err(|e| error!("Failed to read login screen visibility: {}", e))
        .ok();
    let other_users = all_users
        .iter()
        .filter(|other| other.id != user.id)
        .map(|other| MergeTargetOption {
            id: other.id.to_string(),
            username: other.original_username.clone(),
        })
        .collect();
    UserWithMappings {
        user,
        mappings: mappings_vec,
        available_servers,
        other_users,
        total_sessions: user_total_sessions,
        show_on_login_screen,
    }
}

/// Main users page
pub(crate) async fn users_page(State(state): State<ManagementState>) -> impl IntoResponse {
    let raw_servers = state
        .server_storage
        .list_servers()
        .await
        .unwrap_or_default();
    let mut servers = Vec::with_capacity(raw_servers.len());
    for server in raw_servers {
        let has_admin = state
            .server_storage
            .get_server_admin(server.id)
            .await
            .unwrap_or(None)
            .is_some();
        servers.push(MergeServerOption {
            id: server.id.as_i64(),
            name: server.name,
            has_admin,
        });
    }
    let template = UsersPageTemplate {
        ui_route: state.paths.ui_route(),
        servers,
    };
    crate::ui::render(template)
}

pub(crate) async fn get_user_item(state: &ManagementState, user_id: &str) -> impl IntoResponse {
    let servers = match state.server_storage.list_servers().await {
        Ok(s) => s,
        Err(e) => {
            error!("Failed to list servers: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response();
        }
    };

    let user = match state.user_authorization.get_user_by_id(user_id).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Html("<div class=\"alert alert-error\">User not found</div>"),
            )
                .into_response();
        }
        Err(e) => {
            error!("Failed to fetch user by id {}: {}", user_id, e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response();
        }
    };

    // Build UserWithMappings and render single item template
    let all_users = state
        .user_authorization
        .list_users()
        .await
        .unwrap_or_default();
    let uwm = create_user_with_mappings(state, user, &servers, &all_users).await;
    let template = UserItemTemplate {
        uwm,
        ui_route: state.paths.ui_route(),
    };
    crate::ui::render(template)
}

fn with_popup(mut response: Response, message: String) -> Response {
    let payload = serde_json::json!({
        "admin-popup": {
            "message": message,
        }
    })
    .to_string();

    match HeaderValue::from_str(&payload) {
        Ok(value) => {
            response.headers_mut().insert("HX-Trigger", value);
        }
        Err(e) => {
            error!("Failed to set HX-Trigger popup header: {}", e);
        }
    }

    response
}

async fn user_item_with_popup(state: &ManagementState, user_id: &str, message: String) -> Response {
    let response = get_user_item(state, user_id).await.into_response();
    with_popup(response, message)
}

async fn get_user_list_impl(
    state: &ManagementState,
    report: Option<Vec<ServerSyncResult>>,
) -> impl IntoResponse {
    // Fetch servers once for mapping lookup
    let servers = match state.server_storage.list_servers().await {
        Ok(s) => s,
        Err(e) => {
            error!("Failed to list servers: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response();
        }
    };

    match state.user_authorization.list_users().await {
        Ok(users) => {
            let mut result = Vec::new();
            for user in &users {
                result.push(create_user_with_mappings(state, user.clone(), &servers, &users).await);
            }

            let template = UserListTemplate {
                users: result,
                ui_route: state.paths.ui_route(),
                sync_report: report,
            };
            crate::ui::render(template)
        }
        Err(e) => {
            error!("Failed to list users: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response()
        }
    }
}

/// Create one unified local user and map it across selected servers with
/// per-server backend usernames and passwords (scaling to any number of servers).
pub(crate) async fn merge_create_user(
    State(state): State<ManagementState>,
    body: String,
) -> Response {
    let mut params: HashMap<String, String> = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
        params.insert(k.into_owned(), v.into_owned());
    }

    let username = params
        .get("username")
        .map(|s| s.trim())
        .unwrap_or_default()
        .to_string();
    if username.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Html("<div class=\"alert alert-error\">Unified username is required</div>"),
        )
            .into_response();
    }
    let password = Password::from(params.get("password").cloned().unwrap_or_default());

    let user = match state
        .user_authorization
        .create_user(&username, &password)
        .await
    {
        Ok(user) => user,
        Err(sqlx::Error::Database(db_err)) if db_err.is_unique_violation() => {
            return (
                StatusCode::CONFLICT,
                Html("<div class=\"alert alert-error\">A user with that unified username already exists</div>"),
            )
                .into_response();
        }
        Err(e) => {
            error!("Failed to create merged user: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Failed to create user</div>"),
            )
                .into_response();
        }
    };

    let servers = state
        .server_storage
        .list_servers()
        .await
        .unwrap_or_default();
    let mut report = Vec::new();
    for server in servers {
        let sid = server.id.as_i64();
        let include_key = format!("include_server_{sid}");
        if !params.contains_key(&include_key) {
            continue;
        }
        let mapped_username = params
            .get(&format!("mapped_username_{sid}"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| username.clone());
        let use_local_pw = params.contains_key(&format!("use_local_password_{sid}"));
        let mapped_password = if use_local_pw {
            password.clone()
        } else {
            Password::from(
                params
                    .get(&format!("mapped_password_{sid}"))
                    .cloned()
                    .unwrap_or_default(),
            )
        };
        let create_if_missing = params.contains_key(&format!("create_if_missing_{sid}"));
        let res = state
            .federated_users
            .sync_user_to_server(
                &server,
                &mapped_username,
                &mapped_password,
                &user.id,
                create_if_missing,
            )
            .await;
        report.push(res);
    }

    get_user_list_impl(&state, (!report.is_empty()).then_some(report))
        .await
        .into_response()
}

#[derive(Deserialize)]
pub(crate) struct UpdateUserAccountForm {
    pub(crate) username: String,
    #[serde(default)]
    pub(crate) new_password: String,
}

/// Rename a local user and/or update their local Jellyswarrm password.
pub(crate) async fn update_user_account(
    State(state): State<ManagementState>,
    Path(user_id): Path<String>,
    Form(form): Form<UpdateUserAccountForm>,
) -> Response {
    let new_pw = (!form.new_password.is_empty()).then(|| Password::from(form.new_password.clone()));
    match state
        .user_authorization
        .admin_update_user_account(&user_id, Some(&form.username), new_pw.as_ref())
        .await
    {
        Ok(password_changed) => {
            if password_changed {
                let _ = state
                    .user_authorization
                    .delete_all_sessions_for_user(&user_id)
                    .await;
                state.sessions.end_user_sessions(&user_id).await;
            }
            user_item_with_popup(
                &state,
                &user_id,
                if password_changed {
                    "Updated username and Jellyswarrm password (active sessions reset).".to_string()
                } else {
                    "Updated username (password kept unchanged).".to_string()
                },
            )
            .await
        }
        Err(AdminUpdateUserError::NotFound) => (
            StatusCode::NOT_FOUND,
            Html("<div class=\"alert alert-error\">User not found</div>"),
        )
            .into_response(),
        Err(err) => user_item_with_popup(&state, &user_id, err.to_string()).await,
    }
}

#[derive(Deserialize)]
pub(crate) struct MergeFromUserForm {
    pub(crate) source_user_id: String,
}

/// Merge another local Jellyswarrm user's mappings into `target_user_id`.
pub(crate) async fn merge_from_user(
    State(state): State<ManagementState>,
    Path(target_user_id): Path<String>,
    Form(form): Form<MergeFromUserForm>,
) -> Response {
    match state
        .user_authorization
        .merge_local_users(&target_user_id, &form.source_user_id)
        .await
    {
        Ok(Some(report)) => {
            state.sessions.end_user_sessions(&form.source_user_id).await;
            state.sessions.end_user_sessions(&target_user_id).await;
            let response = get_user_list_impl(&state, None).await.into_response();
            with_popup(
                response,
                format!(
                    "Merged user: moved {} server mapping(s), skipped {} duplicate server(s).",
                    report.moved_mappings, report.skipped_conflicts
                ),
            )
        }
        Ok(None) => {
            user_item_with_popup(
                &state,
                &target_user_id,
                "Select a different valid user to merge.".to_string(),
            )
            .await
        }
        Err(e) => {
            error!("Failed to merge users: {}", e);
            user_item_with_popup(
                &state,
                &target_user_id,
                "Failed to merge user mappings.".to_string(),
            )
            .await
        }
    }
}

/// List users with mappings
pub(crate) async fn get_user_list(State(state): State<ManagementState>) -> impl IntoResponse {
    get_user_list_impl(&state, None).await
}

/// Discover users across all configured backend servers with admin credentials.
pub(crate) async fn get_discovered_users(
    State(state): State<ManagementState>,
) -> impl IntoResponse {
    let report = state.user_administration.discover_backend_users().await;
    let template = DiscoveredUsersTemplate {
        discovered_users: report.users,
        server_statuses: report.server_statuses,
    };
    crate::ui::render(template)
}

/// Add user
pub(crate) async fn add_user(
    State(state): State<ManagementState>,
    Form(form): Form<AddUserForm>,
) -> Response {
    if form.username.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Html("<div class=\"alert alert-error\">Username required</div>"),
        )
            .into_response();
    }
    match state
        .user_authorization
        .create_user(&form.username, &form.password)
        .await
    {
        Ok(user) => {
            info!("Created user {}", form.username);

            // Sync to all servers if enabled
            let report = if form.enable_federation {
                Some(
                    state
                        .federated_users
                        .sync_user_to_all_servers(&form.username, &form.password, &user.id)
                        .await,
                )
            } else {
                None
            };

            get_user_list_impl(&state, report).await.into_response()
        }
        Err(sqlx::Error::Database(db_err)) if db_err.is_unique_violation() => (
            StatusCode::CONFLICT,
            Html("<div class=\"alert alert-error\">User already exists</div>"),
        )
            .into_response(),
        Err(e) => {
            error!("Failed to create user: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Failed to create user</div>"),
            )
                .into_response()
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct DeleteUserForm {
    #[serde(default)]
    pub(crate) delete_federated: bool,
}

/// Delete user
pub(crate) async fn delete_user(
    State(state): State<ManagementState>,
    Path(user_id): Path<String>,
    Form(form): Form<DeleteUserForm>,
) -> Response {
    // 1. Get user to get username for remote deletion
    let username = match state.user_authorization.get_user_by_id(&user_id).await {
        Ok(Some(u)) => u.original_username,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Html("<div class=\"alert alert-error\">User not found</div>"),
            )
                .into_response()
        }
        Err(e) => {
            error!("Failed to fetch user by id {}: {}", user_id, e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Database error</div>"),
            )
                .into_response();
        }
    };

    // 2. Delete from federated servers if requested
    let report = if form.delete_federated {
        Some(
            state
                .federated_users
                .delete_user_from_all_servers(&username)
                .await,
        )
    } else {
        None
    };

    // 3. Delete locally
    match state.user_authorization.delete_user(&user_id).await {
        Ok(true) => {
            state.sessions.end_user_sessions(&user_id).await;
            get_user_list_impl(&state, report).await.into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Html("<div class=\"alert alert-error\">User not found</div>"),
        )
            .into_response(),
        Err(e) => {
            error!("Delete user error: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Failed to delete user</div>"),
            )
                .into_response()
        }
    }
}

/// Add mapping
pub(crate) async fn add_mapping(
    State(state): State<ManagementState>,
    Form(form): Form<AddMappingForm>,
) -> Response {
    if form.mapped_username.trim().is_empty() {
        return user_item_with_popup(
            &state,
            &form.user_id,
            "Mapping username is required.".to_string(),
        )
        .await;
    }

    info!(
        "Validating mapping credentials for local user '{}' on '{}' as mapped user '{}'.",
        form.user_id, form.server_id, form.mapped_username
    );

    let all_servers = match state.server_storage.list_servers().await {
        Ok(servers) => servers,
        Err(e) => {
            error!("Failed to list servers while adding mapping: {}", e);
            return user_item_with_popup(
                &state,
                &form.user_id,
                "Could not load servers while validating this mapping.".to_string(),
            )
            .await;
        }
    };

    let server = match all_servers.into_iter().find(|s| s.id == form.server_id) {
        Some(server) => server,
        None => {
            return user_item_with_popup(
                &state,
                &form.user_id,
                "Selected server was not found. Please refresh and try again.".to_string(),
            )
            .await;
        }
    };

    let client = match JellyfinClient::new(server.url.as_str(), crate::config::CLIENT_INFO.clone())
    {
        Ok(client) => client,
        Err(e) => {
            error!(
                "Failed to create jellyfin client for {}: {}",
                server.name, e
            );
            return user_item_with_popup(
                &state,
                &form.user_id,
                format!("Failed to connect to selected server '{}'.", server.name),
            )
            .await;
        }
    };

    match client
        .authenticate_by_name(&form.mapped_username, form.mapped_password.as_str())
        .await
    {
        Ok(_) => {
            info!(
                "Mapping credentials validated for local user '{}' on server '{}' as mapped user '{}'.",
                form.user_id, server.name, form.mapped_username
            );
        }
        Err(jellyfin_api::error::Error::AuthenticationFailed(_)) => {
            info!(
                "Mapping validation failed for local user '{}' on server '{}' as mapped user '{}': invalid credentials.",
                form.user_id, server.name, form.mapped_username
            );
            return user_item_with_popup(
                &state,
                &form.user_id,
                format!(
                    "Validation failed on server '{}': username or password is incorrect.",
                    server.name
                ),
            )
            .await;
        }
        Err(e) => {
            error!(
                "Failed to validate mapping credentials for user '{}' on server '{}': {}",
                form.user_id, server.name, e
            );
            return user_item_with_popup(
                &state,
                &form.user_id,
                format!(
                    "Could not validate credentials on server '{}': {}",
                    server.name, e
                ),
            )
            .await;
        }
    }

    let admin_password = { (&state.credentials.password()).into() };

    match state
        .user_authorization
        .add_server_mapping(
            &form.user_id,
            &server,
            &form.mapped_username,
            &form.mapped_password,
            Some(&admin_password),
        )
        .await
    {
        Ok(mapping_id) => {
            info!(
                "Saved mapping {} for local user '{}' to server '{}' as mapped user '{}'.",
                mapping_id, form.user_id, server.name, form.mapped_username
            );
            get_user_item(&state, &form.user_id).await.into_response()
        }
        Err(e) => {
            error!(
                "Failed to save mapping for local user '{}' to server '{}': {}",
                form.user_id, server.name, e
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Failed to add mapping</div>"),
            )
                .into_response()
        }
    }
}

/// Update per-server library access allowlist for a user.
pub(crate) async fn update_user_server_libraries(
    State(state): State<ManagementState>,
    Path((user_id, server_id)): Path<(String, ServerId)>,
    body: String,
) -> Response {
    let mut allow_all = false;
    let mut allowed_ids = Vec::new();
    for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
        if k == "allow_all_libraries" && (v == "true" || v == "1" || v == "on") {
            allow_all = true;
        } else if k == "library_id" {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                allowed_ids.push(trimmed.to_string());
            }
        }
    }

    match state
        .virtual_library_service
        .set_user_server_library_policy(&user_id, server_id, allow_all, &allowed_ids)
        .await
    {
        Ok(()) => {
            let msg = if allow_all {
                "Updated library access: all libraries allowed on this server.".to_string()
            } else {
                format!(
                    "Updated library access: {} library(ies) allowed on this server.",
                    allowed_ids.len()
                )
            };
            user_item_with_popup(&state, &user_id, msg).await
        }
        Err(e) => {
            error!("Failed to update user library policy: {}", e);
            user_item_with_popup(
                &state,
                &user_id,
                "Failed to save library access policy.".to_string(),
            )
            .await
        }
    }
}

/// Delete mapping
pub(crate) async fn delete_mapping(
    State(state): State<ManagementState>,
    Path((user_id, mapping_id)): Path<(String, i64)>,
) -> Response {
    match state
        .user_authorization
        .delete_server_mapping(mapping_id)
        .await
    {
        Ok(true) => get_user_item(&state, &user_id).await.into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Html("<div class=\"alert alert-error\">Mapping not found</div>"),
        )
            .into_response(),
        Err(e) => {
            error!("Delete mapping error: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Failed to delete mapping</div>"),
            )
                .into_response()
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct LoginScreenForm {
    /// Unchecked checkboxes are omitted from the form body, so absent means hidden.
    #[serde(default)]
    pub(crate) show_on_login_screen: bool,
}

/// Show or hide a user's profile tile on client login screens.
pub(crate) async fn set_login_screen_visibility(
    State(state): State<ManagementState>,
    Path(user_id): Path<String>,
    Form(form): Form<LoginScreenForm>,
) -> Response {
    match state
        .user_authorization
        .set_shown_on_login_screen(&user_id, form.show_on_login_screen)
        .await
    {
        // The switch itself shows the new state, so no popup is needed.
        Ok(true) => get_user_item(&state, &user_id).await.into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Html("<div class=\"alert alert-error\">User not found</div>"),
        )
            .into_response(),
        Err(LoginScreenError::UnsafeName) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "This username cannot be displayed safely on client login screens",
        )
            .into_response(),
        Err(LoginScreenError::Database(e)) => {
            error!("Failed to update login screen visibility: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Failed to update login screen visibility</div>"),
            )
                .into_response()
        }
    }
}

/// Delete sessions
pub(crate) async fn delete_sessions(
    State(state): State<ManagementState>,
    Path(user_id): Path<String>,
) -> Response {
    match state
        .user_authorization
        .delete_all_sessions_for_user(&user_id)
        .await
    {
        Ok(_) => {
            state.sessions.end_user_sessions(&user_id).await;
            get_user_item(&state, &user_id).await.into_response()
        }
        Err(e) => {
            error!("Delete user error: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Failed to delete usersessions</div>"),
            )
                .into_response()
        }
    }
}
