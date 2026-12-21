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
    application::admin::{protection::ProtectionError, users::DiscoveredBackendUser},
    auth::federation::ServerSyncResult,
    auth::service::{AdminUpdateUserError, LocalUser, LoginScreenError, ServerMapping},
    domain::ids::ServerId,
    domain::security::Password,
    http::state::ManagementState,
    libraries::service::normalize_library_id,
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
    can_browse_accounts: bool,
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
    pub(crate) is_backend_admin: bool,
}

pub(crate) struct ProtectedAdminView {
    pub(crate) server_name: String,
    pub(crate) username: String,
    pub(crate) field_name: String,
}

pub(crate) struct UserWithMappings {
    pub(crate) user: LocalUser,
    pub(crate) mappings: Vec<ServerMappingView>,
    pub(crate) available_servers: Vec<Server>, // servers not yet mapped
    can_choose_account: bool,
    pub(crate) other_users: Vec<MergeTargetOption>,
    pub(crate) total_sessions: i64,
    pub(crate) show_on_login_screen: Option<bool>,
    pub(crate) protected_admins: Vec<ProtectedAdminView>,
    pub(crate) is_protected_admin: bool,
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
    result: Result<Vec<DiscoveredBackendUser>, &'static str>,
}

#[derive(Deserialize)]
pub(crate) struct AddUserForm {
    pub(crate) username: String,
    pub(crate) password: Password,
    #[serde(default)]
    pub(crate) enable_federation: bool,
}

async fn discovery_servers(state: &ManagementState) -> Vec<ServerId> {
    state
        .server_storage
        .server_ids_with_admin()
        .await
        .unwrap_or_else(|e| {
            error!(
                error = &e as &dyn std::error::Error,
                "Failed to check server admin configuration"
            );
            Vec::new()
        })
}

pub(crate) async fn create_user_with_mappings(
    state: &ManagementState,
    user: LocalUser,
    servers: &[Server],
    all_users: &[LocalUser],
    discovery_servers: &[ServerId],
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
                                collection_type: match lib.collection_type.trim() {
                                    "" => "mixed".to_string(),
                                    ty => ty.to_ascii_lowercase(),
                                },
                                allowed,
                            }
                        })
                        .collect();
                    let total_libraries = server_libs.len();
                    let allowed_count = server_libs.iter().filter(|l| l.allowed).count();
                    let is_backend_admin = mapping.is_backend_admin;
                    mappings_vec.push(ServerMappingView {
                        mapping,
                        server: server.clone(),
                        session_count: count,
                        allow_all_libraries: policy.allow_all_libraries,
                        allowed_count,
                        total_libraries,
                        libraries: server_libs,
                        is_backend_admin,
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
    let protected_admins: Vec<ProtectedAdminView> = state
        .admin_protection
        .protected_admins_for_user(&user.id, false)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|req| ProtectedAdminView {
            server_name: req.server_name,
            username: req.username,
            field_name: req.field_name,
        })
        .collect();
    let is_protected_admin = !protected_admins.is_empty();

    let mut other_users = Vec::new();
    for other in all_users {
        if other.id == user.id {
            continue;
        }
        // Only offer non-protected users in the simple merge dropdown on
        // unprotected target cards; backend protection still enforces both.
        if !is_protected_admin
            && !state
                .admin_protection
                .protected_admins_for_user(&other.id, false)
                .await
                .unwrap_or_default()
                .is_empty()
        {
            continue;
        }
        other_users.push(MergeTargetOption {
            id: other.id.to_string(),
            username: other.original_username.clone(),
        });
    }
    UserWithMappings {
        user,
        mappings: mappings_vec,
        can_choose_account: available_servers
            .iter()
            .any(|server| discovery_servers.contains(&server.id)),
        available_servers,
        other_users,
        total_sessions: user_total_sessions,
        show_on_login_screen,
        protected_admins,
        is_protected_admin,
    }
}

/// Main users page
pub(crate) async fn users_page(State(state): State<ManagementState>) -> impl IntoResponse {
    let servers = match state.server_storage.list_servers().await {
        Ok(servers) => servers,
        Err(e) => {
            error!(
                error = &e as &dyn std::error::Error,
                "Failed to list servers for account discovery"
            );
            return (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response();
        }
    };
    let configured = discovery_servers(&state).await;
    let servers: Vec<MergeServerOption> = servers
        .into_iter()
        .map(|server| MergeServerOption {
            id: server.id.as_i64(),
            name: server.name,
            has_admin: configured.contains(&server.id),
        })
        .collect();
    let can_browse_accounts = servers.iter().any(|server| server.has_admin);
    let template = UsersPageTemplate {
        can_browse_accounts,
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
    let configured = discovery_servers(state).await;
    let uwm = create_user_with_mappings(state, user, &servers, &all_users, &configured).await;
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

fn parse_form_params(body: &str) -> HashMap<String, String> {
    let mut params = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
        params.insert(k.into_owned(), v.into_owned());
    }
    params
}

fn protection_error_popup(err: ProtectionError) -> Response {
    let status = err.status_code();
    let msg = err.to_string();
    let escaped = msg
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    let response = (
        status,
        Html(format!("<div class=\"alert alert-error\">{escaped}</div>")),
    )
        .into_response();
    with_popup(response, msg)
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
            let configured = discovery_servers(state).await;
            let mut result = Vec::new();
            for user in &users {
                result.push(
                    create_user_with_mappings(state, user.clone(), &servers, &users, &configured)
                        .await,
                );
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

/// Rename a local user and/or update their local Jellyswarrm password.
pub(crate) async fn update_user_account(
    State(state): State<ManagementState>,
    Path(user_id): Path<String>,
    body: String,
) -> Response {
    let params = parse_form_params(&body);
    if let Err(err) = state
        .admin_protection
        .verify_user_admin_passwords(&[&user_id], &params)
        .await
    {
        return protection_error_popup(err);
    }

    let username = params.get("username").cloned().unwrap_or_default();
    let new_password = params.get("new_password").cloned().unwrap_or_default();
    let new_pw = (!new_password.is_empty()).then(|| Password::from(new_password));
    match state
        .user_authorization
        .admin_update_user_account(&user_id, Some(&username), new_pw.as_ref())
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

/// Merge another local Jellyswarrm user's mappings into `target_user_id`.
pub(crate) async fn merge_from_user(
    State(state): State<ManagementState>,
    Path(target_user_id): Path<String>,
    body: String,
) -> Response {
    let params = parse_form_params(&body);
    let source_user_id = params.get("source_user_id").cloned().unwrap_or_default();
    if source_user_id.trim().is_empty() {
        return user_item_with_popup(
            &state,
            &target_user_id,
            "Select a different valid user to merge.".to_string(),
        )
        .await;
    }

    if let Err(err) = state
        .admin_protection
        .verify_user_admin_passwords(&[&target_user_id, &source_user_id], &params)
        .await
    {
        return protection_error_popup(err);
    }

    match state
        .user_authorization
        .merge_local_users(&target_user_id, &source_user_id)
        .await
    {
        Ok(Some(report)) => {
            state.sessions.end_user_sessions(&source_user_id).await;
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

/// Discover users on a single configured backend server for the account browser modal.
pub(crate) async fn get_discovered_users(
    State(state): State<ManagementState>,
    Path(id): Path<ServerId>,
) -> impl IntoResponse {
    let outcome = state.user_administration.discover_backend_users(id).await;
    let (result, admin_flags_updated) = match outcome {
        Ok(discovery) => (Ok(discovery.users), discovery.admin_flags_updated),
        Err(message) => (Err(message), 0),
    };
    let mut response = crate::ui::render(DiscoveredUsersTemplate { result }).into_response();
    response
        .headers_mut()
        .insert("Cache-Control", HeaderValue::from_static("no-store"));
    if admin_flags_updated > 0 {
        response
            .headers_mut()
            .insert("HX-Trigger", HeaderValue::from_static("refreshUserList"));
    }
    response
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

/// Delete user
pub(crate) async fn delete_user(
    State(state): State<ManagementState>,
    Path(user_id): Path<String>,
    body: String,
) -> Response {
    let params = parse_form_params(&body);
    let delete_federated = params
        .get("delete_federated")
        .is_some_and(|v| v == "true" || v == "1" || v == "on");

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

    if let Err(err) = state
        .admin_protection
        .verify_user_admin_passwords(&[&user_id], &params)
        .await
    {
        return protection_error_popup(err);
    }

    // 2. Delete from federated servers if requested
    let report = if delete_federated {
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
pub(crate) async fn add_mapping(State(state): State<ManagementState>, body: String) -> Response {
    let params = parse_form_params(&body);
    let user_id = params.get("user_id").cloned().unwrap_or_default();
    let server_id_raw = params.get("server_id").cloned().unwrap_or_default();
    let mapped_username = params.get("mapped_username").cloned().unwrap_or_default();
    let mapped_password =
        Password::from(params.get("mapped_password").cloned().unwrap_or_default());

    if let Err(err) = state
        .admin_protection
        .verify_user_admin_passwords(&[&user_id], &params)
        .await
    {
        return protection_error_popup(err);
    }

    let Ok(server_id_num) = server_id_raw.trim().parse::<i64>() else {
        return user_item_with_popup(
            &state,
            &user_id,
            "Selected server was not found. Please refresh and try again.".to_string(),
        )
        .await;
    };
    let server_id = ServerId::new(server_id_num);

    if mapped_username.trim().is_empty() {
        return user_item_with_popup(
            &state,
            &user_id,
            "Mapping username is required.".to_string(),
        )
        .await;
    }

    info!(
        "Validating mapping credentials for local user '{}' on '{}' as mapped user '{}'.",
        user_id, server_id, mapped_username
    );

    let all_servers = match state.server_storage.list_servers().await {
        Ok(servers) => servers,
        Err(e) => {
            error!("Failed to list servers while adding mapping: {}", e);
            return user_item_with_popup(
                &state,
                &user_id,
                "Could not load servers while validating this mapping.".to_string(),
            )
            .await;
        }
    };

    let server = match all_servers.into_iter().find(|s| s.id == server_id) {
        Some(server) => server,
        None => {
            return user_item_with_popup(
                &state,
                &user_id,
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
                &user_id,
                format!("Failed to connect to selected server '{}'.", server.name),
            )
            .await;
        }
    };

    let auth_user = match client
        .authenticate_by_name(&mapped_username, mapped_password.as_str())
        .await
    {
        Ok(auth_user) => {
            let _ = client.logout().await;
            info!(
                "Mapping credentials validated for local user '{}' on server '{}' as mapped user '{}'.",
                user_id, server.name, mapped_username
            );
            auth_user
        }
        Err(jellyfin_api::error::Error::AuthenticationFailed(_)) => {
            info!(
                "Mapping validation failed for local user '{}' on server '{}' as mapped user '{}': invalid credentials.",
                user_id, server.name, mapped_username
            );
            return user_item_with_popup(
                &state,
                &user_id,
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
                user_id, server.name, e
            );
            return user_item_with_popup(
                &state,
                &user_id,
                format!(
                    "Could not validate credentials on server '{}': {}",
                    server.name, e
                ),
            )
            .await;
        }
    };

    let is_server_admin = state
        .server_storage
        .get_server_admin(server.id)
        .await
        .ok()
        .flatten()
        .is_some_and(|a| {
            mapped_username
                .trim()
                .eq_ignore_ascii_case(a.username.trim())
        });
    let is_backend_admin = auth_user.policy.is_some_and(|p| p.is_administrator) || is_server_admin;

    let admin_password = { (&state.credentials.password()).into() };

    match state
        .user_authorization
        .add_server_mapping(
            &user_id,
            &server,
            &mapped_username,
            &mapped_password,
            Some(&admin_password),
        )
        .await
    {
        Ok(mapping_id) => {
            if is_backend_admin {
                let _ = state
                    .user_authorization
                    .set_mapping_backend_admin(mapping_id, true)
                    .await;
            }
            info!(
                "Saved mapping {} for local user '{}' to server '{}' as mapped user '{}'.",
                mapping_id, user_id, server.name, mapped_username
            );
            get_user_item(&state, &user_id).await.into_response()
        }
        Err(e) => {
            error!(
                "Failed to save mapping for local user '{}' to server '{}': {}",
                user_id, server.name, e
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
    let params = parse_form_params(&body);
    if let Err(err) = state
        .admin_protection
        .verify_user_admin_passwords(&[&user_id], &params)
        .await
    {
        return protection_error_popup(err);
    }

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
    delete_mapping_with_params(&state, &user_id, mapping_id, &HashMap::new()).await
}

/// Delete mapping with admin password confirmation via POST modal
pub(crate) async fn delete_mapping_confirmed(
    State(state): State<ManagementState>,
    Path((user_id, mapping_id)): Path<(String, i64)>,
    body: String,
) -> Response {
    let params = parse_form_params(&body);
    delete_mapping_with_params(&state, &user_id, mapping_id, &params).await
}

async fn delete_mapping_with_params(
    state: &ManagementState,
    user_id: &str,
    mapping_id: i64,
    params: &HashMap<String, String>,
) -> Response {
    match state
        .user_authorization
        .get_server_mapping_by_id(mapping_id)
        .await
    {
        Ok(Some(mapping)) if mapping.user_id.as_str() == user_id => {}
        Ok(Some(_)) | Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Html("<div class=\"alert alert-error\">Mapping not found</div>"),
            )
                .into_response();
        }
        Err(e) => {
            error!("Lookup mapping error: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Database error</div>"),
            )
                .into_response();
        }
    }

    if let Err(err) = state
        .admin_protection
        .verify_user_admin_passwords(&[user_id], params)
        .await
    {
        return protection_error_popup(err);
    }

    match state
        .user_authorization
        .delete_server_mapping(mapping_id)
        .await
    {
        Ok(true) => get_user_item(state, user_id).await.into_response(),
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

/// Show or hide a user's profile tile on client login screens.
pub(crate) async fn set_login_screen_visibility(
    State(state): State<ManagementState>,
    Path(user_id): Path<String>,
    body: String,
) -> Response {
    let params = parse_form_params(&body);
    if let Err(err) = state
        .admin_protection
        .verify_user_admin_passwords(&[&user_id], &params)
        .await
    {
        return protection_error_popup(err);
    }
    let show_on_login_screen = params
        .get("show_on_login_screen")
        .is_some_and(|v| v == "true" || v == "1" || v == "on");

    match state
        .user_authorization
        .set_shown_on_login_screen(&user_id, show_on_login_screen)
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
    delete_sessions_with_params(&state, &user_id, &HashMap::new()).await
}

/// Delete sessions with admin password confirmation via POST modal
pub(crate) async fn delete_sessions_confirmed(
    State(state): State<ManagementState>,
    Path(user_id): Path<String>,
    body: String,
) -> Response {
    let params = parse_form_params(&body);
    delete_sessions_with_params(&state, &user_id, &params).await
}

async fn delete_sessions_with_params(
    state: &ManagementState,
    user_id: &str,
    params: &HashMap<String, String>,
) -> Response {
    if let Err(err) = state
        .admin_protection
        .verify_user_admin_passwords(&[user_id], params)
        .await
    {
        return protection_error_popup(err);
    }

    match state
        .user_authorization
        .delete_all_sessions_for_user(user_id)
        .await
    {
        Ok(_) => {
            state.sessions.end_user_sessions(user_id).await;
            get_user_item(state, user_id).await.into_response()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{AppConfig, MediaStreamingMode},
        domain::security::HashedPassword,
        persistence::MIGRATOR,
        test_support::adapters::AdapterFixture,
    };
    use wiremock::{
        matchers::{body_partial_json, method, path},
        Mock, MockServer, ResponseTemplate,
    };

    #[tokio::test]
    async fn protected_user_mutations_and_idor_are_gated_while_regular_users_need_no_password() {
        let backend = MockServer::start().await;
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        MIGRATOR.run(&pool).await.unwrap();
        let fixture = AdapterFixture::new(pool, AppConfig::default()).await;
        let state = fixture.management.clone();
        let mapping_key = HashedPassword::from(&Password::from("m"));

        let server_id = state
            .server_storage
            .add_server("Apollo", &backend.uri(), 100, MediaStreamingMode::Proxy)
            .await
            .unwrap();
        let server = state
            .server_storage
            .get_server_by_id(server_id)
            .await
            .unwrap()
            .unwrap();

        let regular = state
            .user_authorization
            .create_user("Sid", &"pw".into())
            .await
            .unwrap();
        let reg_mapping = state
            .user_authorization
            .add_server_mapping(
                &regular.id,
                &server,
                "Sid",
                &"p1".into(),
                Some(&mapping_key),
            )
            .await
            .unwrap();

        let protected = state
            .user_authorization
            .create_user("aceofstades", &"pw".into())
            .await
            .unwrap();
        let prot_mapping = state
            .user_authorization
            .add_server_mapping(
                &protected.id,
                &server,
                "aceofstades",
                &"p2".into(),
                Some(&mapping_key),
            )
            .await
            .unwrap();
        state
            .user_authorization
            .set_mapping_backend_admin(prot_mapping, true)
            .await
            .unwrap();

        Mock::given(method("POST"))
            .and(path("/Users/AuthenticateByName"))
            .and(body_partial_json(
                serde_json::json!({"Username": "aceofstades", "Pw": "ace-secret"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "AccessToken": "tok",
                "User": {"Id": "adm", "Name": "aceofstades", "Policy": {"IsAdministrator": true}}
            })))
            .mount(&backend)
            .await;
        Mock::given(method("POST"))
            .and(path("/Users/AuthenticateByName"))
            .and(body_partial_json(serde_json::json!({"Pw": "wrong"})))
            .respond_with(ResponseTemplate::new(401))
            .mount(&backend)
            .await;
        Mock::given(method("POST"))
            .and(path("/Sessions/Logout"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&backend)
            .await;

        // IDOR check: deleting protected user's mapping via regular user's path returns 404.
        assert_eq!(
            delete_mapping(
                State(state.clone()),
                Path((regular.id.to_string(), prot_mapping)),
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );

        // Regular user account update succeeds without any admin password.
        assert_eq!(
            update_user_account(
                State(state.clone()),
                Path(regular.id.to_string()),
                "username=SidRenamed".to_string(),
            )
            .await
            .status(),
            StatusCode::OK
        );

        // Protected user mutations reject missing/wrong password with 403.
        assert_eq!(
            update_user_account(
                State(state.clone()),
                Path(protected.id.to_string()),
                "username=Hacked".to_string(),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            update_user_server_libraries(
                State(state.clone()),
                Path((protected.id.to_string(), server_id)),
                "allow_all_libraries=true".to_string(),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            delete_sessions(State(state.clone()), Path(protected.id.to_string()))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            delete_mapping(
                State(state.clone()),
                Path((protected.id.to_string(), prot_mapping)),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            merge_from_user(
                State(state.clone()),
                Path(regular.id.to_string()),
                format!("source_user_id={}", protected.id),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            delete_user(
                State(state.clone()),
                Path(protected.id.to_string()),
                "delete_federated=true".to_string(),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );

        // Valid backend admin password allows the protected user mutation.
        let field =
            crate::application::admin::protection::ProtectedAdminRequirement::field_name_for_server(
                server_id,
            );
        assert_eq!(
            update_user_account(
                State(state.clone()),
                Path(protected.id.to_string()),
                format!("username=aceofstades2&{field}=ace-secret"),
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            delete_sessions_confirmed(
                State(state.clone()),
                Path(protected.id.to_string()),
                format!("{field}=ace-secret"),
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            delete_mapping(
                State(state.clone()),
                Path((regular.id.to_string(), reg_mapping)),
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            delete_mapping_confirmed(
                State(state.clone()),
                Path((protected.id.to_string(), prot_mapping)),
                format!("{field}=ace-secret"),
            )
            .await
            .status(),
            StatusCode::OK
        );
    }

    async fn html(response: impl IntoResponse) -> String {
        let response = response.into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn discovery_controls_require_an_eligible_server_and_preserve_manual_entry() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        MIGRATOR.run(&pool).await.unwrap();
        let config = AppConfig::default();
        let key =
            crate::domain::security::MappingEncryptionKey::for_server_admins(&config.session_key)
                .unwrap();
        let password = key.encrypt(&"secret".into()).unwrap();
        let state = AdapterFixture::new(pool, config).await.management;
        let servers = &state.server_storage;
        let id = servers
            .add_server("Home", "http://home.test", 100, MediaStreamingMode::Proxy)
            .await
            .unwrap();
        servers
            .add_server(
                "Archive",
                "http://archive.test",
                50,
                MediaStreamingMode::Proxy,
            )
            .await
            .unwrap();
        let user = state
            .user_authorization
            .create_user("David", &"local".into())
            .await
            .unwrap();

        let page = async || html(users_page(State(state.clone())).await).await;
        let list = async || html(get_user_list(State(state.clone())).await).await;
        assert!(!page().await.contains("Browse server accounts"));
        let manual = list().await;
        assert!(!manual.contains("Choose server account"));
        assert!(manual.contains("name=\"mapped_username\""));

        servers
            .add_server_admin(id, "admin", &password)
            .await
            .unwrap();
        assert!(page().await.contains("Browse server accounts"));
        assert!(list().await.contains("Choose server account"));

        let server = servers.get_server_by_id(id).await.unwrap().unwrap();
        state
            .user_authorization
            .add_server_mapping(&user.id, &server, "Dave", &"remote".into(), None)
            .await
            .unwrap();
        let item = html(get_user_item(&state, &user.id).await).await;
        assert!(!item.contains("Choose server account"));
        assert!(item.contains("Archive"));
        assert!(page().await.contains("Browse server accounts"));
        servers.delete_server_admin(id).await.unwrap();
        assert!(!page().await.contains("Browse server accounts"));
    }
}
