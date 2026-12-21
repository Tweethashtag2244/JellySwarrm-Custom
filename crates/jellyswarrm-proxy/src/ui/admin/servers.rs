//! Render and mutate configured backend servers from the administrative UI.
use askama::Template;
use axum::{
    extract::{Path, State},
    http::{header::HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    Form,
};
use serde::Deserialize;
use tracing::{error, info};

use crate::{
    application::admin::protection::ProtectionError, auth::service::LocalUser,
    config::MediaStreamingMode, domain::ids::ServerId, domain::security::Password,
    http::state::ManagementState, servers::storage::Server,
};

#[derive(Template)]
#[template(path = "admin/servers.html")]
pub(crate) struct ServersPageTemplate {
    /// Choices for the connection speeds.
    users: Vec<LocalUser>,
    pub(crate) ui_route: String,
}

pub(crate) struct ServerWithAdmin {
    pub(crate) server: Server,
    pub(crate) has_admin: bool,
    pub(crate) is_redirect: bool,
    pub(crate) is_proxy: bool,
}

#[derive(Template)]
#[template(path = "admin/server_list.html")]
pub(crate) struct ServerListTemplate {
    pub(crate) servers: Vec<ServerWithAdmin>,
    pub(crate) ui_route: String,
}

#[derive(Deserialize)]
pub(crate) struct AddServerForm {
    pub(crate) name: String,
    pub(crate) url: String,
    pub(crate) priority: i32,
    pub(crate) media_streaming_mode: String,
}

#[derive(Deserialize)]
pub(crate) struct UpdatePriorityForm {
    pub(crate) priority: i32,
    #[serde(default)]
    pub(crate) admin_password: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct UpdateMediaStreamingModeForm {
    pub(crate) media_streaming_mode: String,
    #[serde(default)]
    pub(crate) admin_password: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct UpdateServerSettingsForm {
    pub(crate) priority: i32,
    pub(crate) media_streaming_mode: String,
    #[serde(default)]
    pub(crate) admin_password: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct ServerAdminConfirmForm {
    #[serde(default)]
    pub(crate) admin_password: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct AddServerAdminForm {
    pub(crate) username: String,
    pub(crate) password: Password,
    #[serde(default)]
    pub(crate) current_admin_password: Option<String>,
}

fn protection_error_response(err: ProtectionError) -> Response {
    let status = err.status_code();
    let msg = err.to_string();
    let escaped = msg
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    let mut response = (
        status,
        Html(format!(
            "<div style=\"background-color: #e74c3c; color: white; padding: 0.75rem; border-radius: 0.25rem; margin-bottom: 1rem;\">{escaped}</div>"
        )),
    )
        .into_response();
    response
        .headers_mut()
        .insert("X-Jellyswarrm-Swap-Error", HeaderValue::from_static("true"));
    let payload = serde_json::json!({
        "admin-popup": {
            "message": msg,
        }
    })
    .to_string();
    if let Ok(value) = HeaderValue::from_str(&payload) {
        response.headers_mut().insert("HX-Trigger", value);
    }
    response
}

async fn render_server_list(state: &ManagementState) -> Result<String, String> {
    match state.server_storage.list_servers().await {
        Ok(servers) => {
            let mut servers_with_admin = Vec::new();
            for server in servers {
                let has_admin = state
                    .server_storage
                    .get_server_admin(server.id)
                    .await
                    .unwrap_or(None)
                    .is_some();
                let is_redirect = server.media_streaming_mode == MediaStreamingMode::Redirect;
                servers_with_admin.push(ServerWithAdmin {
                    server,
                    has_admin,
                    is_redirect,
                    is_proxy: !is_redirect,
                });
            }

            let template = ServerListTemplate {
                servers: servers_with_admin,
                ui_route: state.paths.ui_route(),
            };

            template.render().map_err(|e| e.to_string())
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Main servers management page
pub(crate) async fn servers_page(State(state): State<ManagementState>) -> impl IntoResponse {
    let users = state.user_authorization.list_users().await;
    let template = ServersPageTemplate {
        users: users.unwrap_or_else(|error| {
            error!(
                error = &error as &dyn std::error::Error,
                "Could not load users for the connection speeds"
            );
            Vec::new()
        }),
        ui_route: state.paths.ui_route(),
    };

    crate::ui::render(template)
}

/// Get server list partial (for HTMX)
pub(crate) async fn get_server_list(State(state): State<ManagementState>) -> impl IntoResponse {
    match render_server_list(&state).await {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            error!("Failed to render server list: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, "Error").into_response()
        }
    }
}

/// Add a new server
pub(crate) async fn add_server(
    State(state): State<ManagementState>,
    Form(form): Form<AddServerForm>,
) -> Response {
    // Validate the form data
    if form.name.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Html("<div class=\"alert alert-error\">Server name cannot be empty</div>"),
        )
            .into_response();
    }

    if form.url.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Html("<div class=\"alert alert-error\">Server URL cannot be empty</div>"),
        )
            .into_response();
    }

    if form.priority < 1 || form.priority > 999 {
        return (
            StatusCode::BAD_REQUEST,
            Html("<div class=\"alert alert-error\">Priority must be between 1 and 999</div>"),
        )
            .into_response();
    }

    let media_streaming_mode = match form.media_streaming_mode.parse::<MediaStreamingMode>() {
        Ok(mode) => mode,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Html("<div class=\"alert alert-error\">Invalid streaming mode</div>"),
            )
                .into_response()
        }
    };

    // Try to add the server
    match state
        .server_administration
        .add(
            form.name.trim(),
            form.url.trim(),
            form.priority,
            media_streaming_mode,
        )
        .await
    {
        Ok(server_id) => {
            info!(
                "Added new server: {} ({}) with ID: {}",
                form.name, form.url, server_id
            );

            // Return updated server list
            get_server_list(State(state)).await.into_response()
        }
        Err(e) => {
            error!("Failed to add server: {}", e);

            let error_message = if let sqlx::Error::Database(db_error) = &e {
                let constraint = db_error.constraint().unwrap_or_default();
                let message = db_error.message();
                if constraint == "idx_servers_url_unique"
                    || message.contains("idx_servers_url_unique")
                    || message.contains("servers.url")
                {
                    "A server with that URL already exists"
                } else if message.contains("servers.name")
                    || message.contains("UNIQUE constraint failed")
                {
                    "A server with that name already exists"
                } else {
                    "Failed to add server"
                }
            } else if e.to_string().contains("Invalid URL") {
                "Invalid URL format"
            } else {
                "Failed to add server"
            };

            (
                StatusCode::BAD_REQUEST,
                Html(format!(
                    "<div class=\"alert alert-error\">{error_message}</div>"
                )),
            )
                .into_response()
        }
    }
}

/// Update server media streaming mode
pub(crate) async fn update_server_media_streaming_mode(
    State(state): State<ManagementState>,
    Path(server_id): Path<ServerId>,
    Form(form): Form<UpdateMediaStreamingModeForm>,
) -> Response {
    if let Err(err) = state
        .admin_protection
        .verify_server_admin_password(server_id, form.admin_password.as_deref())
        .await
    {
        return protection_error_response(err);
    }

    let media_streaming_mode = match form.media_streaming_mode.parse::<MediaStreamingMode>() {
        Ok(mode) => mode,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Html("<div class=\"alert alert-error\">Invalid streaming mode</div>"),
            )
                .into_response()
        }
    };

    match state
        .server_administration
        .set_streaming_mode(server_id, media_streaming_mode)
        .await
    {
        Ok(true) => {
            info!(
                "Updated server {} media streaming mode to {}",
                server_id, media_streaming_mode
            );
            get_server_list(State(state)).await.into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Html("<div class=\"alert alert-error\">Server not found</div>"),
        )
            .into_response(),
        Err(e) => {
            error!("Failed to update server media streaming mode: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Failed to update streaming mode</div>"),
            )
                .into_response()
        }
    }
}

/// Update server priority and streaming mode together (used by password-gated modal)
pub(crate) async fn update_server_settings(
    State(state): State<ManagementState>,
    Path(server_id): Path<ServerId>,
    Form(form): Form<UpdateServerSettingsForm>,
) -> Response {
    if let Err(err) = state
        .admin_protection
        .verify_server_admin_password(server_id, form.admin_password.as_deref())
        .await
    {
        return protection_error_response(err);
    }

    if form.priority < 1 || form.priority > 999 {
        let mut resp = (
            StatusCode::BAD_REQUEST,
            Html("<div class=\"alert alert-error\">Priority must be between 1 and 999</div>"),
        )
            .into_response();
        resp.headers_mut()
            .insert("X-Jellyswarrm-Swap-Error", HeaderValue::from_static("true"));
        return resp;
    }

    let media_streaming_mode = match form.media_streaming_mode.parse::<MediaStreamingMode>() {
        Ok(mode) => mode,
        Err(_) => {
            let mut resp = (
                StatusCode::BAD_REQUEST,
                Html("<div class=\"alert alert-error\">Invalid streaming mode</div>"),
            )
                .into_response();
            resp.headers_mut()
                .insert("X-Jellyswarrm-Swap-Error", HeaderValue::from_static("true"));
            return resp;
        }
    };

    match state
        .server_administration
        .set_priority(server_id, form.priority)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::NOT_FOUND,
                Html("<div class=\"alert alert-error\">Server not found</div>"),
            )
                .into_response()
        }
        Err(e) => {
            error!("Failed to update server priority: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Failed to update priority</div>"),
            )
                .into_response();
        }
    }

    if let Err(e) = state
        .server_administration
        .set_streaming_mode(server_id, media_streaming_mode)
        .await
    {
        error!("Failed to update server media streaming mode: {}", e);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Html("<div class=\"alert alert-error\">Failed to update streaming mode</div>"),
        )
            .into_response();
    }

    match render_server_list(&state).await {
        Ok(html) => Html(format!(
            r#"<div id="server-list" hx-swap-oob="innerHTML">{html}</div>"#
        ))
        .into_response(),
        Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
    }
}

/// Delete a server
pub(crate) async fn delete_server(
    State(state): State<ManagementState>,
    Path(server_id): Path<ServerId>,
) -> Response {
    if let Err(err) = state
        .admin_protection
        .verify_server_admin_password(server_id, None)
        .await
    {
        return protection_error_response(err);
    }

    match state.server_administration.delete(server_id).await {
        Ok(true) => {
            info!("Deleted server with ID: {}", server_id);
            // Return updated server list
            get_server_list(State(state)).await.into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Html("<div class=\"alert alert-error\">Server not found</div>"),
        )
            .into_response(),
        Err(e) => {
            error!("Failed to delete server: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Failed to delete server</div>"),
            )
                .into_response()
        }
    }
}

/// Delete a server with admin password confirmation via POST modal
pub(crate) async fn delete_server_confirmed(
    State(state): State<ManagementState>,
    Path(server_id): Path<ServerId>,
    Form(form): Form<ServerAdminConfirmForm>,
) -> Response {
    if let Err(err) = state
        .admin_protection
        .verify_server_admin_password(server_id, form.admin_password.as_deref())
        .await
    {
        return protection_error_response(err);
    }

    match state.server_administration.delete(server_id).await {
        Ok(true) => match render_server_list(&state).await {
            Ok(html) => Html(format!(
                r#"<div id="server-list" hx-swap-oob="innerHTML">{html}</div>"#
            ))
            .into_response(),
            Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
        },
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Html("<div class=\"alert alert-error\">Server not found</div>"),
        )
            .into_response(),
        Err(e) => {
            error!("Failed to delete server: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Failed to delete server</div>"),
            )
                .into_response()
        }
    }
}

/// Update server priority
pub(crate) async fn update_server_priority(
    State(state): State<ManagementState>,
    Path(server_id): Path<ServerId>,
    Form(form): Form<UpdatePriorityForm>,
) -> Response {
    if let Err(err) = state
        .admin_protection
        .verify_server_admin_password(server_id, form.admin_password.as_deref())
        .await
    {
        return protection_error_response(err);
    }

    if form.priority < 1 || form.priority > 999 {
        return (
            StatusCode::BAD_REQUEST,
            Html("<div class=\"alert alert-error\">Priority must be between 1 and 999</div>"),
        )
            .into_response();
    }

    match state
        .server_administration
        .set_priority(server_id, form.priority)
        .await
    {
        Ok(true) => {
            info!("Updated server {} priority to {}", server_id, form.priority);
            // Return updated server list
            get_server_list(State(state)).await.into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Html("<div class=\"alert alert-error\">Server not found</div>"),
        )
            .into_response(),
        Err(e) => {
            error!("Failed to update server priority: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Failed to update priority</div>"),
            )
                .into_response()
        }
    }
}

/// Add server admin
pub(crate) async fn add_server_admin(
    State(state): State<ManagementState>,
    Path(server_id): Path<ServerId>,
    Form(form): Form<AddServerAdminForm>,
) -> Response {
    if let Ok(Some(_)) = state.server_storage.get_server_admin(server_id).await {
        if let Err(err) = state
            .admin_protection
            .verify_server_admin_password(server_id, form.current_admin_password.as_deref())
            .await
        {
            return protection_error_response(err);
        }
    }

    match state
        .server_credentials
        .save(server_id, &form.username, &form.password)
        .await
    {
        Ok(()) => match render_server_list(&state).await {
            Ok(html) => Html(format!(
                r#"<div id="server-list" hx-swap-oob="innerHTML">{}</div>"#,
                html
            ))
            .into_response(),
            Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
        },
        Err(error) => server_credential_error(error),
    }
}

fn server_credential_error(
    error: crate::application::admin::servers::ServerCredentialError,
) -> Response {
    use crate::application::admin::servers::ServerCredentialError;
    // Keep upstream failure details out of HTML (and credentials out of logs).
    let (status, message) = match error {
        ServerCredentialError::NotFound => (StatusCode::NOT_FOUND, "Server not found"),
        ServerCredentialError::NotAdministrator => (
            StatusCode::OK,
            "User is not an administrator on this server",
        ),
        ServerCredentialError::Client(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Client error"),
        ServerCredentialError::Authentication(
            jellyfin_api::error::Error::AuthenticationFailed(_),
        ) => (StatusCode::OK, "Invalid credentials"),
        ServerCredentialError::Authentication(_) => (StatusCode::OK, "Connection error"),
        ServerCredentialError::Encryption(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "Encryption failed")
        }
        ServerCredentialError::Storage(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Database error"),
    };
    (status, Html(format!("<div style=\"background-color: #e74c3c; color: white; padding: 0.75rem; border-radius: 0.25rem; margin-bottom: 1rem;\">{message}</div>"))).into_response()
}

/// Delete server admin
pub(crate) async fn delete_server_admin(
    State(state): State<ManagementState>,
    Path(server_id): Path<ServerId>,
) -> Response {
    if let Err(err) = state
        .admin_protection
        .verify_server_admin_password(server_id, None)
        .await
    {
        return protection_error_response(err);
    }

    match state.server_credentials.delete(server_id).await {
        Ok(true) => {
            info!("Deleted admin for server ID: {}", server_id);
            get_server_list(State(state)).await.into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Html("<div class=\"alert alert-error\">Admin not found</div>"),
        )
            .into_response(),
        Err(e) => {
            error!("Failed to delete server admin: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Failed to delete admin</div>"),
            )
                .into_response()
        }
    }
}

/// Delete server admin with admin password confirmation via POST modal
pub(crate) async fn delete_server_admin_confirmed(
    State(state): State<ManagementState>,
    Path(server_id): Path<ServerId>,
    Form(form): Form<ServerAdminConfirmForm>,
) -> Response {
    if let Err(err) = state
        .admin_protection
        .verify_server_admin_password(server_id, form.admin_password.as_deref())
        .await
    {
        return protection_error_response(err);
    }

    match state.server_credentials.delete(server_id).await {
        Ok(true) => {
            info!("Deleted admin for server ID: {}", server_id);
            match render_server_list(&state).await {
                Ok(html) => Html(format!(
                    r#"<div id="server-list" hx-swap-oob="innerHTML">{html}</div>"#
                ))
                .into_response(),
                Err(error) => (StatusCode::INTERNAL_SERVER_ERROR, error).into_response(),
            }
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Html("<div class=\"alert alert-error\">Admin not found</div>"),
        )
            .into_response(),
        Err(e) => {
            error!("Failed to delete server admin: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Html("<div class=\"alert alert-error\">Failed to delete admin</div>"),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::AppConfig, domain::security::MappingEncryptionKey, persistence::MIGRATOR,
        test_support::adapters::AdapterFixture,
    };
    use wiremock::{
        matchers::{body_partial_json, method, path},
        Mock, MockServer, ResponseTemplate,
    };

    #[tokio::test]
    async fn protected_server_mutations_require_server_admin_password() {
        let backend = MockServer::start().await;
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        MIGRATOR.run(&pool).await.unwrap();
        let config = AppConfig::default();
        let session_key = config.session_key.clone();
        let fixture = AdapterFixture::new(pool, config).await;
        let state = fixture.management.clone();

        let server_id = state
            .server_storage
            .add_server("Vault", &backend.uri(), 100, MediaStreamingMode::Proxy)
            .await
            .unwrap();
        let admin_key = MappingEncryptionKey::for_server_admins(&session_key).unwrap();
        state
            .server_storage
            .add_server_admin(
                server_id,
                "jellyadmin",
                &admin_key.encrypt(&"srv-secret".into()).unwrap(),
            )
            .await
            .unwrap();

        Mock::given(method("POST"))
            .and(path("/Users/AuthenticateByName"))
            .and(body_partial_json(serde_json::json!({"Pw": "srv-secret"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "AccessToken": "tok",
                "User": {"Id": "adm", "Name": "jellyadmin", "Policy": {"IsAdministrator": true}}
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

        assert_eq!(
            update_server_priority(
                State(state.clone()),
                Path(server_id),
                Form(UpdatePriorityForm {
                    priority: 200,
                    admin_password: None,
                }),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            update_server_media_streaming_mode(
                State(state.clone()),
                Path(server_id),
                Form(UpdateMediaStreamingModeForm {
                    media_streaming_mode: "Redirect".into(),
                    admin_password: Some("wrong".into()),
                }),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            update_server_settings(
                State(state.clone()),
                Path(server_id),
                Form(UpdateServerSettingsForm {
                    priority: 250,
                    media_streaming_mode: "Redirect".into(),
                    admin_password: Some("srv-secret".into()),
                }),
            )
            .await
            .status(),
            StatusCode::OK
        );
        let updated = state
            .server_storage
            .get_server_by_id(server_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated.priority, 250);
        assert_eq!(updated.media_streaming_mode, MediaStreamingMode::Redirect);

        assert_eq!(
            delete_server_admin(State(state.clone()), Path(server_id))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            delete_server(State(state.clone()), Path(server_id))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            add_server_admin(
                State(state.clone()),
                Path(server_id),
                Form(AddServerAdminForm {
                    username: "jellyadmin".into(),
                    password: "new".into(),
                    current_admin_password: None,
                }),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            delete_server_confirmed(
                State(state.clone()),
                Path(server_id),
                Form(ServerAdminConfirmForm {
                    admin_password: Some("srv-secret".into()),
                }),
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert!(state
            .server_storage
            .get_server_by_id(server_id)
            .await
            .unwrap()
            .is_none());
    }
}
