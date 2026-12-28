//! Manage per-user, per-server library access policies under `/ui/libraries/access`.
use std::collections::{HashMap, HashSet};

use askama::Template;
use axum::{
    extract::{Path, State},
    http::header::HeaderValue,
    response::{Html, IntoResponse, Response},
};
use jellyswarrm_media::ServerId;
use tracing::error;

use crate::{
    libraries::{models::UserServerLibraryPolicy, service::normalize_library_id},
    servers::Server,
    ui::{
        admin::protection::{
            prompts_from_mapping_protection, MappingProtectionRequirement, PasswordPromptView,
            ProtectionError,
        },
        render,
        state::ManagementState,
        UiError, UiResult,
    },
};

#[derive(Template)]
#[template(path = "admin/library_access.html")]
struct LibraryAccessPageTemplate {
    panel: LibraryAccessPanelTemplate,
    ui_route: String,
}

#[derive(Template)]
#[template(path = "admin/library_access_panel.html")]
struct LibraryAccessPanelTemplate {
    users: Vec<AccessUserSummary>,
    selected: Option<SelectedUserAccess>,
    ui_route: String,
}

struct AccessUserSummary {
    id: String,
    username: String,
    restricted_servers: usize,
    is_protected_admin: bool,
    selected: bool,
}

struct SelectedUserAccess {
    id: String,
    username: String,
    restricted_servers: usize,
    is_protected_admin: bool,
    servers: Vec<ServerAccessView>,
}

struct ServerAccessView {
    server_id: i64,
    server_name: String,
    mapped_username: String,
    allow_all_libraries: bool,
    allowed_count: usize,
    total_libraries: usize,
    libraries: Vec<LibraryAccessOptionView>,
    action_password_prompts: Vec<PasswordPromptView>,
    saved_message: Option<String>,
}

struct LibraryAccessOptionView {
    library_id: String,
    name: String,
    collection_type: String,
    allowed: bool,
}

fn protection_error_popup(err: ProtectionError) -> Response {
    let status = err.status_code();
    let msg = err.to_string();
    let mut response = (status, Html(String::new())).into_response();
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

async fn build_panel(
    state: &ManagementState,
    selected_user_id: Option<&str>,
    saved_notice: Option<(ServerId, String)>,
) -> Result<LibraryAccessPanelTemplate, sqlx::Error> {
    let mut all_users = state.user_authorization.list_users().await?;
    all_users.sort_by(|a, b| {
        a.original_username
            .to_ascii_lowercase()
            .cmp(&b.original_username.to_ascii_lowercase())
            .then_with(|| a.original_username.cmp(&b.original_username))
    });

    let servers: Vec<Server> = state.server_storage.list_servers().await?;
    let servers_by_id: HashMap<ServerId, &Server> =
        servers.iter().map(|srv| (srv.id, srv)).collect();
    let discovered = state
        .virtual_library_service
        .list_discovered_libraries()
        .await?;

    let mut policies_by_user: HashMap<String, HashMap<ServerId, UserServerLibraryPolicy>> =
        HashMap::with_capacity(all_users.len());
    let mut protected_by_user: HashMap<String, bool> = HashMap::with_capacity(all_users.len());
    let mut summaries = Vec::with_capacity(all_users.len());

    let effective_selected_id = match selected_user_id {
        Some(id) if all_users.iter().any(|u| u.id.as_str() == id) => Some(id.to_owned()),
        _ => all_users.first().map(|u| u.id.to_string()),
    };

    for user in &all_users {
        let user_policies = state
            .virtual_library_service
            .list_user_library_policies(&user.id)
            .await?;
        let restricted_servers = user_policies
            .values()
            .filter(|policy| !policy.allow_all_libraries)
            .count();
        let is_protected_admin = !state
            .admin_protection
            .protected_admins_for_user(&user.id, false)
            .await
            .unwrap_or_default()
            .is_empty();
        summaries.push(AccessUserSummary {
            id: user.id.to_string(),
            username: user.original_username.clone(),
            restricted_servers,
            is_protected_admin,
            selected: effective_selected_id.as_deref() == Some(user.id.as_str()),
        });
        protected_by_user.insert(user.id.to_string(), is_protected_admin);
        policies_by_user.insert(user.id.to_string(), user_policies);
    }

    let selected = if let Some(user_id) = effective_selected_id.as_deref() {
        if let Some(user) = all_users.iter().find(|u| u.id.as_str() == user_id) {
            let mappings = state
                .user_authorization
                .list_server_mappings(&user.id)
                .await?;
            let user_policies = policies_by_user.remove(user_id).unwrap_or_default();
            let protected_reqs = state
                .admin_protection
                .protected_admins_for_user(&user.id, false)
                .await
                .unwrap_or_default();
            let is_protected_admin = protected_by_user.get(user_id).copied().unwrap_or(false);
            let mut server_views = Vec::new();
            let mut restricted_mapped_servers = 0usize;

            for mapping in mappings {
                let Some(server) = servers_by_id.get(&mapping.server_id).copied() else {
                    continue;
                };
                let policy = user_policies.get(&server.id).cloned().unwrap_or_default();
                if !policy.allow_all_libraries {
                    restricted_mapped_servers += 1;
                }
                let mut server_libs: Vec<LibraryAccessOptionView> = discovered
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
                server_libs.sort_by(|a, b| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                        .then_with(|| a.name.cmp(&b.name))
                });
                let total_libraries = server_libs.len();
                let allowed_count = server_libs.iter().filter(|l| l.allowed).count();
                let saved_message = saved_notice
                    .as_ref()
                    .filter(|(sid, _)| *sid == server.id)
                    .map(|(_, msg)| msg.clone());
                let mapping_req = state
                    .admin_protection
                    .mapping_protection_for_user_server(&user.id, server.id, false)
                    .await
                    .unwrap_or_else(|_| {
                        if protected_reqs.is_empty() {
                            MappingProtectionRequirement::None
                        } else {
                            MappingProtectionRequirement::FallbackUserAdmins(protected_reqs.clone())
                        }
                    });
                let action_password_prompts = prompts_from_mapping_protection(mapping_req);

                server_views.push(ServerAccessView {
                    server_id: server.id.as_i64(),
                    server_name: server.name.clone(),
                    mapped_username: mapping.auth.username().to_owned(),
                    allow_all_libraries: policy.allow_all_libraries,
                    allowed_count,
                    total_libraries,
                    libraries: server_libs,
                    action_password_prompts,
                    saved_message,
                });
            }

            server_views.sort_by(|a, b| {
                a.server_name
                    .to_ascii_lowercase()
                    .cmp(&b.server_name.to_ascii_lowercase())
                    .then_with(|| a.server_name.cmp(&b.server_name))
            });

            Some(SelectedUserAccess {
                id: user.id.to_string(),
                username: user.original_username.clone(),
                restricted_servers: restricted_mapped_servers,
                is_protected_admin,
                servers: server_views,
            })
        } else {
            None
        }
    } else {
        None
    };

    Ok(LibraryAccessPanelTemplate {
        users: summaries,
        selected,
        ui_route: state.paths.ui_route(),
    })
}

pub(crate) async fn library_access_page(State(state): State<ManagementState>) -> UiResult {
    let panel = build_panel(&state, None, None)
        .await
        .map_err(UiError::failed("Failed to load library access"))?;
    Ok(render(LibraryAccessPageTemplate {
        panel,
        ui_route: state.paths.ui_route(),
    }))
}

pub(crate) async fn get_user_library_access(
    State(state): State<ManagementState>,
    Path(user_id): Path<String>,
) -> UiResult {
    let panel = build_panel(&state, Some(&user_id), None)
        .await
        .map_err(UiError::failed("Failed to load user library access"))?;
    Ok(render(panel))
}

pub(crate) async fn update_user_server_libraries(
    State(state): State<ManagementState>,
    Path((user_id, server_id)): Path<(String, ServerId)>,
    body: String,
) -> Response {
    let mut allow_all = false;
    let mut seen = HashSet::new();
    let mut allowed_ids = Vec::new();
    let mut params = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
        if k == "allow_all_libraries" && (v == "true" || v == "1" || v == "on") {
            allow_all = true;
        } else if k == "library_id" {
            let trimmed = normalize_library_id(v.trim());
            if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
                allowed_ids.push(trimmed);
            }
        }
        params.insert(k.into_owned(), v.into_owned());
    }

    if let Err(err) = state
        .admin_protection
        .verify_user_server_action_password(&user_id, server_id, &params)
        .await
    {
        return protection_error_popup(err);
    }

    let message = match state
        .virtual_library_service
        .set_user_server_library_policy(&user_id, server_id, allow_all, &allowed_ids)
        .await
    {
        Ok(()) => {
            state.catalog_snapshots.invalidate_all();
            if allow_all {
                "Saved: all libraries allowed.".to_string()
            } else {
                format!("Saved: {} allowed.", allowed_ids.len())
            }
        }
        Err(error) => {
            error!("Failed to update user library policy: {error}");
            "Failed to save library access.".to_string()
        }
    };

    match build_panel(&state, Some(&user_id), Some((server_id, message))).await {
        Ok(panel) => render(panel).into_response(),
        Err(error) => {
            UiError::failed("Failed to reload user library access")(error).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{AppConfig, MediaStreamingMode},
        libraries::models::DiscoveredLibrary,
        persistence::MIGRATOR,
        test_support::adapters::AdapterFixture,
        ui::admin::{libraries::libraries_page, protection::ProtectedAdminRequirement},
    };
    use axum::http::StatusCode;
    use wiremock::{
        matchers::{body_partial_json, method, path},
        Mock, MockServer, ResponseTemplate,
    };

    async fn body_text(response: impl IntoResponse) -> String {
        let response = response.into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn libraries_page_includes_virtual_libraries_and_user_access_subnav() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        MIGRATOR.run(&pool).await.unwrap();
        let state = AdapterFixture::new(pool, AppConfig::default())
            .await
            .management;

        let html = body_text(libraries_page(State(state)).await).await;
        assert!(html.contains("Virtual libraries"));
        assert!(html.contains("User access"));
        assert!(html.contains("/libraries/access"));
        assert!(html.contains("aria-current=\"page\""));
    }

    #[tokio::test]
    async fn library_access_uses_real_server_owner_admins_and_skips_ordinary_users() {
        let casavault_mock = MockServer::start().await;
        let apollo_mock = MockServer::start().await;
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        MIGRATOR.run(&pool).await.unwrap();
        let state = AdapterFixture::new(pool, AppConfig::default())
            .await
            .management;
        let admin_key = state.admins.encryption_key().clone();

        let casavault_id = state
            .server_storage
            .add_server(
                "CasaVault",
                &casavault_mock.uri(),
                100,
                MediaStreamingMode::Proxy,
            )
            .await
            .unwrap();
        let apollo_id = state
            .server_storage
            .add_server(
                "Apollo",
                &apollo_mock.uri(),
                50,
                MediaStreamingMode::Redirect,
            )
            .await
            .unwrap();

        // Configure service accounts (must NOT be prompted when real owner admins exist).
        state
            .server_storage
            .add_server_admin(
                casavault_id,
                "jellyswarrmadmin",
                &admin_key.encrypt(&"svc-cv-pw".into()).unwrap(),
            )
            .await
            .unwrap();
        state
            .server_storage
            .add_server_admin(
                apollo_id,
                "jellyswarrm",
                &admin_key.encrypt(&"svc-ap-pw".into()).unwrap(),
            )
            .await
            .unwrap();

        let casavault = state
            .server_storage
            .get_server_by_id(casavault_id)
            .await
            .unwrap()
            .unwrap();
        let apollo = state
            .server_storage
            .get_server_by_id(apollo_id)
            .await
            .unwrap()
            .unwrap();

        state
            .virtual_library_service
            .track_discovered_libraries(&[
                DiscoveredLibrary {
                    server_id: casavault_id,
                    original_library_id: "anime-1".into(),
                    name: "Anime".into(),
                    collection_type: "".into(),
                },
                DiscoveredLibrary {
                    server_id: casavault_id,
                    original_library_id: "movies-1".into(),
                    name: "Movies".into(),
                    collection_type: "movies".into(),
                },
                DiscoveredLibrary {
                    server_id: apollo_id,
                    original_library_id: "shows-1".into(),
                    name: "Shows".into(),
                    collection_type: "tvshows".into(),
                },
            ])
            .await
            .unwrap();

        let ansh = state
            .user_authorization
            .create_user("ansh", &"pw".into())
            .await
            .unwrap();
        let m_cv_aj = state
            .user_authorization
            .add_server_mapping(&ansh.id, &casavault, "ajprox", &"p1".into())
            .await
            .unwrap();
        state
            .user_authorization
            .add_server_mapping(&ansh.id, &apollo, "ansh", &"p2".into())
            .await
            .unwrap();
        state
            .user_authorization
            .set_mapping_backend_admin(m_cv_aj, true)
            .await
            .unwrap();

        let ace = state
            .user_authorization
            .create_user("aceofstades", &"pw".into())
            .await
            .unwrap();
        let m_ap_ace = state
            .user_authorization
            .add_server_mapping(&ace.id, &apollo, "aceofstades", &"p3".into())
            .await
            .unwrap();
        state
            .user_authorization
            .add_server_mapping(&ace.id, &casavault, "rahul", &"p4".into())
            .await
            .unwrap();
        state
            .user_authorization
            .set_mapping_backend_admin(m_ap_ace, true)
            .await
            .unwrap();

        let sid = state
            .user_authorization
            .create_user("Sid", &"pw".into())
            .await
            .unwrap();
        state
            .user_authorization
            .add_server_mapping(&sid.id, &apollo, "Sid", &"p5".into())
            .await
            .unwrap();

        Mock::given(method("POST"))
            .and(path("/Users/AuthenticateByName"))
            .and(body_partial_json(
                serde_json::json!({"Username": "ajprox", "Pw": "ajprox-pw"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "AccessToken": "tok-cv",
                "User": {"Id": "u-cv", "Name": "ajprox", "Policy": {"IsAdministrator": true}}
            })))
            .mount(&casavault_mock)
            .await;
        Mock::given(method("POST"))
            .and(path("/Users/AuthenticateByName"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&casavault_mock)
            .await;
        Mock::given(method("POST"))
            .and(path("/Sessions/Logout"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&casavault_mock)
            .await;

        Mock::given(method("POST"))
            .and(path("/Users/AuthenticateByName"))
            .and(body_partial_json(
                serde_json::json!({"Username": "aceofstades", "Pw": "ace-pw"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "AccessToken": "tok-ap",
                "User": {"Id": "u-ap", "Name": "aceofstades", "Policy": {"IsAdministrator": true}}
            })))
            .mount(&apollo_mock)
            .await;
        Mock::given(method("POST"))
            .and(path("/Users/AuthenticateByName"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&apollo_mock)
            .await;
        Mock::given(method("POST"))
            .and(path("/Sessions/Logout"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&apollo_mock)
            .await;

        // ansh view prompts ajprox on CasaVault and aceofstades on Apollo (never service accounts).
        let ansh_html = body_text(
            get_user_library_access(State(state.clone()), Path(ansh.id.to_string())).await,
        )
        .await
        .replace("&#x27;", "'")
        .replace("&#39;", "'");
        assert!(ansh_html.contains("Admin password for 'ajprox' on CasaVault"));
        assert!(ansh_html.contains("Admin password for 'aceofstades' on Apollo"));
        assert!(!ansh_html.contains("jellyswarrmadmin"));
        assert!(!ansh_html.contains("for 'jellyswarrm'"));

        // aceofstades view prompts aceofstades on Apollo and ajprox on CasaVault.
        let ace_html = body_text(
            get_user_library_access(State(state.clone()), Path(ace.id.to_string())).await,
        )
        .await
        .replace("&#x27;", "'")
        .replace("&#39;", "'");
        assert!(ace_html.contains("Admin password for 'aceofstades' on Apollo"));
        assert!(ace_html.contains("Admin password for 'ajprox' on CasaVault"));
        assert!(!ace_html.contains("jellyswarrmadmin"));
        assert!(!ace_html.contains("for 'jellyswarrm'"));

        // Sid view has zero password prompts and saves with no password.
        let sid_html = body_text(
            get_user_library_access(State(state.clone()), Path(sid.id.to_string())).await,
        )
        .await;
        assert!(!sid_html.contains("Admin password for"));
        assert!(!sid_html.contains("Server admin password for"));
        let sid_saved = body_text(
            update_user_server_libraries(
                State(state.clone()),
                Path((sid.id.to_string(), apollo_id)),
                "library_id=shows-1".to_string(),
            )
            .await,
        )
        .await;
        assert!(sid_saved.contains("Saved: 1 allowed."));

        let cv_field = ProtectedAdminRequirement::field_name_for_server(casavault_id);
        let ap_field = ProtectedAdminRequirement::field_name_for_server(apollo_id);
        let svc_field = crate::ui::admin::protection::SERVER_ADMIN_PASSWORD_FIELD;

        // ansh on Apollo rejects missing / ajprox / service admin, accepts aceofstades.
        for bad in [
            "allow_all_libraries=true".to_string(),
            format!("allow_all_libraries=true&{cv_field}=ajprox-pw"),
            format!("allow_all_libraries=true&{svc_field}=svc-ap-pw"),
        ] {
            assert_eq!(
                update_user_server_libraries(
                    State(state.clone()),
                    Path((ansh.id.to_string(), apollo_id)),
                    bad,
                )
                .await
                .status(),
                StatusCode::FORBIDDEN
            );
        }
        let ok_ap = body_text(
            update_user_server_libraries(
                State(state.clone()),
                Path((ansh.id.to_string(), apollo_id)),
                format!("library_id=shows-1&{ap_field}=ace-pw"),
            )
            .await,
        )
        .await;
        assert!(ok_ap.contains("Saved: 1 allowed."));

        // aceofstades (rahul) on CasaVault rejects missing / aceofstades / service admin, accepts ajprox.
        for bad in [
            "allow_all_libraries=true".to_string(),
            format!("allow_all_libraries=true&{ap_field}=ace-pw"),
            format!("allow_all_libraries=true&{svc_field}=svc-cv-pw"),
        ] {
            assert_eq!(
                update_user_server_libraries(
                    State(state.clone()),
                    Path((ace.id.to_string(), casavault_id)),
                    bad,
                )
                .await
                .status(),
                StatusCode::FORBIDDEN
            );
        }
        let ok_cv = body_text(
            update_user_server_libraries(
                State(state),
                Path((ace.id.to_string(), casavault_id)),
                format!("library_id=anime-1&{cv_field}=ajprox-pw"),
            )
            .await,
        )
        .await;
        assert!(ok_cv.contains("Saved: 1 allowed."));
    }
}
