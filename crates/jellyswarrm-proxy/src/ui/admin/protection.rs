//! Password re-verification and protection checks for backend administrator
//! mappings and server-level administrative changes.
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use axum::http::StatusCode;
use jellyfin_api::JellyfinClient;
use jellyswarrm_media::ServerId;

use crate::{
    auth::{service::CredentialFormat, temporary_login::AdminLogins, UserAuthorizationService},
    domain::security::constant_time_eq_secret,
    servers::{url::ServerUrl, Server, ServerStorageService},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProtectedAdminRequirement {
    pub(crate) server_id: ServerId,
    pub(crate) server_name: String,
    pub(crate) server_url: ServerUrl,
    pub(crate) username: String,
    pub(crate) field_name: String,
}

impl ProtectedAdminRequirement {
    pub(crate) fn field_name_for_server(server_id: ServerId) -> String {
        format!("admin_confirm_server_{}", server_id.as_i64())
    }
}

pub(crate) const SERVER_ADMIN_PASSWORD_FIELD: &str = "server_admin_password";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MappingProtectionRequirement {
    None,
    BackendAdmin(ProtectedAdminRequirement),
    ServerAdmin {
        server_id: ServerId,
        server_name: String,
        admin_username: String,
        field_name: String,
    },
    FallbackUserAdmins(Vec<ProtectedAdminRequirement>),
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ProtectionError {
    #[error(
        "Password required for backend administrator '{}' on '{}' before making this change.",
        .0.username,
        .0.server_name
    )]
    UserAdminPasswordRequired(Box<ProtectedAdminRequirement>),
    #[error(
        "Incorrect password for backend administrator '{}' on '{}'.",
        .0.username,
        .0.server_name
    )]
    InvalidUserAdminPassword(Box<ProtectedAdminRequirement>),
    #[error(
        "Could not verify backend administrator '{}' on '{}' because the server is unreachable.",
        .0.username,
        .0.server_name
    )]
    UserAdminServerUnreachable(Box<ProtectedAdminRequirement>),
    #[error("Server admin password required for '{server_name}' before making this change.")]
    ServerAdminPasswordRequired { server_name: String },
    #[error("Incorrect server admin password for '{server_name}'.")]
    InvalidServerAdminPassword { server_name: String },
    #[error("Account on '{server_name}' is not an administrator.")]
    ServerAdminNotAdministrator { server_name: String },
    #[error("Database error while checking protection rules")]
    Storage(#[from] sqlx::Error),
}

impl ProtectionError {
    pub(crate) fn status_code(&self) -> StatusCode {
        match self {
            Self::UserAdminPasswordRequired(_)
            | Self::InvalidUserAdminPassword(_)
            | Self::ServerAdminPasswordRequired { .. }
            | Self::InvalidServerAdminPassword { .. }
            | Self::ServerAdminNotAdministrator { .. } => StatusCode::FORBIDDEN,
            Self::UserAdminServerUnreachable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

#[derive(Clone)]
pub(crate) struct AdminProtectionService {
    servers: Arc<ServerStorageService>,
    users: Arc<UserAuthorizationService>,
    admins: AdminLogins,
    transport: reqwest::Client,
}

impl AdminProtectionService {
    pub(crate) fn new(
        servers: Arc<ServerStorageService>,
        users: Arc<UserAuthorizationService>,
        admins: AdminLogins,
        transport: reqwest::Client,
    ) -> Self {
        Self {
            servers,
            users,
            admins,
            transport,
        }
    }

    /// Best-effort startup/background sync of `server_mappings.is_backend_admin`
    /// across all servers with configured admin credentials.
    pub(crate) async fn sync_all_backend_admin_flags(&self) -> usize {
        let Ok(servers) = self.servers.list_servers().await else {
            return 0;
        };
        let mut total_updated = 0usize;
        for server in servers {
            let Ok(Some(admin)) = self.servers.get_server_admin(server.id).await else {
                continue;
            };
            let Some((admin_names, non_admin_names)) =
                self.fetch_admin_partition(&server, &admin).await
            else {
                continue;
            };
            if let Ok(updated) = self
                .users
                .sync_backend_admin_flags(server.id, &admin_names, &non_admin_names)
                .await
            {
                total_updated += updated;
            }
        }
        total_updated
    }

    /// Return deduplicated, sorted backend administrator requirements for `user_id`.
    /// When `refresh_live` is true and a mapping is not yet flagged, best-effort
    /// checks the backend `/Users` directory (if the server has admin creds) and
    /// persists newly discovered `is_backend_admin = true` flags.
    pub(crate) async fn protected_admins_for_user(
        &self,
        user_id: &str,
        refresh_live: bool,
    ) -> Result<Vec<ProtectedAdminRequirement>, ProtectionError> {
        let mappings = self.users.list_server_mappings(user_id).await?;
        if mappings.is_empty() {
            return Ok(Vec::new());
        }
        let servers = self.servers.list_servers().await?;
        let servers_by_id: HashMap<ServerId, Server> =
            servers.into_iter().map(|s| (s.id, s)).collect();
        let mut live_admin_cache: HashMap<ServerId, Vec<String>> = HashMap::new();
        let mut deduped: BTreeMap<(String, String, i64), ProtectedAdminRequirement> =
            BTreeMap::new();

        for mapping in mappings {
            let Some(server) = servers_by_id.get(&mapping.server_id) else {
                continue;
            };
            let mapped_username = mapping.auth.username().trim().to_string();
            if mapped_username.is_empty() {
                continue;
            }

            let mut is_protected = mapping.is_backend_admin;
            let server_admin = self.servers.get_server_admin(server.id).await?;
            if !is_protected {
                if let Some(admin) = &server_admin {
                    if mapped_username.eq_ignore_ascii_case(admin.username.trim()) {
                        let _ = self.users.set_mapping_backend_admin(mapping.id, true).await;
                        is_protected = true;
                    }
                }
            }

            if !is_protected && refresh_live {
                if let Some(admin) = &server_admin {
                    let admin_names = if let Some(cached) = live_admin_cache.get(&server.id) {
                        cached.clone()
                    } else if let Some((admins, non_admins)) =
                        self.fetch_admin_partition(server, admin).await
                    {
                        let _ = self
                            .users
                            .sync_backend_admin_flags(server.id, &admins, &non_admins)
                            .await;
                        live_admin_cache.insert(server.id, admins.clone());
                        admins
                    } else {
                        live_admin_cache.insert(server.id, Vec::new());
                        Vec::new()
                    };
                    if admin_names
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(&mapped_username))
                    {
                        let _ = self.users.set_mapping_backend_admin(mapping.id, true).await;
                        is_protected = true;
                    }
                }
            }

            if is_protected {
                let key = (
                    server.name.to_ascii_lowercase(),
                    mapped_username.to_ascii_lowercase(),
                    server.id.as_i64(),
                );
                deduped
                    .entry(key)
                    .or_insert_with(|| ProtectedAdminRequirement {
                        server_id: server.id,
                        server_name: server.name.clone(),
                        server_url: server.url.clone(),
                        username: mapped_username,
                        field_name: ProtectedAdminRequirement::field_name_for_server(server.id),
                    });
            }
        }

        Ok(deduped.into_values().collect())
    }

    /// Determine which admin password(s) gate per-server mapping actions
    /// (`Library Access` and `Remove`) for `user_id` on `server_id`.
    pub(crate) async fn mapping_protection_for_user_server(
        &self,
        user_id: &str,
        server_id: ServerId,
        refresh_live: bool,
    ) -> Result<MappingProtectionRequirement, ProtectionError> {
        let protected = self
            .protected_admins_for_user(user_id, refresh_live)
            .await?;
        if protected.is_empty() {
            return Ok(MappingProtectionRequirement::None);
        }
        if let Some(req) = protected.iter().find(|r| r.server_id == server_id).cloned() {
            return Ok(MappingProtectionRequirement::BackendAdmin(req));
        }
        if let Some(server) = self.servers.get_server_by_id(server_id).await? {
            if let Some(admin) = self.servers.get_server_admin(server_id).await? {
                return Ok(MappingProtectionRequirement::ServerAdmin {
                    server_id,
                    server_name: server.name,
                    admin_username: admin.username,
                    field_name: SERVER_ADMIN_PASSWORD_FIELD.to_string(),
                });
            }
        }
        Ok(MappingProtectionRequirement::FallbackUserAdmins(protected))
    }

    async fn verify_single_user_admin(
        &self,
        req: &ProtectedAdminRequirement,
        submitted_passwords: &HashMap<String, String>,
    ) -> Result<(), ProtectionError> {
        let entered = submitted_passwords
            .get(&req.field_name)
            .map(String::as_str)
            .unwrap_or_default();
        if entered.is_empty() {
            return Err(ProtectionError::UserAdminPasswordRequired(Box::new(
                req.clone(),
            )));
        }
        let Ok(client) = JellyfinClient::new_with_client(
            req.server_url.as_str(),
            jellyfin_api::ClientInfo {
                device_id: format!("jellyswarrm-admin-confirm-{}", uuid::Uuid::new_v4()),
                ..crate::config::CLIENT_INFO.clone()
            },
            self.transport.clone(),
        ) else {
            return Err(ProtectionError::UserAdminServerUnreachable(Box::new(
                req.clone(),
            )));
        };
        match client.authenticate_by_name(&req.username, entered).await {
            Ok(_) => {
                let _ = client.logout().await;
                Ok(())
            }
            Err(jellyfin_api::error::Error::AuthenticationFailed(_)) => Err(
                ProtectionError::InvalidUserAdminPassword(Box::new(req.clone())),
            ),
            Err(_) => Err(ProtectionError::UserAdminServerUnreachable(Box::new(
                req.clone(),
            ))),
        }
    }

    /// Require and verify the appropriate server administrator password for
    /// per-server mapping actions (`Library Access` and `Remove`).
    pub(crate) async fn verify_user_server_action_password(
        &self,
        user_id: &str,
        server_id: ServerId,
        submitted_passwords: &HashMap<String, String>,
    ) -> Result<(), ProtectionError> {
        match self
            .mapping_protection_for_user_server(user_id, server_id, true)
            .await?
        {
            MappingProtectionRequirement::None => Ok(()),
            MappingProtectionRequirement::BackendAdmin(req) => {
                self.verify_single_user_admin(&req, submitted_passwords)
                    .await
            }
            MappingProtectionRequirement::ServerAdmin {
                server_id,
                field_name,
                ..
            } => {
                self.verify_server_admin_password(
                    server_id,
                    submitted_passwords.get(&field_name).map(String::as_str),
                )
                .await
            }
            MappingProtectionRequirement::FallbackUserAdmins(reqs) => {
                for req in reqs {
                    self.verify_single_user_admin(&req, submitted_passwords)
                        .await?;
                }
                Ok(())
            }
        }
    }

    /// Require and verify live backend passwords for every protected backend
    /// administrator mapping owned by any user in `user_ids`.
    /// Ordinary (non-admin) users pass immediately without extra passwords.
    pub(crate) async fn verify_user_admin_passwords(
        &self,
        user_ids: &[&str],
        submitted_passwords: &HashMap<String, String>,
    ) -> Result<(), ProtectionError> {
        let mut combined: BTreeMap<(String, String, i64), ProtectedAdminRequirement> =
            BTreeMap::new();
        for user_id in user_ids {
            for req in self.protected_admins_for_user(user_id, true).await? {
                let key = (
                    req.server_name.to_ascii_lowercase(),
                    req.username.to_ascii_lowercase(),
                    req.server_id.as_i64(),
                );
                combined.entry(key).or_insert(req);
            }
        }

        for req in combined.into_values() {
            self.verify_single_user_admin(&req, submitted_passwords)
                .await?;
        }

        Ok(())
    }

    /// Require and verify the configured server administrator password before
    /// mutating server-level settings, admin credentials, or deleting the server.
    /// Servers without configured admin credentials are unaffected.
    pub(crate) async fn verify_server_admin_password(
        &self,
        server_id: ServerId,
        submitted_password: Option<&str>,
    ) -> Result<(), ProtectionError> {
        let Some(server) = self.servers.get_server_by_id(server_id).await? else {
            return Ok(());
        };
        let Some(admin) = self.servers.get_server_admin(server_id).await? else {
            return Ok(());
        };
        let entered = submitted_password.unwrap_or_default();
        if entered.is_empty() {
            return Err(ProtectionError::ServerAdminPasswordRequired {
                server_name: server.name,
            });
        }

        let client = JellyfinClient::new_with_client(
            server.url.as_str(),
            jellyfin_api::ClientInfo {
                device_id: format!("jellyswarrm-server-confirm-{}", uuid::Uuid::new_v4()),
                ..crate::config::CLIENT_INFO.clone()
            },
            self.transport.clone(),
        );

        if let Ok(client) = client {
            match client.authenticate_by_name(&admin.username, entered).await {
                Ok(user) => {
                    let _ = client.logout().await;
                    if !user.policy.is_some_and(|p| p.is_administrator) {
                        return Err(ProtectionError::ServerAdminNotAdministrator {
                            server_name: server.name,
                        });
                    }
                    return Ok(());
                }
                Err(jellyfin_api::error::Error::AuthenticationFailed(_)) => {
                    return Err(ProtectionError::InvalidServerAdminPassword {
                        server_name: server.name,
                    });
                }
                Err(_) => {
                    // Only fall back to stored encrypted admin credential when
                    // the backend server itself is unreachable, never on 401.
                }
            }
        }

        if admin.credential_format == CredentialFormat::SessionV1 {
            if let Ok(stored) = self.admins.encryption_key().decrypt(&admin.password) {
                if constant_time_eq_secret(entered, stored.as_str()) {
                    return Ok(());
                }
            }
        }

        Err(ProtectionError::InvalidServerAdminPassword {
            server_name: server.name,
        })
    }

    async fn fetch_admin_partition(
        &self,
        server: &Server,
        admin: &crate::servers::storage::ServerAdmin,
    ) -> Option<(Vec<String>, Vec<String>)> {
        let password = self.admins.decrypt_server_admin(admin).await.ok()?;
        let client = JellyfinClient::new_with_client(
            server.url.as_str(),
            jellyfin_api::ClientInfo {
                device_id: format!("jellyswarrm-admin-sync-{}", uuid::Uuid::new_v4()),
                ..crate::config::CLIENT_INFO.clone()
            },
            self.transport.clone(),
        )
        .ok()?;
        client
            .authenticate_by_name(&admin.username, password.as_str())
            .await
            .ok()?;
        let users = client.get_users().await.ok();
        let _ = client.logout().await;
        let users = users?;

        let mut admins = Vec::new();
        let mut non_admins = Vec::new();
        for user in users {
            let is_admin = user.policy.as_ref().is_some_and(|p| p.is_administrator)
                || user.name.trim().eq_ignore_ascii_case(admin.username.trim());
            if is_admin {
                admins.push(user.name);
            } else {
                non_admins.push(user.name);
            }
        }
        if !admins
            .iter()
            .any(|name| name.eq_ignore_ascii_case(admin.username.trim()))
        {
            admins.push(admin.username.clone());
        }
        Some((admins, non_admins))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::MediaStreamingMode, persistence::MIGRATOR};
    use wiremock::{
        matchers::{body_partial_json, method, path},
        Mock, MockServer, ResponseTemplate,
    };

    #[tokio::test]
    async fn user_protection_gates_only_protected_admins_and_requires_all_linked_admin_passwords() {
        let backend_a = MockServer::start().await;
        let backend_b = MockServer::start().await;
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        MIGRATOR.run(&pool).await.unwrap();

        let servers = Arc::new(ServerStorageService::new(pool.clone()));
        let users = Arc::new(UserAuthorizationService::new(pool));
        let admins = AdminLogins::new(
            servers.clone(),
            &[7u8; 64],
            &"admin".into(),
            reqwest::Client::new(),
        );

        let s1_id = servers
            .add_server(
                "CasaVault",
                &backend_a.uri(),
                100,
                MediaStreamingMode::Proxy,
            )
            .await
            .unwrap();
        let s2_id = servers
            .add_server("Apollo", &backend_b.uri(), 50, MediaStreamingMode::Redirect)
            .await
            .unwrap();
        let s1 = servers.get_server_by_id(s1_id).await.unwrap().unwrap();
        let s2 = servers.get_server_by_id(s2_id).await.unwrap().unwrap();

        let ordinary = users.create_user("Sid", &"pw".into()).await.unwrap();
        users
            .add_server_mapping(&ordinary.id, &s2, "Sid", &"p1".into())
            .await
            .unwrap();

        let dual_admin = users.create_user("DualAdmin", &"pw".into()).await.unwrap();
        let m1 = users
            .add_server_mapping(&dual_admin.id, &s1, "ajprox", &"p1".into())
            .await
            .unwrap();
        let m2 = users
            .add_server_mapping(&dual_admin.id, &s2, "aceofstades", &"p2".into())
            .await
            .unwrap();
        users.set_mapping_backend_admin(m1, true).await.unwrap();
        users.set_mapping_backend_admin(m2, true).await.unwrap();

        let protection =
            AdminProtectionService::new(servers, users, admins, reqwest::Client::new());

        // Ordinary non-admin user passes with zero passwords.
        protection
            .verify_user_admin_passwords(&[&ordinary.id], &HashMap::new())
            .await
            .unwrap();

        // Missing password -> 403.
        let err = protection
            .verify_user_admin_passwords(&[&dual_admin.id], &HashMap::new())
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::FORBIDDEN);

        // Mount valid auth on backend_a and 401 on backend_b -> still 403.
        Mock::given(method("POST"))
            .and(path("/Users/AuthenticateByName"))
            .and(body_partial_json(
                serde_json::json!({"Username": "ajprox", "Pw": "pw-a"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "AccessToken": "tok-a",
                "User": {"Id": "u1", "Name": "ajprox", "Policy": {"IsAdministrator": true}}
            })))
            .mount(&backend_a)
            .await;
        Mock::given(method("POST"))
            .and(path("/Sessions/Logout"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&backend_a)
            .await;

        let mut partial = HashMap::new();
        partial.insert(
            ProtectedAdminRequirement::field_name_for_server(s1_id),
            "pw-a".to_string(),
        );
        let err = protection
            .verify_user_admin_passwords(&[&dual_admin.id], &partial)
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::FORBIDDEN);

        // Wrong password on backend_b -> 403.
        Mock::given(method("POST"))
            .and(path("/Users/AuthenticateByName"))
            .and(body_partial_json(
                serde_json::json!({"Username": "aceofstades", "Pw": "wrong-b"}),
            ))
            .respond_with(ResponseTemplate::new(401))
            .mount(&backend_b)
            .await;
        Mock::given(method("POST"))
            .and(path("/Users/AuthenticateByName"))
            .and(body_partial_json(
                serde_json::json!({"Username": "aceofstades", "Pw": "pw-b"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "AccessToken": "tok-b",
                "User": {"Id": "u2", "Name": "aceofstades", "Policy": {"IsAdministrator": true}}
            })))
            .mount(&backend_b)
            .await;
        Mock::given(method("POST"))
            .and(path("/Sessions/Logout"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&backend_b)
            .await;

        let mut wrong_b = partial.clone();
        wrong_b.insert(
            ProtectedAdminRequirement::field_name_for_server(s2_id),
            "wrong-b".to_string(),
        );
        let err = protection
            .verify_user_admin_passwords(&[&dual_admin.id], &wrong_b)
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::FORBIDDEN);

        // Both correct -> Ok.
        let mut both = partial;
        both.insert(
            ProtectedAdminRequirement::field_name_for_server(s2_id),
            "pw-b".to_string(),
        );
        protection
            .verify_user_admin_passwords(&[&dual_admin.id], &both)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn server_admin_password_rejects_401_without_fallback_and_uses_constant_time_offline_fallback(
    ) {
        let backend = MockServer::start().await;
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        MIGRATOR.run(&pool).await.unwrap();

        let servers = Arc::new(ServerStorageService::new(pool.clone()));
        let users = Arc::new(UserAuthorizationService::new(pool));
        let admins = AdminLogins::new(
            servers.clone(),
            &[7u8; 64],
            &"admin".into(),
            reqwest::Client::new(),
        );
        let admin_key = admins.encryption_key().clone();

        let s_online = servers
            .add_server("Online", &backend.uri(), 100, MediaStreamingMode::Proxy)
            .await
            .unwrap();
        servers
            .add_server_admin(
                s_online,
                "jellyadmin",
                &admin_key.encrypt(&"real-pw".into()).unwrap(),
            )
            .await
            .unwrap();

        let s_offline = servers
            .add_server(
                "Offline",
                "http://127.0.0.1:1",
                50,
                MediaStreamingMode::Redirect,
            )
            .await
            .unwrap();
        servers
            .add_server_admin(
                s_offline,
                "jellyadmin",
                &admin_key.encrypt(&"offline-pw".into()).unwrap(),
            )
            .await
            .unwrap();

        let s_unprotected = servers
            .add_server(
                "NoAdmin",
                "http://127.0.0.1:2",
                10,
                MediaStreamingMode::Redirect,
            )
            .await
            .unwrap();

        let protection =
            AdminProtectionService::new(servers, users, admins, reqwest::Client::new());

        // Unprotected server passes without password.
        protection
            .verify_server_admin_password(s_unprotected, None)
            .await
            .unwrap();

        // Online server rejects missing & 401 even if local password changed remotely.
        assert_eq!(
            protection
                .verify_server_admin_password(s_online, None)
                .await
                .unwrap_err()
                .status_code(),
            StatusCode::FORBIDDEN
        );
        Mock::given(method("POST"))
            .and(path("/Users/AuthenticateByName"))
            .and(body_partial_json(serde_json::json!({"Pw": "real-pw"})))
            .respond_with(ResponseTemplate::new(401))
            .mount(&backend)
            .await;
        assert_eq!(
            protection
                .verify_server_admin_password(s_online, Some("real-pw"))
                .await
                .unwrap_err()
                .status_code(),
            StatusCode::FORBIDDEN
        );

        // Offline server accepts stored password and rejects wrong one.
        protection
            .verify_server_admin_password(s_offline, Some("offline-pw"))
            .await
            .unwrap();
        assert_eq!(
            protection
                .verify_server_admin_password(s_offline, Some("wrong"))
                .await
                .unwrap_err()
                .status_code(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn per_server_mapping_protection_gates_by_target_server_admin_and_skips_ordinary_users() {
        let casavault_mock = MockServer::start().await;
        let apollo_mock = MockServer::start().await;
        let unconfigured_mock = MockServer::start().await;

        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        MIGRATOR.run(&pool).await.unwrap();

        let servers = Arc::new(ServerStorageService::new(pool.clone()));
        let users = Arc::new(UserAuthorizationService::new(pool));
        let admins = AdminLogins::new(
            servers.clone(),
            &[7u8; 64],
            &"admin".into(),
            reqwest::Client::new(),
        );
        let admin_key = admins.encryption_key().clone();

        let casavault_id = servers
            .add_server(
                "CasaVault",
                &casavault_mock.uri(),
                100,
                MediaStreamingMode::Proxy,
            )
            .await
            .unwrap();
        let apollo_id = servers
            .add_server(
                "Apollo",
                &apollo_mock.uri(),
                50,
                MediaStreamingMode::Redirect,
            )
            .await
            .unwrap();
        let unconfigured_id = servers
            .add_server(
                "NoAdminServer",
                &unconfigured_mock.uri(),
                10,
                MediaStreamingMode::Redirect,
            )
            .await
            .unwrap();

        servers
            .add_server_admin(
                apollo_id,
                "jellyswarrm",
                &admin_key.encrypt(&"apollo-admin-pw".into()).unwrap(),
            )
            .await
            .unwrap();

        let casavault = servers
            .get_server_by_id(casavault_id)
            .await
            .unwrap()
            .unwrap();
        let apollo = servers.get_server_by_id(apollo_id).await.unwrap().unwrap();
        let unconfigured = servers
            .get_server_by_id(unconfigured_id)
            .await
            .unwrap()
            .unwrap();

        let ordinary = users.create_user("Sid", &"pw".into()).await.unwrap();
        users
            .add_server_mapping(&ordinary.id, &apollo, "Sid", &"p1".into())
            .await
            .unwrap();

        let ansh = users.create_user("ansh", &"pw".into()).await.unwrap();
        let m_cv = users
            .add_server_mapping(&ansh.id, &casavault, "ajprox", &"p1".into())
            .await
            .unwrap();
        users
            .add_server_mapping(&ansh.id, &apollo, "ansh", &"p2".into())
            .await
            .unwrap();
        users
            .add_server_mapping(&ansh.id, &unconfigured, "ansh", &"p3".into())
            .await
            .unwrap();
        users.set_mapping_backend_admin(m_cv, true).await.unwrap();

        let protection =
            AdminProtectionService::new(servers, users, admins, reqwest::Client::new());

        // Ordinary user requires no password anywhere.
        assert_eq!(
            protection
                .mapping_protection_for_user_server(&ordinary.id, apollo_id, false)
                .await
                .unwrap(),
            MappingProtectionRequirement::None
        );
        protection
            .verify_user_server_action_password(&ordinary.id, apollo_id, &HashMap::new())
            .await
            .unwrap();

        // Admin server (CasaVault -> ajprox) requires ajprox's password.
        assert!(matches!(
            protection
                .mapping_protection_for_user_server(&ansh.id, casavault_id, false)
                .await
                .unwrap(),
            MappingProtectionRequirement::BackendAdmin(ref r)
                if r.server_id == casavault_id && r.username == "ajprox"
        ));

        // Non-admin server WITH configured server admin (Apollo) requires Apollo's server admin.
        assert!(matches!(
            protection
                .mapping_protection_for_user_server(&ansh.id, apollo_id, false)
                .await
                .unwrap(),
            MappingProtectionRequirement::ServerAdmin {
                server_id,
                ref admin_username,
                ref field_name,
                ..
            } if server_id == apollo_id
                && admin_username == "jellyswarrm"
                && field_name == SERVER_ADMIN_PASSWORD_FIELD
        ));

        // Non-admin server WITHOUT configured server admin falls back to linked user admins.
        assert!(matches!(
            protection
                .mapping_protection_for_user_server(&ansh.id, unconfigured_id, false)
                .await
                .unwrap(),
            MappingProtectionRequirement::FallbackUserAdmins(ref reqs)
                if reqs.len() == 1 && reqs[0].server_id == casavault_id && reqs[0].username == "ajprox"
        ));
    }
}
