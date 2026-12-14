//! Coordinate local-user creation and synchronization across configured Jellyfin backends.
use std::sync::Arc;

use tracing::{error, info, warn};

use crate::{
    auth::service::UserAuthorizationService,
    domain::security::{HashedPassword, MappingEncryptionKey, Password},
    servers::storage::{Server, ServerStorageService},
};
use jellyfin_api::JellyfinClient;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SyncStatus {
    Created,
    AlreadyExists,
    ExistsWithDifferentPassword,
    Failed,
    Skipped,
    Deleted,
    NotFound,
}

#[derive(Debug, Clone)]
pub(crate) struct ServerSyncResult {
    pub(crate) server_name: String,
    pub(crate) status: SyncStatus,
    pub(crate) message: Option<String>,
}

impl ServerSyncResult {
    fn new(server: &Server, status: SyncStatus, message: Option<String>) -> Self {
        Self {
            server_name: server.name.clone(),
            status,
            message,
        }
    }

    fn failed(server: &Server, message: impl Into<String>) -> Self {
        Self::new(server, SyncStatus::Failed, Some(message.into()))
    }
}

struct RemoteUserInfo {
    id: String,
    is_administrator: bool,
    is_server_admin: bool,
}

#[derive(Clone)]
pub(crate) struct FederatedUserService {
    server_storage: Arc<ServerStorageService>,
    user_authorization: Arc<UserAuthorizationService>,
    admin_key: MappingEncryptionKey,
}

impl FederatedUserService {
    pub(crate) fn new(
        server_storage: Arc<ServerStorageService>,
        user_authorization: Arc<UserAuthorizationService>,
        admin_key: MappingEncryptionKey,
    ) -> Self {
        Self {
            server_storage,
            user_authorization,
            admin_key,
        }
    }

    async fn servers_for(&self, operation: &str) -> Vec<Server> {
        self.server_storage
            .list_servers()
            .await
            .unwrap_or_else(|e| {
                error!("Failed to list servers for {operation}: {e}");
                Vec::new()
            })
    }

    /// Both operations need the same admin session and case-insensitive lookup.
    /// Keep a missing account distinct from a failed lookup.
    async fn lookup_user(
        &self,
        server: &Server,
        username: &str,
    ) -> Result<(JellyfinClient, Option<RemoteUserInfo>), ServerSyncResult> {
        let admin = self
            .server_storage
            .get_server_admin(server.id)
            .await
            .map_err(|e| {
                ServerSyncResult::failed(server, format!("Failed to get admin creds: {e}"))
            })?
            .ok_or_else(|| {
                ServerSyncResult::new(
                    server,
                    SyncStatus::Skipped,
                    Some("No admin credentials".into()),
                )
            })?;
        let password = self.admin_key.decrypt(&admin.password).map_err(|e| {
            error!(
                "Failed to decrypt admin password for server {}: {e}",
                server.name
            );
            ServerSyncResult::failed(server, "Failed to decrypt admin password")
        })?;
        let info = crate::config::CLIENT_INFO.clone();
        let client = JellyfinClient::new(server.url.as_str(), info).map_err(|e| {
            error!("Failed to create jellyfin client: {e}");
            ServerSyncResult::failed(server, format!("Client error: {e}"))
        })?;
        client
            .authenticate_by_name(&admin.username, password.as_str())
            .await
            .map_err(|e| {
                error!(
                    "Failed to authenticate as admin on server {}: {e}",
                    server.name
                );
                ServerSyncResult::failed(server, format!("Admin auth failed: {e}"))
            })?;
        let users = client.get_users().await.map_err(|e| {
            error!("Failed to list users on server {}: {e}", server.name);
            ServerSyncResult::failed(server, format!("Failed to list users: {e}"))
        })?;
        let remote = users
            .into_iter()
            .find(|user| user.name.eq_ignore_ascii_case(username))
            .map(|user| RemoteUserInfo {
                id: user.id,
                is_administrator: user.policy.is_some_and(|p| p.is_administrator),
                is_server_admin: username.trim().eq_ignore_ascii_case(admin.username.trim()),
            });
        Ok((client, remote))
    }

    /// Create missing users. Only map an existing account after verifying its password.
    pub(crate) async fn sync_user_to_all_servers(
        &self,
        username: &str,
        password: &Password,
        user_id: &str,
    ) -> Vec<ServerSyncResult> {
        let servers = self.servers_for("sync").await;
        let mapping_key = HashedPassword::from(password);
        let mut results = Vec::with_capacity(servers.len());
        for server in servers {
            results.push(
                self.sync_user_to_server_with_keys(
                    &server,
                    username,
                    password,
                    user_id,
                    true,
                    &mapping_key,
                )
                .await,
            );
        }
        results
    }

    /// Syncs or links a mapped account on a specific server, supporting per-server
    /// usernames (e.g. merging `dave` on Server 1 and `Dav` on Server 2 under one local user).
    pub(crate) async fn sync_user_to_server(
        &self,
        server: &Server,
        mapped_username: &str,
        password: &Password,
        user_id: &str,
        create_if_missing: bool,
    ) -> ServerSyncResult {
        let mapping_key = HashedPassword::from(password);
        self.sync_user_to_server_with_keys(
            server,
            mapped_username,
            password,
            user_id,
            create_if_missing,
            &mapping_key,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn sync_user_to_server_with_keys(
        &self,
        server: &Server,
        mapped_username: &str,
        password: &Password,
        user_id: &str,
        create_if_missing: bool,
        mapping_key: &HashedPassword,
    ) -> ServerSyncResult {
        let (status, is_backend_admin) = if create_if_missing {
            let (client, remote) = match self.lookup_user(server, mapped_username).await {
                Ok(found) => found,
                Err(result) => {
                    if matches!(result.status, SyncStatus::Skipped) {
                        warn!(
                            "Skipping sync for server {}: No admin credentials configured",
                            server.name
                        );
                    }
                    return result;
                }
            };
            if let Some(remote) = remote {
                let id = remote.id;
                let Ok(user_client) =
                    JellyfinClient::new(server.url.as_str(), crate::config::CLIENT_INFO.clone())
                else {
                    let _ = client.logout().await;
                    return ServerSyncResult::failed(server, "Failed to build Jellyfin client");
                };
                let (status, auth_is_admin) = match user_client
                    .authenticate_by_name(mapped_username, password.as_str())
                    .await
                {
                    Ok(auth_user) => {
                        let _ = user_client.logout().await;
                        (
                            SyncStatus::AlreadyExists,
                            auth_user.policy.is_some_and(|p| p.is_administrator),
                        )
                    }
                    Err(_) => (SyncStatus::ExistsWithDifferentPassword, false),
                };
                let _ = client.logout().await;
                info!(
                    "Synced user {mapped_username} to server {} (Remote ID: {id}, Status: {status:?})",
                    server.name
                );
                if matches!(status, SyncStatus::ExistsWithDifferentPassword) {
                    return ServerSyncResult::new(
                        server,
                        status,
                        Some("User exists with different password".into()),
                    );
                }
                (
                    status,
                    auth_is_admin || remote.is_administrator || remote.is_server_admin,
                )
            } else {
                let raw_password = password.as_str();
                let res = client
                    .create_user(
                        mapped_username,
                        (!raw_password.is_empty()).then_some(raw_password),
                    )
                    .await;
                let _ = client.logout().await;
                match res {
                    Ok(user) => {
                        info!(
                            "Synced user {mapped_username} to server {} (Remote ID: {}, Status: Created)",
                            server.name, user.id
                        );
                        (SyncStatus::Created, false)
                    }
                    Err(e) => {
                        warn!(
                            "Failed to sync user {mapped_username} to server {}: {e}",
                            server.name
                        );
                        return ServerSyncResult::failed(server, format!("Sync failed: {e}"));
                    }
                }
            }
        } else {
            let Ok(user_client) =
                JellyfinClient::new(server.url.as_str(), crate::config::CLIENT_INFO.clone())
            else {
                return ServerSyncResult::failed(server, "Failed to build Jellyfin client");
            };
            let auth_user = match user_client
                .authenticate_by_name(mapped_username, password.as_str())
                .await
            {
                Ok(auth_user) => {
                    let _ = user_client.logout().await;
                    auth_user
                }
                Err(e) => {
                    return ServerSyncResult::failed(
                        server,
                        format!("Credential validation failed for '{mapped_username}': {e}"),
                    );
                }
            };
            let is_server_admin = self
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
            (
                SyncStatus::AlreadyExists,
                auth_user.policy.is_some_and(|p| p.is_administrator) || is_server_admin,
            )
        };

        match self
            .user_authorization
            .add_server_mapping(
                user_id,
                server,
                mapped_username,
                password,
                Some(mapping_key),
            )
            .await
        {
            Ok(mapping_id) => {
                if is_backend_admin {
                    let _ = self
                        .user_authorization
                        .set_mapping_backend_admin(mapping_id, true)
                        .await;
                }
                ServerSyncResult::new(server, status, None)
            }
            Err(e) => {
                error!(
                    "Failed to create local mapping for synced user on server {}: {e}",
                    server.name
                );
                ServerSyncResult::failed(server, format!("Failed to save local mapping: {e}"))
            }
        }
    }

    pub(crate) async fn delete_user_from_all_servers(
        &self,
        username: &str,
    ) -> Vec<ServerSyncResult> {
        let servers = self.servers_for("delete").await;
        let mut results = Vec::with_capacity(servers.len());
        for server in servers {
            let result = match self.lookup_user(&server, username).await {
                Err(result) => result,
                Ok((client, None)) => {
                    let _ = client.logout().await;
                    ServerSyncResult::new(&server, SyncStatus::NotFound, None)
                }
                Ok((client, Some(remote))) if remote.is_administrator || remote.is_server_admin => {
                    let _ = client.logout().await;
                    warn!(
                        "Refused federated deletion of backend administrator '{username}' on server {}",
                        server.name
                    );
                    ServerSyncResult::new(
                        &server,
                        SyncStatus::Skipped,
                        Some("Protected backend administrator accounts cannot be deleted via Jellyswarrm".into()),
                    )
                }
                Ok((client, Some(remote))) => {
                    let res = match client.delete_user(&remote.id).await {
                        Ok(()) => {
                            info!(
                                "Deleted user {username} from server {} (Deleted: true)",
                                server.name
                            );
                            ServerSyncResult::new(&server, SyncStatus::Deleted, None)
                        }
                        Err(e) => {
                            warn!(
                                "Failed to delete user {username} from server {}: {e}",
                                server.name
                            );
                            ServerSyncResult::failed(&server, format!("Delete failed: {e}"))
                        }
                    };
                    let _ = client.logout().await;
                    res
                }
            };
            results.push(result);
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::MediaStreamingMode, persistence::MIGRATOR};
    use serde_json::json;
    use wiremock::{
        matchers::{body_partial_json, method, path},
        Mock, MockServer, ResponseTemplate,
    };

    #[tokio::test]
    async fn federation_maps_only_created_or_verified_users_and_deletes_by_remote_id() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        MIGRATOR.run(&pool).await.unwrap();
        let storage = Arc::new(ServerStorageService::new(pool.clone()));
        let users = Arc::new(UserAuthorizationService::new(pool));
        let admin_key = MappingEncryptionKey::for_server_admins(&[7u8; 64]).unwrap();
        let backend = MockServer::start().await;
        let server = storage
            .add_server("media", &backend.uri(), 1, MediaStreamingMode::Proxy)
            .await
            .unwrap();
        let password = admin_key.encrypt(&"secret".into()).unwrap();
        storage
            .add_server_admin(server, "admin", &password)
            .await
            .unwrap();
        let service = FederatedUserService::new(storage, users.clone(), admin_key);
        for name in ["admin", "existing"] {
            Mock::given(path("/Users/AuthenticateByName"))
                .and(body_partial_json(json!({"Username":name})))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "AccessToken":"token", "User":{"Name":name,"Id":name}
                })))
                .mount(&backend)
                .await;
        }
        Mock::given(method("GET"))
            .and(path("/Users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"Name":"Existing","Id":"remote"}, {"Name":"Mismatch","Id":"other"}
            ])))
            .mount(&backend)
            .await;
        Mock::given(method("POST"))
            .and(path("/Users/New"))
            .and(body_partial_json(json!({"Name":"new"})))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"Name":"new","Id":"created"})),
            )
            .expect(1)
            .mount(&backend)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/Users/remote"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&backend)
            .await;
        let password = Password::from("pw");
        for (name, expected, mapped) in [
            ("new", SyncStatus::Created, true),
            ("existing", SyncStatus::AlreadyExists, true),
            ("mismatch", SyncStatus::ExistsWithDifferentPassword, false),
        ] {
            let user = users.create_user(name, &password).await.unwrap();
            let results = service
                .sync_user_to_all_servers(name, &password, &user.id)
                .await;
            assert_eq!(results[0].status, expected);
            assert_eq!(
                users
                    .get_server_mapping_by_server_id(&user.id, server)
                    .await
                    .unwrap()
                    .is_some(),
                mapped
            );
        }
        assert_eq!(
            service.delete_user_from_all_servers("existing").await[0].status,
            SyncStatus::Deleted
        );
        assert_eq!(
            service.delete_user_from_all_servers("absent").await[0].status,
            SyncStatus::NotFound
        );
    }

    #[tokio::test]
    async fn federated_delete_refuses_to_delete_backend_administrator() {
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        MIGRATOR.run(&pool).await.unwrap();
        let storage = Arc::new(ServerStorageService::new(pool.clone()));
        let users = Arc::new(UserAuthorizationService::new(pool));
        let admin_key = MappingEncryptionKey::for_server_admins(&[7u8; 64]).unwrap();
        let backend = MockServer::start().await;
        let server = storage
            .add_server("media", &backend.uri(), 1, MediaStreamingMode::Proxy)
            .await
            .unwrap();
        let password = admin_key.encrypt(&"secret".into()).unwrap();
        storage
            .add_server_admin(server, "admin", &password)
            .await
            .unwrap();
        let service = FederatedUserService::new(storage, users, admin_key);

        Mock::given(path("/Users/AuthenticateByName"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "AccessToken":"token", "User":{"Name":"admin","Id":"adm"}
            })))
            .mount(&backend)
            .await;
        Mock::given(method("GET"))
            .and(path("/Users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([
                {"Name":"ajprox","Id":"creator-id","Policy":{"IsAdministrator":true}},
                {"Name":"regular","Id":"reg-id","Policy":{"IsAdministrator":false}}
            ])))
            .mount(&backend)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/Users/creator-id"))
            .respond_with(ResponseTemplate::new(204))
            .expect(0)
            .mount(&backend)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/Users/reg-id"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&backend)
            .await;

        let admin_res = service.delete_user_from_all_servers("ajprox").await;
        assert_eq!(admin_res[0].status, SyncStatus::Skipped);
        let reg_res = service.delete_user_from_all_servers("regular").await;
        assert_eq!(reg_res[0].status, SyncStatus::Deleted);
        backend.verify().await;
    }
}
