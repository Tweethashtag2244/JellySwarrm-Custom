//! Query backend Jellyfin user directories using stored server administrator credentials.
use std::{collections::HashMap, sync::Arc};

use crate::{
    auth::UserAuthorizationService,
    domain::{ids::ServerId, security::MappingEncryptionKey},
    servers::{storage::ServerAdmin, Server, ServerStorageService},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiscoveredBackendUser {
    pub(crate) username: String,
    pub(crate) is_administrator: bool,
    pub(crate) linked_local_users: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServerDiscoveryResult {
    pub(crate) users: Vec<DiscoveredBackendUser>,
    pub(crate) admin_flags_updated: usize,
}

#[derive(Clone)]
pub(crate) struct UserAdministration {
    servers: Arc<ServerStorageService>,
    users: Arc<UserAuthorizationService>,
    admin_key: MappingEncryptionKey,
    transport: reqwest::Client,
}

impl UserAdministration {
    pub(crate) fn new(
        servers: Arc<ServerStorageService>,
        users: Arc<UserAuthorizationService>,
        admin_key: MappingEncryptionKey,
        transport: reqwest::Client,
    ) -> Self {
        Self {
            servers,
            users,
            admin_key,
            transport,
        }
    }

    /// Each server is requested independently so an offline server cannot block the others.
    pub(crate) async fn discover_backend_users(
        &self,
        id: ServerId,
    ) -> Result<ServerDiscoveryResult, &'static str> {
        let server = self
            .servers
            .get_server_by_id(id)
            .await
            .map_err(|_| "Could not load server settings.")?
            .ok_or("Server removed. Reload the Users page.")?;
        let admin = self
            .servers
            .get_server_admin(id)
            .await
            .map_err(|_| "Could not load admin credentials.")?
            .ok_or("Set up admin credentials in Servers to browse these accounts.")?;
        let remote = self.fetch_server_users(&server, &admin).await?;
        let mut links = HashMap::<String, Vec<String>>::new();
        for (mapped, local) in self
            .users
            .mapped_usernames(id)
            .await
            .map_err(|_| "Could not check local mappings.")?
        {
            links
                .entry(mapped.trim().to_ascii_lowercase())
                .or_default()
                .push(local);
        }

        let mut admin_usernames = Vec::new();
        let mut non_admin_usernames = Vec::new();
        let mut users = Vec::new();

        for user in remote {
            let is_admin = user.policy.as_ref().is_some_and(|p| p.is_administrator)
                || user.name.trim().eq_ignore_ascii_case(admin.username.trim());
            if is_admin {
                admin_usernames.push(user.name);
                continue;
            }

            non_admin_usernames.push(user.name.clone());
            users.push(DiscoveredBackendUser {
                linked_local_users: links
                    .get(&user.name.trim().to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_default(),
                username: user.name,
                is_administrator: false,
            });
        }

        if !admin_usernames
            .iter()
            .any(|name| name.eq_ignore_ascii_case(admin.username.trim()))
        {
            admin_usernames.push(admin.username.clone());
        }
        let admin_flags_updated = self
            .users
            .sync_backend_admin_flags(server.id, &admin_usernames, &non_admin_usernames)
            .await
            .unwrap_or(0);

        users.sort_by_cached_key(|user| user.username.to_lowercase());
        Ok(ServerDiscoveryResult {
            users,
            admin_flags_updated,
        })
    }

    async fn fetch_server_users(
        &self,
        server: &Server,
        admin: &ServerAdmin,
    ) -> Result<Vec<jellyfin_api::models::User>, &'static str> {
        let password = self
            .admin_key
            .decrypt(&admin.password)
            .map_err(|_| "Could not decrypt server admin credentials.")?;
        let client = jellyfin_api::JellyfinClient::new_with_client(
            server.url.as_str(),
            jellyfin_api::ClientInfo {
                device_id: format!("jellyswarrm-discovery-{}", uuid::Uuid::new_v4()),
                ..crate::config::CLIENT_INFO.clone()
            },
            self.transport.clone(),
        )
        .map_err(|_| "Check the server URL in Servers.")?;

        let signed_in = client
            .authenticate_by_name(&admin.username, password.as_str())
            .await
            .map_err(|_| "Could not sign in. Check server availability and admin credentials.")?;

        let users = if signed_in
            .policy
            .is_some_and(|policy| policy.is_administrator)
        {
            client
                .get_users()
                .await
                .map_err(|_| "Could not load accounts. Check admin permissions.")
        } else {
            Err("The saved account needs administrator access.")
        };

        if let Err(error) = client.logout().await {
            tracing::debug!(
                error = &error as &dyn std::error::Error,
                "Could not close account discovery session"
            );
        }
        users
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::MediaStreamingMode,
        domain::security::{HashedPassword, Password},
        persistence::MIGRATOR,
    };
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    #[tokio::test]
    async fn discovers_users_across_servers_and_matches_different_local_usernames() {
        let upstream_a = MockServer::start().await;
        let upstream_b = MockServer::start().await;
        let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        MIGRATOR.run(&pool).await.unwrap();

        let servers = Arc::new(ServerStorageService::new(pool.clone()));
        let users = Arc::new(UserAuthorizationService::new(pool));
        let admin_key = MappingEncryptionKey::for_server_admins(&[7u8; 64]).unwrap();
        let mapping_key = HashedPassword::from(&Password::from("proxy-admin"));

        let s1_id = servers
            .add_server(
                "CasaVault",
                &upstream_a.uri(),
                100,
                MediaStreamingMode::Proxy,
            )
            .await
            .unwrap();
        let s2_id = servers
            .add_server(
                "Apollo",
                &upstream_b.uri(),
                50,
                MediaStreamingMode::Redirect,
            )
            .await
            .unwrap();
        let s3_id = servers
            .add_server(
                "NoAdmin",
                "http://127.0.0.1:9",
                10,
                MediaStreamingMode::Proxy,
            )
            .await
            .unwrap();

        let encrypted_admin = admin_key.encrypt(&Password::from("admin-secret")).unwrap();
        servers
            .add_server_admin(s1_id, "admin", &encrypted_admin)
            .await
            .unwrap();
        servers
            .add_server_admin(s2_id, "admin", &encrypted_admin)
            .await
            .unwrap();

        let dave = users
            .create_user("David", &Password::from("pw"))
            .await
            .unwrap();
        let merged_admin = users
            .create_user("MergedAdmin", &Password::from("pw"))
            .await
            .unwrap();
        let s1 = servers.get_server_by_id(s1_id).await.unwrap().unwrap();
        let s2 = servers.get_server_by_id(s2_id).await.unwrap().unwrap();

        users
            .add_server_mapping(
                &dave.id,
                &s1,
                "Dave",
                &Password::from("p1"),
                Some(&mapping_key),
            )
            .await
            .unwrap();
        users
            .add_server_mapping(
                &dave.id,
                &s2,
                "Dav",
                &Password::from("p2"),
                Some(&mapping_key),
            )
            .await
            .unwrap();
        users
            .add_server_mapping(
                &merged_admin.id,
                &s1,
                "alice",
                &Password::from("p3"),
                Some(&mapping_key),
            )
            .await
            .unwrap();

        Mock::given(method("POST"))
            .and(path("/Users/AuthenticateByName"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "AccessToken": "tok-a",
                "User": {"Id": "adm-a", "Name": "admin", "Policy": {"IsAdministrator": true, "IsDisabled": false}}
            })))
            .mount(&upstream_a)
            .await;
        Mock::given(method("GET"))
            .and(path("/Users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"Id": "u1", "Name": "Dave", "Policy": {"IsAdministrator": false, "IsDisabled": false}},
                {"Id": "u2", "Name": "alice", "Policy": {"IsAdministrator": true, "IsDisabled": false}}
            ])))
            .mount(&upstream_a)
            .await;

        Mock::given(method("POST"))
            .and(path("/Users/AuthenticateByName"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "AccessToken": "tok-b",
                "User": {"Id": "adm-b", "Name": "admin", "Policy": {"IsAdministrator": true, "IsDisabled": false}}
            })))
            .mount(&upstream_b)
            .await;
        Mock::given(method("GET"))
            .and(path("/Users"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"Id": "u3", "Name": "Dav"},
                {"Id": "u4", "Name": "Dave"}
            ])))
            .mount(&upstream_b)
            .await;

        for server in [&upstream_a, &upstream_b] {
            Mock::given(method("POST"))
                .and(path("/Sessions/Logout"))
                .respond_with(ResponseTemplate::new(204))
                .expect(1)
                .mount(server)
                .await;
        }

        let admin =
            UserAdministration::new(servers, users.clone(), admin_key, reqwest::Client::new());
        let a = admin.discover_backend_users(s1_id).await.unwrap();
        let b = admin.discover_backend_users(s2_id).await.unwrap();

        assert_eq!(a.users.len(), 1);
        assert_eq!(a.users[0].username, "Dave");
        assert_eq!(a.users[0].linked_local_users, ["David"]);
        assert_eq!(b.users.len(), 2);
        assert_eq!(b.users[0].username, "Dav");
        assert_eq!(b.users[0].linked_local_users, ["David"]);
        assert!(b.users[1].linked_local_users.is_empty());
        assert!(admin
            .discover_backend_users(s3_id)
            .await
            .unwrap_err()
            .contains("admin credentials"));

        // Backend administrators must be hidden from discovery, while existing
        // merged mappings for them are marked protected.
        let alice_mapping = users
            .get_server_mapping_by_server_id(&merged_admin.id, s1_id)
            .await
            .unwrap()
            .unwrap();
        assert!(alice_mapping.is_backend_admin);
        let dave_mapping = users
            .get_server_mapping_by_server_id(&dave.id, s1_id)
            .await
            .unwrap()
            .unwrap();
        assert!(!dave_mapping.is_backend_admin);
    }
}
