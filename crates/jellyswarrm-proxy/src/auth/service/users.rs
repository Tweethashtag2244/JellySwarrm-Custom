//! Local user creation, login lookup, password changes, and credential upgrades.
use super::*;
use crate::domain::user_id::UserId;

#[derive(Debug, thiserror::Error)]
pub(crate) enum LoginScreenError {
    #[error("This username cannot be displayed safely on client login screens")]
    UnsafeName,
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum AdminUpdateUserError {
    #[error("User not found")]
    NotFound,
    #[error("Username cannot be empty")]
    EmptyUsername,
    #[error("A user with that username already exists")]
    UsernameTaken,
    #[error(
        "Cannot change password while legacy-encrypted server mappings exist; reconnect them first"
    )]
    LegacyMappingsRequireReconnect,
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MergeUsersReport {
    pub(crate) moved_mappings: usize,
    pub(crate) skipped_conflicts: usize,
}

impl UserAuthorizationService {
    pub(super) fn normalized_username_key(username: &str) -> String {
        username.trim().to_string()
    }

    /// Create or get a user by username without changing an existing credential.
    pub(crate) async fn get_or_create_user(
        &self,
        username: &str,
        password: &Password,
    ) -> Result<LocalUser, sqlx::Error> {
        let _changed = super::AuthChange;
        if let Some(user) = self.get_user_by_username(username).await? {
            return Ok(user);
        }
        let user = self.insert_user(username, password).await?;
        info!("Created new user for: {}", username);
        Ok(user)
    }

    /// Resolve an existing login identity or create it after upstream authentication.
    /// A concurrent creator is accepted only when it used the same local credential.
    pub(crate) async fn resolve_or_create_login_user(
        &self,
        username: &str,
        password: &Password,
    ) -> Result<Option<LocalUser>, sqlx::Error> {
        if let Some(user) = self.get_user_by_username(username).await? {
            return if user.local_credential.verify_async(password).await? {
                self.upgrade_local_password_hash(user, password)
                    .await
                    .map(Some)
            } else {
                Ok(None)
            };
        }

        match self.create_user(username, password).await {
            Ok(user) => Ok(Some(user)),
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                self.get_user_by_credentials(username, password).await
            }
            Err(error) => Err(error),
        }
    }

    /// Create a new user. Fails if a user with the same normalized username already exists.
    pub(crate) async fn create_user(
        &self,
        username: &str,
        password: &Password,
    ) -> Result<LocalUser, sqlx::Error> {
        let _changed = super::AuthChange;
        self.insert_user(username, password).await
    }

    async fn insert_user(
        &self,
        username: &str,
        password: &Password,
    ) -> Result<LocalUser, sqlx::Error> {
        let local_credential = LocalCredential::from_password(password).await?;
        let username_key = Self::normalized_username_key(username);
        let virtual_key = generate_token();
        let user_id = UserId::from(generate_token());
        let now = chrono::Utc::now();

        sqlx::query(
            r#"
            INSERT INTO users
                (id, virtual_key, original_username, original_password_hash, local_credential_kind, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            "#,
        )
        .bind(&user_id)
        .bind(&virtual_key)
        .bind(&username_key)
        .bind(local_credential.stored_hash())
        .bind(local_credential.kind())
        .bind(now)
        .bind(now)
        .execute(&self.pool)
        .await?;

        Ok(LocalUser {
            id: user_id.clone(),
            login_id: None,
            #[cfg(test)]
            fixture_token: format!("fixture-login-{user_id}"),
            original_username: username_key,
            local_credential,
            created_at: now,
            updated_at: now,
        })
    }

    /// Get user by username (case-insensitive, trimmed)
    pub(crate) async fn get_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<LocalUser>, sqlx::Error> {
        let user = sqlx::query_as::<_, LocalUser>(
            r#"
            SELECT id, original_username, original_password_hash,
                   local_credential_kind, created_at, updated_at
            FROM users
            WHERE lower(trim(original_username)) = lower(trim(?))
            "#,
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;

        Ok(user)
    }

    pub(crate) async fn resolve_credential(
        &self,
        token: &str,
    ) -> Result<Option<(LocalUser, CallerCredential)>, sqlx::Error> {
        use sha2::{Digest, Sha256};
        use std::sync::atomic::Ordering;
        let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let cached = self
            .caches
            .credentials
            .get_or_load(hash, self.load_credential(token, &hash))
            .await?;
        let Some(cached) = cached else {
            return Ok(None);
        };
        if !cached.api_key {
            let now = chrono::Utc::now().timestamp();
            let last_used_at = cached.last_used_at.load(Ordering::Acquire);
            if last_used_at <= now - 600
                && cached
                    .last_used_at
                    .compare_exchange(last_used_at, now, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                sqlx::query("UPDATE client_logins SET last_used_at=unixepoch() WHERE id=? AND last_used_at<=unixepoch()-600").bind(cached.login_id).execute(&self.pool).await?;
            }
        }
        Ok(Some((cached.user, cached.credential)))
    }

    async fn load_credential(
        &self,
        token: &str,
        hash: &[u8; 32],
    ) -> Result<Option<super::CachedCredential>, sqlx::Error> {
        use sqlx::FromRow;
        let row = sqlx::query(
            "SELECT u.*, c.login_id, c.api_key,c.last_used_at FROM users u JOIN (
                SELECT user_id, id AS login_id, 0 AS api_key,last_used_at FROM client_logins WHERE token_hash = ?
                UNION ALL SELECT k.user_id, l.id, 1,l.last_used_at FROM virtual_user_api_keys k
                JOIN client_logins l ON l.api_key_id = k.id WHERE k.access_token = ?
            ) c ON c.user_id = u.id",
        )
        .bind(hash.to_vec())
        .bind(token)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|row| {
            let api_key = row.try_get::<bool, _>("api_key")?;
            let login_id: i64 = row.try_get("login_id")?;
            let credential = if api_key {
                CallerCredential::ApplicationKey(login_id)
            } else {
                CallerCredential::Login(login_id)
            };
            let mut user = LocalUser::from_row(&row)?;
            user.login_id = Some(login_id);
            Ok(super::CachedCredential {
                user,
                credential,
                login_id,
                api_key,
                last_used_at: std::sync::Arc::new(std::sync::atomic::AtomicI64::new(
                    row.try_get("last_used_at")?,
                )),
            })
        })
        .transpose()
    }

    #[cfg(test)]
    pub(crate) async fn get_user_by_token(
        &self,
        token: &str,
    ) -> Result<Option<LocalUser>, sqlx::Error> {
        Ok(self.resolve_credential(token).await?.map(|(user, _)| user))
    }

    /// Get user by virtual ID, accepting equivalent UUID formats.
    pub(crate) async fn get_user_by_id(&self, id: &str) -> Result<Option<LocalUser>, sqlx::Error> {
        let user = sqlx::query_as::<_, LocalUser>(
            r#"
            SELECT id, original_username, original_password_hash,
                   local_credential_kind, created_at, updated_at
            FROM users
            WHERE id = ?
            "#,
        )
        .bind(UserId::new(id))
        .fetch_optional(&self.pool)
        .await?;

        Ok(user)
    }

    /// Get user by credentials
    pub(crate) async fn get_user_by_credentials(
        &self,
        username: &str,
        password: &Password,
    ) -> Result<Option<LocalUser>, sqlx::Error> {
        let user = self.get_user_by_username(username).await?;
        if let Some(user) = user {
            if user.local_credential.verify_async(password).await? {
                return self
                    .upgrade_local_password_hash(user, password)
                    .await
                    .map(Some);
            }
        }
        Ok(None)
    }

    pub(super) async fn upgrade_local_password_hash(
        &self,
        mut user: LocalUser,
        password: &Password,
    ) -> Result<LocalUser, sqlx::Error> {
        let _changed = super::AuthChange;
        let LocalCredential::Password(old_hash) = &user.local_credential else {
            return Ok(user);
        };
        // Legacy mapping ciphertext may depend on this exact SHA-256 verifier.
        // Upgrade mappings first, and retain the old verifier if any mapping
        // cannot yet be decrypted or validated against the backend.
        if self.mapping_key.is_none()
            || self
                .upgrade_mappings_with_verified_password(&user.id, password, None)
                .await?
                .iter()
                .any(|mapping| mapping.credential_format == CredentialFormat::Legacy)
        {
            return Ok(user);
        }
        let updated = LocalCredential::from_password(password).await?;
        let changed = sqlx::query("UPDATE users SET original_password_hash = ?, local_credential_kind = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND local_credential_kind = 'password' AND original_password_hash = ?")
            .bind(updated.stored_hash()).bind(updated.kind()).bind(&user.id).bind(old_hash)
            .execute(&self.pool).await?;
        if changed.rows_affected() > 0 {
            user.local_credential = updated;
        } else {
            let current = self
                .get_user_by_id(&user.id)
                .await?
                .ok_or(sqlx::Error::RowNotFound)?;
            if !current.local_credential.verify_async(password).await? {
                return Err(sqlx::Error::Protocol(
                    "local credentials changed during login".into(),
                ));
            }
            return Ok(current);
        }
        Ok(user)
    }

    /// List all users
    pub(crate) async fn list_users(&self) -> Result<Vec<LocalUser>, sqlx::Error> {
        let users = sqlx::query_as::<_, LocalUser>(
            r#"
            SELECT id, original_username, original_password_hash,
                   local_credential_kind, created_at, updated_at
            FROM users
            ORDER BY original_username COLLATE NOCASE
            "#,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(users)
    }

    /// Only accounts with a mapping to this server can contribute sightings.
    pub(crate) async fn mapped_users(
        &self,
        server: crate::domain::ids::ServerId,
    ) -> Result<Vec<LocalUser>, sqlx::Error> {
        sqlx::query_as("SELECT u.id, u.original_username, u.original_password_hash, u.local_credential_kind, u.created_at, u.updated_at
            FROM users u JOIN server_mappings m ON m.user_id = u.id
            WHERE m.server_id = ? ORDER BY u.original_username COLLATE NOCASE")
            .bind(server.as_i64()).fetch_all(&self.pool).await
    }

    /// Users an administrator chose to show as profile tiles on client login screens.
    pub(crate) async fn list_login_screen_users(&self) -> Result<Vec<LocalUser>, sqlx::Error> {
        let mut users = sqlx::query_as::<_, LocalUser>(
            r#"
            SELECT id, original_username, original_password_hash,
                   local_credential_kind, created_at, updated_at
            FROM users
            WHERE show_on_login_screen
            ORDER BY original_username COLLATE NOCASE
            "#,
        )
        .fetch_all(&self.pool)
        .await?;
        users.retain(LocalUser::supports_login_tile);
        Ok(users)
    }

    pub(crate) async fn is_shown_on_login_screen(
        &self,
        user_id: &UserId,
    ) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar("SELECT show_on_login_screen FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await
    }

    /// Returns false when the user does not exist.
    pub(crate) async fn set_shown_on_login_screen(
        &self,
        user_id: &str,
        shown: bool,
    ) -> Result<bool, LoginScreenError> {
        let _changed = super::AuthChange;
        if shown {
            let Some(user) = self.get_user_by_id(user_id).await? else {
                return Ok(false);
            };
            if !user.supports_login_tile() {
                return Err(LoginScreenError::UnsafeName);
            }
        }
        let res = sqlx::query(
            "UPDATE users SET show_on_login_screen = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        )
        .bind(shown)
        .bind(UserId::new(user_id))
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Delete a user
    pub(crate) async fn delete_user(&self, user_id: &str) -> Result<bool, sqlx::Error> {
        let _changed = super::AuthChange;
        let res = sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        self.session_changes.send_replace(());
        Ok(res.rows_affected() > 0)
    }

    /// Update user password and re-encrypt server mappings
    pub(crate) async fn update_user_password(
        &self,
        user_id: &str,
        old_password: &Password,
        new_password: &Password,
        admin_password: &Password,
    ) -> Result<bool, sqlx::Error> {
        // Verification in the UI may predate slow backend validation. Capture
        // and verify a fresh credential here, then compare it atomically when
        // committing so neither that wait nor Argon2 work permits a stale write.
        let Some(user) = self.get_user_by_id(user_id).await? else {
            return Ok(false);
        };
        if !user.local_credential.verify_async(old_password).await? {
            return Ok(false);
        }
        let local_credential = LocalCredential::from_password(new_password).await?;
        self.update_user_password_if_current(&user, old_password, &local_credential, admin_password)
            .await
    }

    pub(super) async fn update_user_password_if_current(
        &self,
        expected_user: &LocalUser,
        old_password: &Password,
        local_credential: &LocalCredential,
        admin_password: &Password,
    ) -> Result<bool, sqlx::Error> {
        let _changed = super::AuthChange;
        let user_id = &expected_user.id;
        let prior_key = expected_user.local_credential.mapping_key();
        let mut transaction = self.pool.begin().await?;

        // 1. Update user password hash
        let now = chrono::Utc::now();

        let res = sqlx::query(
            r#"
            UPDATE users
            SET original_password_hash = ?, local_credential_kind = ?, updated_at = ?
            WHERE id = ? AND original_password_hash = ? AND local_credential_kind = ?
            "#,
        )
        .bind(local_credential.stored_hash())
        .bind(local_credential.kind())
        .bind(now)
        .bind(user_id)
        .bind(expected_user.local_credential.stored_hash())
        .bind(expected_user.local_credential.kind())
        .execute(&mut *transaction)
        .await?;

        if res.rows_affected() == 0 {
            return Ok(false);
        }

        // 2. Re-encrypt all server mappings
        let mappings = sqlx::query_as::<_, ServerMapping>(
            r#"
            SELECT id, user_id, server_id, server_url, mapped_username, mapped_password, auth_method, backend_user_id, encrypted_token, credential_format, is_backend_admin, created_at, updated_at
            FROM server_mappings
            WHERE user_id = ?
            "#,
        )
        .bind(user_id)
        .fetch_all(&mut *transaction)
        .await?;

        let old_password_hash: HashedPassword = old_password.into();
        let admin_password_hash = admin_password.into();

        for mapping in mappings {
            if mapping.credential_format == CredentialFormat::SessionV1 {
                // No credential re-keying is needed for a local password change.
                continue;
            }
            if let MappingAuth::QuickConnect { token, .. } = &mapping.auth {
                let plaintext = decrypt_password(token, &admin_password_hash)
                    .or_else(|_| decrypt_password(token, &prior_key))
                    .or_else(|_| decrypt_password(token, &old_password_hash))
                    .map_err(|_| {
                        sqlx::Error::Protocol(format!(
                            "Unable to decrypt legacy token for mapping {}",
                            mapping.id
                        ))
                    })?;
                let (encrypted, format) = if let Some(key) = &self.mapping_key {
                    (key.encrypt(&plaintext), CredentialFormat::SessionV1)
                } else {
                    (
                        encrypt_password(&plaintext, &local_credential.mapping_key()),
                        CredentialFormat::Legacy,
                    )
                };
                let encrypted = encrypted.map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
                sqlx::query("UPDATE server_mappings SET encrypted_token = ?, credential_format = ?, updated_at = ? WHERE id = ?")
                    .bind(encrypted.as_str()).bind(format.as_str()).bind(now).bind(mapping.id)
                    .execute(&mut *transaction).await?;
                continue;
            }
            // Decrypt with old credentials
            if let MappingAuth::Password { password, .. } = &mapping.auth {
                if !is_legacy_plaintext(password)
                    && decrypt_password(password, &prior_key).is_err()
                    && decrypt_password(password, &admin_password_hash).is_err()
                    && decrypt_password_with_key_material(password, old_password.as_str()).is_err()
                    && decrypt_password_with_key_material(password, admin_password.as_str())
                        .is_err()
                {
                    return Err(sqlx::Error::Protocol(format!(
                        "Ambiguous legacy mapping {}; reconnect before changing password",
                        mapping.id
                    )));
                }
            }
            let decrypted_password = self
                .decrypt_server_mapping_password(
                    &mapping,
                    &prior_key,
                    &admin_password_hash,
                    Some(old_password),
                    Some(admin_password),
                )
                .map_err(|error| sqlx::Error::Decode(Box::new(error)))?;

            // Encrypt with new password
            let (new_encrypted_password, format) = if let Some(key) = &self.mapping_key {
                (
                    key.encrypt(&decrypted_password),
                    CredentialFormat::SessionV1,
                )
            } else {
                (
                    encrypt_password(&decrypted_password, &local_credential.mapping_key()),
                    CredentialFormat::Legacy,
                )
            };
            let new_encrypted_password =
                new_encrypted_password.map_err(|e| sqlx::Error::Protocol(e.to_string()))?;

            // Update mapping in DB
            sqlx::query(
                r#"
                UPDATE server_mappings
                SET mapped_password = ?, credential_format = ?, updated_at = ?
                WHERE id = ?
                "#,
            )
            .bind(new_encrypted_password)
            .bind(format.as_str())
            .bind(now)
            .bind(mapping.id)
            .execute(&mut *transaction)
            .await?;
        }

        transaction.commit().await?;

        Ok(true)
    }

    /// Verify user password
    pub(crate) async fn verify_user_password(
        &self,
        user_id: &str,
        password: &Password,
    ) -> Result<bool, sqlx::Error> {
        let user = self.get_user_by_id(user_id).await?;

        if let Some(user) = user {
            user.local_credential.verify_async(password).await
        } else {
            Ok(false)
        }
    }

    /// Update a local user's username and/or local Jellyswarrm password from the admin UI.
    /// Existing `SessionV1` server mappings remain intact without touching backend servers.
    pub(crate) async fn admin_update_user_account(
        &self,
        user_id: &str,
        new_username: Option<&str>,
        new_password: Option<&Password>,
    ) -> Result<bool, AdminUpdateUserError> {
        let _changed = super::AuthChange;
        let Some(existing) = self.get_user_by_id(user_id).await? else {
            return Err(AdminUpdateUserError::NotFound);
        };

        let updated_username = match new_username {
            Some(name) => {
                let trimmed = name.trim();
                if trimmed.is_empty() {
                    return Err(AdminUpdateUserError::EmptyUsername);
                }
                let conflict: Option<String> = sqlx::query_scalar(
                    "SELECT id FROM users \
                     WHERE lower(trim(original_username)) = lower(trim(?)) AND id != ?",
                )
                .bind(trimmed)
                .bind(&existing.id)
                .fetch_optional(&self.pool)
                .await?;
                if conflict.is_some() {
                    return Err(AdminUpdateUserError::UsernameTaken);
                }
                trimmed.to_string()
            }
            None => existing.original_username.clone(),
        };

        let mut password_changed = false;
        let updated_credential = if let Some(password) = new_password {
            let legacy_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM server_mappings \
                 WHERE user_id = ? AND credential_format != 'session_v1'",
            )
            .bind(&existing.id)
            .fetch_one(&self.pool)
            .await?;
            if legacy_count > 0 || self.mapping_key.is_none() {
                return Err(AdminUpdateUserError::LegacyMappingsRequireReconnect);
            }
            password_changed = true;
            LocalCredential::from_password(password).await?
        } else {
            existing.local_credential.clone()
        };

        let now = chrono::Utc::now();
        let res = sqlx::query(
            "UPDATE users \
             SET original_username = ?, original_password_hash = ?, local_credential_kind = ?, updated_at = ? \
             WHERE id = ?",
        )
        .bind(&updated_username)
        .bind(updated_credential.stored_hash())
        .bind(updated_credential.kind())
        .bind(now)
        .bind(&existing.id)
        .execute(&self.pool)
        .await?;

        if res.rows_affected() == 0 {
            return Err(AdminUpdateUserError::NotFound);
        }
        self.session_changes.send_replace(());
        Ok(password_changed)
    }

    /// Merge `source_user_id`'s non-conflicting server mappings into `target_user_id`
    /// and delete `source_user_id`.
    pub(crate) async fn merge_local_users(
        &self,
        target_user_id: &str,
        source_user_id: &str,
    ) -> Result<Option<MergeUsersReport>, sqlx::Error> {
        let _changed = super::AuthChange;
        let target_id = UserId::new(target_user_id);
        let source_id = UserId::new(source_user_id);
        if target_id == source_id {
            return Ok(None);
        }
        let mut tx = self.pool.begin().await?;
        let target_exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = ?)")
                .bind(&target_id)
                .fetch_one(&mut *tx)
                .await?;
        let source_exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = ?)")
                .bind(&source_id)
                .fetch_one(&mut *tx)
                .await?;
        if !target_exists || !source_exists {
            return Ok(None);
        }

        let source_mappings: Vec<(i64, i64)> =
            sqlx::query_as("SELECT id, server_id FROM server_mappings WHERE user_id = ?")
                .bind(&source_id)
                .fetch_all(&mut *tx)
                .await?;

        let mut moved_mappings = 0usize;
        let mut skipped_conflicts = 0usize;
        for (mapping_id, server_id) in source_mappings {
            let already_mapped: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM server_mappings WHERE user_id = ? AND server_id = ?)",
            )
            .bind(&target_id)
            .bind(server_id)
            .fetch_one(&mut *tx)
            .await?;
            if already_mapped {
                skipped_conflicts += 1;
                continue;
            }
            sqlx::query("UPDATE server_mappings SET user_id = ? WHERE id = ?")
                .bind(&target_id)
                .bind(mapping_id)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "INSERT OR IGNORE INTO user_server_library_policies (user_id, server_id, allow_all_libraries, updated_at) \
                 SELECT ?, server_id, allow_all_libraries, updated_at FROM user_server_library_policies \
                 WHERE user_id = ? AND server_id = ?",
            )
            .bind(&target_id)
            .bind(&source_id)
            .bind(server_id)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT OR IGNORE INTO user_server_allowed_libraries (user_id, server_id, original_library_id) \
                 SELECT ?, server_id, original_library_id FROM user_server_allowed_libraries \
                 WHERE user_id = ? AND server_id = ?",
            )
            .bind(&target_id)
            .bind(&source_id)
            .bind(server_id)
            .execute(&mut *tx)
            .await?;
            moved_mappings += 1;
        }

        sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(&source_id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        self.session_changes.send_replace(());
        Ok(Some(MergeUsersReport {
            moved_mappings,
            skipped_conflicts,
        }))
    }
}
