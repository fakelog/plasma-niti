use super::*;

const POLICY_TARGET_TYPE: &str = "interface";

fn policy_scope(interface: &str) -> String {
    format!("ethernet:{interface}")
}

fn policy_payload(target: EthernetBackend) -> Result<String> {
    serde_json::to_string(&serde_json::json!({"provider": target.as_str()}))
        .map_err(|_| ApiError::Failed)
}

impl StateManager {
    pub async fn ethernet_policy(&self, interface: &str) -> Result<EthernetBackend> {
        if !valid_interface_name(interface) {
            return Err(ApiError::InvalidArg);
        }
        let conn = self.conn.lock().await;
        let backend: Option<String> = conn
            .query_row(
                "SELECT backend FROM ethernet_policies WHERE interface = ?",
                params![interface],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        match backend.as_deref() {
            Some(value) => EthernetBackend::parse(value).ok_or(ApiError::Failed),
            None => Err(ApiError::NotFound),
        }
    }

    pub async fn ethernet_policies(&self) -> Result<Vec<ConfiguredInterface>> {
        let conn = self.conn.lock().await;
        let mut stmt = conn
            .prepare("SELECT interface, backend FROM ethernet_policies ORDER BY interface")
            .map_err(|_| ApiError::Failed)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| ApiError::Failed)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| ApiError::Failed)?;
        rows.into_iter()
            .map(|(interface, backend)| {
                let backend = EthernetBackend::parse(&backend).ok_or(ApiError::Failed)?;
                if !valid_interface_name(&interface) {
                    return Err(ApiError::Failed);
                }
                Ok(ConfiguredInterface {
                    interface,
                    provider_id: backend.as_str().to_owned(),
                    backend,
                })
            })
            .collect()
    }

    pub async fn set_ethernet_policy(
        &self,
        interface: &str,
        target: EthernetBackend,
        id: &OperationId,
        config: &crate::ethernet::NetworkProviderConfig,
    ) -> Result<bool> {
        self.set_ethernet_policy_checked(interface, target, id, config, true)
            .await
            .map_err(|failure| match failure {
                PolicySetError::Conflict(_) => ApiError::Conflict,
                PolicySetError::Api(error) => error,
            })
    }

    pub async fn set_ethernet_policy_checked(
        &self,
        interface: &str,
        target: EthernetBackend,
        id: &OperationId,
        config: &crate::ethernet::NetworkProviderConfig,
        caller_token: bool,
    ) -> PolicySetResult<bool> {
        if !valid_interface_name(interface) {
            return Err(ApiError::InvalidArg.into());
        }
        let payload = policy_payload(target)?;
        let mut conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| ApiError::Failed)?;

        if Self::operation_is_pruned(&tx, id)? {
            return Err(PolicySetError::Conflict(None));
        }
        let existing: Option<(String, String, String, String, String)> = tx
            .query_row(
                "SELECT operation_kind, target_type, target_id, payload, status
                 FROM operations WHERE id = ?",
                params![id.as_str()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        if let Some((kind, target_type, target_id, stored_payload, status)) = existing {
            if kind == "policy"
                && target_type == POLICY_TARGET_TYPE
                && target_id == interface
                && stored_payload == payload
                && status == "completed"
            {
                tx.commit().map_err(|_| ApiError::Failed)?;
                return Ok(false);
            }
            let live = status == "running";
            return Err(PolicySetError::Conflict(
                (caller_token && live).then(|| id.clone()),
            ));
        }

        let desired = match config.desired(interface) {
            Ok(desired) => desired,
            Err(ApiError::InvalidArg) => return Err(PolicySetError::Conflict(None)),
            Err(error) => return Err(PolicySetError::Api(error)),
        };
        if desired != target {
            return Err(PolicySetError::Conflict(None));
        }
        self.require_idle_interface(&tx, interface)?;
        if Self::running_link_operation(&tx, interface)?.is_some() {
            return Err(PolicySetError::Conflict(None));
        }

        let current: Option<String> = tx
            .query_row(
                "SELECT backend FROM ethernet_policies WHERE interface = ?",
                params![interface],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ApiError::Failed)?;
        let changed = current.as_deref() != Some(target.as_str());
        if changed {
            let written = tx
                .execute(
                    "INSERT INTO ethernet_policies (interface, backend, updated_at)
                     VALUES (?, ?, datetime('now'))
                     ON CONFLICT(interface) DO UPDATE SET
                         backend = excluded.backend,
                         updated_at = datetime('now')",
                    params![interface, target.as_str()],
                )
                .map_err(|_| ApiError::Failed)?;
            if written != 1 {
                return Err(ApiError::Failed.into());
            }
        }
        tx.execute(
            "INSERT INTO operations
                 (id, operation_kind, target_type, target_id, payload, status, completed_at)
             VALUES (?, 'policy', ?, ?, ?, 'completed', datetime('now'))",
            params![id.as_str(), POLICY_TARGET_TYPE, interface, payload],
        )
        .map_err(|_| ApiError::Failed)?;
        if changed {
            self.record_event(
                &tx,
                "PolicyChanged",
                &PolicyChange {
                    scope: policy_scope(interface),
                    operation_id: id.clone(),
                },
            )?;
        }
        tx.commit().map_err(|_| ApiError::Failed)?;
        Ok(changed)
    }
}
