use super::{Agent, Failure, UserChannel};
use crate::{user::{Broker, Registration}, Authorization};
use std::future::Future;
use tokio::sync::{oneshot, watch};
use zbus::{names::OwnedUniqueName, Connection, OwnedObjectPath};

pub struct Target {
    pub provider_uid: u32,
    pub uuid: String,
    pub ssid: String,
    pub device: OwnedObjectPath,
}

#[must_use = "dropping the operation revokes its channel"]
pub struct WifiOperation {
    registration: Registration,
    channel: oneshot::Receiver<UserChannel>,
    authorization: watch::Receiver<()>,
    target: Target,
}

impl Broker {
    pub async fn admit_wifi(
        &self,
        id: &str,
        initiator: OwnedUniqueName,
        authorization: &Authorization,
        ttl_ms: u64,
        target: Target,
    ) -> Result<WifiOperation, Failure> {
        let (registration, channel) = self.admit(id, initiator, authorization, ttl_ms).await?;
        Ok(WifiOperation {
            registration, channel, authorization: authorization.0.subscribe(), target,
        })
    }
}

impl WifiOperation {
    pub fn slot(&self) -> u64 {
        self.registration.slot()
    }

    /// The activation callback belongs to the trusted owner of this interface.
    pub async fn run<F>(
        mut self,
        dedicated: Connection,
        activate: impl FnOnce(OwnedUniqueName, OwnedObjectPath, OwnedObjectPath) -> F,
    ) -> Result<(), Failure>
    where
        F: Future<Output = Result<OwnedObjectPath, Failure>>,
    {
        let (confirm, confirmation) = oneshot::channel();
        let prepare = async {
            let channel = self.channel.await.map_err(|_| Failure::AuthRequired)?;
            Agent::register(dedicated, self.target.provider_uid, &self.target.uuid,
                &self.target.ssid, self.target.device.clone(), channel, confirmation).await
        };
        let (agent, mut result) = tokio::select! {
            biased;
            _ = self.authorization.changed() => return Err(Failure::AuthRequired),
            _ = tokio::time::sleep_until(self.registration.deadline) => return Err(Failure::ServiceUnavailable),
            ready = prepare => ready?,
        };
        let outcome = tokio::select! {
            biased;
            finished = &mut result => finished.map_err(|_| Failure::ServiceUnavailable)?,
            activation = activate(agent.owner.clone(), agent.path.clone(), self.target.device) => {
                match activation {
                    Err(failure) => Err(failure),
                    Ok(path) => {
                        let _ = confirm.send(Ok(path));
                        result.await.map_err(|_| Failure::ServiceUnavailable)?
                    }
                }
            }
        };
        agent.close().await;
        outcome
    }
}
