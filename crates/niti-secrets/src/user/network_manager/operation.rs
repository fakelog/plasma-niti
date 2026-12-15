use super::{Agent, Failure, UserChannel};
use crate::{operation::Operation, user::{Broker, Registration}, Authorization};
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

    pub(in crate::user) fn deadline(&self) -> tokio::time::Instant {
        self.registration.deadline
    }

    pub(in crate::user) fn revoked(&self) -> impl Future<Output = ()> + 'static {
        let mut authorization = self.authorization.clone();
        async move { let _ = authorization.changed().await; }
    }

    pub(in crate::user) async fn run_bound(
        mut self,
        dedicated: Connection,
        mut identity: Operation,
    ) -> Result<(), Failure> {
        let channel = tokio::select! {
            biased;
            _ = identity.invalidated() => return Err(Failure::AuthRequired),
            channel = self.wait_open() => channel?,
        };
        self.activate(dedicated, channel, |_, _, _| identity.verify()).await
    }

    async fn wait_open(&mut self) -> Result<UserChannel, Failure> {
        tokio::select! {
            biased;
            _ = self.authorization.changed() => Err(Failure::AuthRequired),
            _ = tokio::time::sleep_until(self.registration.deadline) => Err(Failure::ServiceUnavailable),
            channel = &mut self.channel => channel.map_err(|_| Failure::AuthRequired),
        }
    }

    /// The trusted policy must hold exclusive ownership until the operation ends.
    pub async fn run<F>(
        mut self,
        dedicated: Connection,
        authorize: impl FnOnce(OwnedUniqueName, OwnedObjectPath, OwnedObjectPath) -> F,
    ) -> Result<(), Failure>
    where
        F: Future<Output = Result<(), Failure>>,
    {
        let channel = self.wait_open().await?;
        self.activate(dedicated, channel, authorize).await
    }

    async fn activate<F>(
        mut self,
        dedicated: Connection,
        channel: UserChannel,
        authorize: impl FnOnce(OwnedUniqueName, OwnedObjectPath, OwnedObjectPath) -> F,
    ) -> Result<(), Failure>
    where
        F: Future<Output = Result<(), Failure>>,
    {
        let (confirm, confirmation) = oneshot::channel();
        let prepare = async {
            Agent::register_checked(dedicated.clone(), self.target.provider_uid, &self.target.uuid,
                &self.target.ssid, self.target.device.clone(), channel, confirmation, authorize).await
        };
        let (agent, mut result) = tokio::select! {
            biased;
            _ = self.authorization.changed() => return Err(Failure::AuthRequired),
            _ = tokio::time::sleep_until(self.registration.deadline) => return Err(Failure::ServiceUnavailable),
            ready = prepare => ready?,
        };
        let activate = async {
            let any_ap = zbus::ObjectPath::try_from("/").unwrap();
            let reply = dedicated.call_method(Some(agent.owner.as_str()),
                "/org/freedesktop/NetworkManager", Some(super::NM), "ActivateConnection",
                &(&agent.path, &self.target.device, any_ap)).await.map_err(|_| Failure::ServiceUnavailable)?;
            reply.body().deserialize::<OwnedObjectPath>().map_err(|_| Failure::ServiceUnavailable)
        };
        let outcome = tokio::select! {
            biased;
            _ = self.authorization.changed() => Err(Failure::AuthRequired),
            _ = tokio::time::sleep_until(self.registration.deadline) => Err(Failure::ServiceUnavailable),
            finished = &mut result => finished.map_err(|_| Failure::ServiceUnavailable)?,
            activation = activate => {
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
