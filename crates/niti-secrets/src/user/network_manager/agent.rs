use super::{activation::Activation, Binding, Failure, Profile, Settings, UserChannel, SECURITY};
use crate::user::store::{checked_psk, saved_request, Stage, WifiPsk};
use futures::{FutureExt, StreamExt};
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::oneshot;
use zbus::{interface, message::Header, names::OwnedUniqueName, Connection, OwnedObjectPath, Proxy, Str};

const PATH: &str = "/org/freedesktop/NetworkManager/SecretAgent";
const MANAGER: &str = "org.freedesktop.NetworkManager.AgentManager";
const ALLOW_INTERACTION: u32 = 1;
const REQUEST_NEW: u32 = 2;
const USER_REQUESTED: u32 = 4;

type Outcome = Result<(), Failure>;
type Confirmation = oneshot::Receiver<Result<OwnedObjectPath, Failure>>;
type Claim = (oneshot::Sender<Settings>, oneshot::Receiver<()>, Profile);

struct Request {
    profile: Profile,
    claim: oneshot::Sender<Claim>,
}

enum State {
    Waiting(Box<Request>),
    Reading(oneshot::Sender<()>),
    Finished,
}

impl State {
    fn cancel(&mut self) {
        match std::mem::replace(self, Self::Finished) {
            Self::Reading(cancel) => { let _ = cancel.send(()); }
            Self::Waiting(_) | Self::Finished => {}
        }
    }
}

pub struct Agent {
    connection: Connection,
    state: Arc<Mutex<State>>,
    pub(super) owner: OwnedUniqueName,
    pub(super) path: OwnedObjectPath,
}

impl Agent {
    /// Use a dedicated connection. Disconnecting it unregisters the agent in NetworkManager.
    pub async fn register(
        connection: Connection,
        provider_uid: u32,
        uuid: &str,
        ssid: &str,
        device: OwnedObjectPath,
        channel: UserChannel,
        confirmation: Confirmation,
    ) -> Result<(Self, oneshot::Receiver<Outcome>), Failure> {
        let binding = Binding::new(&connection, provider_uid, uuid, ssid, device).await?;
        let (agent, staged) = Self::register_checked(connection, binding, channel, confirmation,
            false, |_, _, _| std::future::ready(Ok(()))).await?;
        let (send, result) = oneshot::channel();
        tokio::spawn(async move {
            let outcome = match staged.await {
                Ok(Ok(mut stage)) => stage.verify().await,
                Ok(Err(failure)) => Err(failure),
                Err(_) => Err(Failure::ServiceUnavailable),
            };
            let _ = send.send(outcome);
        });
        Ok((agent, result))
    }

    pub(super) async fn register_checked<F>(
        connection: Connection,
        binding: Binding,
        mut channel: UserChannel,
        confirmation: Confirmation,
        precommit: bool,
        authorize: impl FnOnce(OwnedUniqueName, OwnedObjectPath, OwnedObjectPath) -> F,
    ) -> Result<(Self, oneshot::Receiver<Result<Stage, Failure>>), Failure>
    where
        F: std::future::Future<Output = Outcome>,
    {
        let Binding { mut profile, activation, initial, mut changes } = binding;
        let owner = profile.owner.clone();
        authorize(owner.clone(), profile.path.clone(), activation.device.clone()).await?;
        let profile_changes = std::mem::replace(&mut profile.changes, Box::pin(futures::stream::empty()));
        channel.changes = Box::pin(futures::stream::select(channel.changes, profile_changes));
        if channel.changes.next().now_or_never().is_some() {
            return Err(Failure::AuthRequired);
        }
        let store = WifiPsk::new(&profile.ssid)?;
        let prepared = if precommit {
            let (buffer, size) = tokio::select! {
                biased;
                _ = changes.next() => return Err(Failure::AuthRequired),
                result = channel.read() => result?,
            };
            let saved = saved_request(&buffer.0[..size]);
            if !saved {
                checked_psk(&buffer.0[..size])?;
            }
            profile.revalidate(&connection).await?;
            channel.pending.check_live()?;
            if changes.next().now_or_never().is_some()
                || channel.changes.next().now_or_never().is_some()
            {
                return Err(Failure::AuthRequired);
            }
            if saved {
                let loaded = store.load_saved(&mut channel, &mut changes).await?;
                profile.revalidate(&connection).await?;
                channel.pending.check_live()?;
                if changes.next().now_or_never().is_some()
                    || channel.changes.next().now_or_never().is_some()
                {
                    return Err(Failure::AuthRequired);
                }
                Some(loaded)
            } else {
                Some((buffer, size))
            }
        } else {
            None
        };
        let state = Arc::new(Mutex::new(State::Finished));
        let service = Service {
            owner: owner.clone(),
            path: profile.path.clone(),
            state: Arc::downgrade(&state),
        };
        if connection.object_server().at(PATH, service).await
            .map_err(|_| Failure::ServiceUnavailable)?.is_some()
        {
            return Err(Failure::ServiceUnavailable);
        }
        let manager = Proxy::new(&connection, owner.as_str(),
            "/org/freedesktop/NetworkManager/AgentManager", MANAGER)
            .await.map_err(|_| Failure::ServiceUnavailable)?;
        manager.call::<_, _, ()>("RegisterWithCapabilities", &("ru.medusa.niti.wifi", 0u32))
            .await.map_err(|_| Failure::ServiceUnavailable)?;
        drop(manager);
        UserChannel::revalidate(
            &channel.connection, &channel.sender, channel.uid, &channel.session,
        ).await?;
        let transition = if precommit {
            activation.transition().await?
        } else {
            futures::stream::pending().boxed()
        };
        let (current, ownership) = activation.ownership(false).await?;
        if current != initial || changes.next().now_or_never().is_some() {
            return Err(Failure::AuthRequired);
        }
        channel.changes = Box::pin(futures::stream::select(channel.changes,
            futures::stream::select(ownership, transition)));
        if channel.changes.next().now_or_never().is_some() {
            return Err(Failure::AuthRequired);
        }
        channel.pending.check_live()?;
        let (finished, result) = oneshot::channel();
        let (claim, claimed) = oneshot::channel();
        let path = profile.path.clone();
        *state.lock().unwrap() = State::Waiting(Box::new(Request { profile, claim }));
        let pending = state.clone();
        tokio::spawn(async move {
            let outcome = Self::serve(&pending, channel, claimed, store, activation, initial, confirmation, prepared).await;
            *pending.lock().unwrap() = State::Finished;
            let _ = finished.send(outcome);
        });
        Ok((Self { connection, state, owner, path }, result))
    }

    async fn serve(
        state: &Mutex<State>,
        mut channel: UserChannel,
        claimed: oneshot::Receiver<Claim>,
        store: WifiPsk,
        activation: Activation,
        initial: super::ownership::Snapshot,
        confirmation: Confirmation,
        prepared: Option<(Box<crate::Buffer>, usize)>,
    ) -> Result<Stage, Failure> {
        let mut confirmation = Some(confirmation);
        let claim = async {
            let admission = async { claimed.await.map_err(|_| Failure::Cancelled) };
            let receipt = async {
                if prepared.is_none() { return Ok(None); }
                let path = confirmation.take().unwrap().await.map_err(|_| Failure::ServiceUnavailable)??;
                let watch = activation.receipt(&path, &initial).await?;
                Ok::<_, Failure>(Some((path, watch)))
            };
            tokio::try_join!(admission, receipt)
        };
        let ((send, mut cancelled, mut profile), receipt) = tokio::select! {
            biased;
            _ = &mut channel.pending.cancelled => return Err(Failure::Cancelled),
            _ = channel.changes.next() => return Err(Failure::AuthRequired),
            _ = channel.pending.authorization.changed() => return Err(Failure::AuthRequired),
            _ = tokio::time::sleep_until(channel.pending.deadline) => return Err(Failure::ServiceUnavailable),
            result = claim => result?,
        };
        let active = if let Some((path, watch)) = receipt {
            channel.changes = futures::stream::select(channel.changes, watch).boxed();
            tokio::select! {
                biased;
                _ = &mut cancelled => return Err(Failure::Cancelled),
                _ = &mut channel.pending.cancelled => return Err(Failure::Cancelled),
                _ = channel.changes.next() => return Err(Failure::AuthRequired),
                _ = channel.pending.authorization.changed() => return Err(Failure::AuthRequired),
                _ = tokio::time::sleep_until(channel.pending.deadline) => return Err(Failure::ServiceUnavailable),
                result = activation.revalidate(&mut profile, &path) => result?,
            };
            Some(path)
        } else {
            None
        };
        tokio::select! {
            biased;
            _ = cancelled => Err(Failure::Cancelled),
            result = store.stage_checked(channel, prepared, |text| {
                let fields = [
                    ("name".to_owned(), Str::from(SECURITY).into()),
                    ("psk".to_owned(), Str::from(text.to_owned()).into()),
                ];
                let guard = state.lock().unwrap();
                if !matches!(*guard, State::Reading(_)) {
                    return Err(Failure::Cancelled);
                }
                send.send(Settings::from([(SECURITY.to_owned(), fields.into())]))
                    .map_err(|_| Failure::Cancelled)?;
                Ok(async move {
                    let active = match active {
                        Some(active) => active,
                        None => confirmation.unwrap().await.map_err(|_| Failure::ServiceUnavailable)??,
                    };
                    activation.verify(active, profile, initial).await.map(Some)
                })
            }) => result,
        }
    }

    pub(super) fn revoke(&self) {
        self.state.lock().unwrap().cancel();
    }

    pub async fn close(self) {
        self.state.lock().unwrap().cancel();
        let _ = self.connection.clone().close().await;
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.state.lock().unwrap().cancel();
    }
}

struct Service {
    owner: OwnedUniqueName,
    path: OwnedObjectPath,
    state: Weak<Mutex<State>>,
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop.NetworkManager.SecretAgent")]
enum Error {
    NoSecrets(String),
    AgentCanceled(String),
}

fn denied() -> Error {
    Error::NoSecrets(String::new())
}

impl Service {
    fn check(&self, header: &Header<'_>, path: &OwnedObjectPath, setting: &str) -> Result<(), Error> {
        if header.sender().map(|name| name.as_str()) != Some(self.owner.as_str())
            || *path != self.path || setting != SECURITY
        {
            return Err(denied());
        }
        Ok(())
    }
}

#[interface(name = "org.freedesktop.NetworkManager.SecretAgent")]
impl Service {
    async fn get_secrets(
        &self,
        connection: Settings,
        connection_path: OwnedObjectPath,
        setting_name: &str,
        _hints: Vec<String>,
        flags: u32,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<Settings, Error> {
        self.check(&header, &connection_path, setting_name)?;
        if flags & ALLOW_INTERACTION == 0 || flags & !(ALLOW_INTERACTION | REQUEST_NEW | USER_REQUESTED) != 0 {
            return Err(denied());
        }
        let state = self.state.upgrade().ok_or_else(denied)?;
        let (send, reply) = oneshot::channel();
        {
            let mut guard = state.lock().unwrap();
            let State::Waiting(request) = &*guard else { return Err(denied()) };
            request.profile.validate(&connection).map_err(|_| denied())?;
            let (cancel, cancelled) = oneshot::channel();
            let State::Waiting(request) = std::mem::replace(&mut *guard, State::Reading(cancel))
                else { unreachable!() };
            request.claim.send((send, cancelled, request.profile)).map_err(|_| denied())?;
        }
        reply.await.map_err(|_| Error::AgentCanceled(String::new()))
    }

    async fn cancel_get_secrets(
        &self,
        connection_path: OwnedObjectPath,
        setting_name: &str,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), Error> {
        self.check(&header, &connection_path, setting_name)?;
        let state = self.state.upgrade().ok_or_else(denied)?;
        state.lock().unwrap().cancel();
        Ok(())
    }

    fn save_secrets(&self, _connection: Settings, _path: OwnedObjectPath) -> Result<(), Error> {
        Err(denied())
    }

    fn delete_secrets(&self, _connection: Settings, _path: OwnedObjectPath) -> Result<(), Error> {
        Err(denied())
    }
}
