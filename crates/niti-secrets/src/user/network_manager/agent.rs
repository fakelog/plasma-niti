use super::{activation::Activation, Failure, Profile, Settings, UserChannel, SECURITY};
use crate::user::store::WifiPsk;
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

struct Request {
    profile: Profile,
    channel: UserChannel,
    activation: Activation,
    confirmation: Confirmation,
    finished: oneshot::Sender<Outcome>,
}

enum State {
    Waiting(Box<Request>),
    Reading(oneshot::Sender<()>),
    Finished,
}

impl State {
    fn cancel(&mut self) {
        match std::mem::replace(self, Self::Finished) {
            Self::Waiting(request) => { let _ = request.finished.send(Err(Failure::Cancelled)); }
            Self::Reading(cancel) => { let _ = cancel.send(()); }
            Self::Finished => {}
        }
    }
}

pub struct Agent {
    connection: Connection,
    state: Arc<Mutex<State>>,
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
        let mut profile = Profile::bind(&connection, provider_uid, uuid, ssid).await?;
        let activation = Activation::bind(&connection, &profile, device).await?;
        let owner = profile.owner.clone();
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
        profile.unchanged()?;
        let (finished, result) = oneshot::channel();
        *state.lock().unwrap() = State::Waiting(Box::new(Request {
            profile, channel, activation, confirmation, finished,
        }));
        Ok((Self { connection, state }, result))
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
        let (cancel, cancelled) = oneshot::channel();
        let (store, channel, activation, confirmation, finished) = {
            let mut guard = state.lock().unwrap();
            let State::Waiting(request) = &*guard else { return Err(denied()) };
            request.profile.validate(&connection).map_err(|_| denied())?;
            let sender = header.sender().ok_or_else(denied)?;
            let State::Waiting(request) = std::mem::replace(&mut *guard, State::Finished)
                else { unreachable!() };
            let Request { profile, channel, activation, confirmation, finished } = *request;
            let prepared = WifiPsk::new(&profile.ssid).and_then(|store| {
                profile.authorize(sender, &connection_path, &connection, channel)
                    .map(|channel| (store, channel))
            });
            match prepared {
                Ok((store, channel)) => {
                    *guard = State::Reading(cancel);
                    (store, channel, activation, confirmation, finished)
                }
                Err(failure) => {
                    let _ = finished.send(Err(failure));
                    return Err(denied());
                }
            }
        };
        let (send, reply) = oneshot::channel();
        tokio::spawn(async move {
            let outcome = tokio::select! {
                biased;
                _ = cancelled => Err(Failure::Cancelled),
                result = store.connect_checked(channel, |value| {
                    let text = std::str::from_utf8(value).map_err(|_| Failure::InvalidArg)?;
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
                        let active = confirmation.await.map_err(|_| Failure::ServiceUnavailable)??;
                        activation.verify(active).await.map(Some)
                    })
                }) => result,
            };
            *state.lock().unwrap() = State::Finished;
            let _ = finished.send(outcome);
        });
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
