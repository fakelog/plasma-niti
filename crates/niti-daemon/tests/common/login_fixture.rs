use std::sync::{Arc, atomic::{AtomicBool, AtomicU32, Ordering}};
use zbus::{interface, OwnedObjectPath, Connection};

const SESSION: &str = "/org/freedesktop/login1/session/fixture";

type Pause = (tokio::sync::oneshot::Sender<()>, tokio::sync::oneshot::Receiver<()>);

struct Manager(Session);

#[interface(name = "org.freedesktop.login1.Manager")]
impl Manager {
    #[zbus(name = "GetSessionByPID")]
    async fn session(&self, pid: u32) -> zbus::fdo::Result<OwnedObjectPath> {
        if pid != std::process::id() && pid != self.0.worker.load(Ordering::SeqCst) {
            return Err(zbus::fdo::Error::Failed("unknown fixture process".into()));
        }
        let pause = self.0.pause.lock().unwrap().take();
        if let Some((entered, resume)) = pause {
            let _ = entered.send(());
            let _ = resume.await;
        }
        if self.0.other_session.swap(false, Ordering::SeqCst) {
            return Ok("/org/freedesktop/login1/session/other".try_into().unwrap());
        }
        Ok(SESSION.try_into().unwrap())
    }
}

#[derive(Clone)]
pub struct Session {
    uid: u32,
    pub worker: Arc<AtomicU32>,
    pub active: Arc<AtomicBool>,
    pub remote: Arc<AtomicBool>,
    pub other_session: Arc<AtomicBool>,
    pub pause: Arc<std::sync::Mutex<Option<Pause>>>,
}

#[interface(name = "org.freedesktop.login1.Session")]
impl Session {
    #[zbus(property)]
    fn active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    #[zbus(property)]
    fn remote(&self) -> bool {
        self.remote.load(Ordering::SeqCst)
    }

    #[zbus(property)]
    fn user(&self) -> (u32, OwnedObjectPath) {
        (self.uid, "/org/freedesktop/login1/user/fixture".try_into().unwrap())
    }
}

pub async fn serve(connection: &Connection, uid: u32) -> Session {
    let session = Session {
        uid,
        worker: Arc::new(AtomicU32::new(0)),
        active: Arc::new(AtomicBool::new(true)),
        remote: Arc::new(AtomicBool::new(false)),
        other_session: Arc::new(AtomicBool::new(false)),
        pause: Arc::default(),
    };
    connection.object_server().at("/org/freedesktop/login1", Manager(session.clone())).await.unwrap();
    connection.object_server().at(SESSION, session.clone()).await.unwrap();
    connection.request_name("org.freedesktop.login1").await.unwrap();
    session
}
