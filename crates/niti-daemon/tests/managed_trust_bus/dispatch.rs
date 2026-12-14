use super::*;
use niti_core::{trust_store::TrustReceipt, TrustRequest};
use niti_daemon::other::trust::{dispatch::TrustDispatch, TrustCommand};
use tokio::sync::{mpsc, oneshot};

const PATH: &str = "/org/niti/TrustDispatch1";
const INTERFACE: &str = "org.niti.TrustDispatch1";

struct Launcher {
    dispatch: TrustDispatch,
    launches: mpsc::UnboundedSender<(u32, String, oneshot::Sender<()>)>,
}

#[async_trait::async_trait]
impl TrustExecutor for Launcher {
    async fn ready(&self) -> bool {
        true
    }

    async fn candidates(&self) -> Option<Vec<TrustCandidateRow>> {
        unreachable!()
    }

    async fn apply(&self, command: TrustCommand<'_>) -> Option<TrustReceipt> {
        self.dispatch.run(command, |uid, id| async move {
            let (exit, wait) = oneshot::channel();
            self.launches.send((uid, id, exit)).unwrap();
            wait.await.unwrap();
        }).await
    }

    async fn outcome(&self, _: TrustCommand<'_>) -> niti_core::Result<Option<TrustReceipt>> {
        Ok(None)
    }

    async fn resolve(&self, _: TrustCommand<'_>) -> niti_core::Result<Option<TrustReceipt>> {
        unreachable!()
    }
}

fn denied<T: std::fmt::Debug>(result: zbus::Result<T>) {
    const DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";
    match result.unwrap_err() {
        zbus::Error::MethodError(name, _, _) => assert_eq!(name.as_str(), DENIED),
        zbus::Error::FDO(error) => assert_eq!(zbus::DBusError::name(error.as_ref()).as_str(), DENIED),
        other => panic!("expected AccessDenied, got {other:?}"),
    }
}

type Claim = (String, String, bool);

#[tokio::test]
async fn executor_uid_is_checked_independently_of_the_claimed_initiator() {
    let bus = PrivateBus::start();
    let daemon = connect(&bus.address()).await;
    let client = connect(&bus.address()).await;
    let uid = zbus::fdo::DBusProxy::new(&client).await.unwrap()
        .get_connection_unix_user(client.unique_name().unwrap().to_owned().into()).await.unwrap();
    let dispatch = TrustDispatch::new(uid ^ 1);
    daemon.object_server().at(PATH, dispatch.clone()).await.unwrap();
    let proxy = Proxy::new(&client, daemon.unique_name().unwrap().as_str(), PATH, INTERFACE).await.unwrap();
    let request = TrustRequest::new(uid, ID, true, "add".into()).unwrap();
    let receipt = dispatch.run((&request).into(), |_, id| async {
        denied(proxy.call::<_, _, Claim>("Claim", &(id, uid)).await);
    }).await;
    assert!(receipt.is_none());
}

#[tokio::test]
async fn cancellation_revokes_claim_without_resolving_the_initiators_reservation() {
    let bus = PrivateBus::start();
    let daemon = connect(&bus.address()).await;
    let worker = connect(&bus.address()).await;
    let uid = zbus::fdo::DBusProxy::new(&worker).await.unwrap()
        .get_connection_unix_user(worker.unique_name().unwrap().to_owned().into()).await.unwrap();
    let dispatch = TrustDispatch::new(uid);
    daemon.object_server().at(PATH, dispatch.clone()).await.unwrap();
    let proxy = Proxy::new(&worker, daemon.unique_name().unwrap().as_str(), PATH, INTERFACE).await.unwrap();
    let state = StateManager::new(Some(bus.dir().path().to_str().unwrap().into())).await.unwrap();
    let initiator = uid ^ 1;
    let request = TrustRequest::new(initiator, ID, true, "add".into()).unwrap();
    assert_eq!(state.begin_trust(&request, true).await.unwrap(), niti_core::TrustAdmission::Reserved);
    let (offer, offered) = oneshot::channel();
    let mut run = Box::pin(dispatch.run((&request).into(), |owner, id| {
        offer.send((owner, id)).unwrap();
        std::future::pending()
    }));
    assert!(futures::poll!(&mut run).is_pending());
    let (owner, id) = offered.await.unwrap();
    assert_eq!(owner, initiator);
    denied(proxy.call::<_, _, Claim>("Claim", &(&id, uid)).await);
    let claimed: Claim = proxy.call("Claim", &(&id, initiator)).await.unwrap();
    assert_eq!(claimed, ("add".to_string(), ID.to_string(), true));
    drop(run);
    denied(proxy.call::<_, _, ()>("Complete", &(&id, ("add", ID, true, "Applied"))).await);
    assert_eq!(state.pending_trust().await.unwrap(), Some(request));
    assert!(state.drain_events(0).await.unwrap().is_empty());
}

#[tokio::test]
async fn only_the_claiming_connection_can_confirm_a_reserved_operation() {
    let bus = PrivateBus::start();
    let daemon = connect(&bus.address()).await;
    let client = connect(&bus.address()).await;
    let worker = connect(&bus.address()).await;
    let uid = zbus::fdo::DBusProxy::new(&client).await.unwrap()
        .get_connection_unix_user(client.unique_name().unwrap().to_owned().into()).await.unwrap();
    let dispatch = TrustDispatch::new(uid);
    daemon.object_server().at(PATH, dispatch.clone()).await.unwrap();
    let (launches, mut requests) = mpsc::unbounded_channel();
    let launcher = Arc::new(Launcher { dispatch, launches });
    let (state, _) = install(&daemon, bus.dir(), true, Some(launcher)).await;
    let api = Proxy::new(&client, "org.niti.v1", OBJECT_PATH, "org.niti.v1.Credential").await.unwrap();
    let owner = daemon.unique_name().unwrap().as_str();
    let helper = Proxy::new(&worker, owner, PATH, INTERFACE).await.unwrap();
    let other = Proxy::new(&client, owner, PATH, INTERFACE).await.unwrap();
    let args = (ID, true, "add");
    let submit = api.call::<_, _, Dictionary>("SetTrust", &args);
    let execute = async {
        let (initiator, id, exit) = requests.recv().await.unwrap();
        assert_eq!(initiator, uid);
        assert_ne!(id, "add");
        assert_eq!(state.pending_trust().await.unwrap(), Some(TrustRequest::new(uid, ID, true, "add".into()).unwrap()));
        let receipt = ("add", ID, true, "Applied");
        denied(helper.call::<_, _, ()>("Complete", &(&id, receipt)).await);
        denied(helper.call::<_, _, Claim>("Claim", &("add", uid)).await);
        denied(helper.call::<_, _, Claim>("Claim", &(&id, uid ^ 1)).await);
        let claimed: Claim = helper.call("Claim", &(&id, uid)).await.unwrap();
        assert_eq!(claimed, ("add".to_string(), ID.to_string(), true));
        denied(helper.call::<_, _, Claim>("Claim", &(&id, uid)).await);
        denied(other.call::<_, _, ()>("Complete", &(&id, receipt)).await);
        for wrong in [
            ("other", ID, true, "Applied"),
            ("add", ID, false, "Applied"),
            ("add", ID, true, "Unknown"),
            ("add", "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true, "Applied"),
        ] {
            denied(helper.call::<_, _, ()>("Complete", &(&id, wrong)).await);
        }
        helper.call::<_, _, ()>("Complete", &(&id, receipt)).await.unwrap();
        denied(helper.call::<_, _, ()>("Complete", &(&id, receipt)).await);
        exit.send(()).unwrap();
        id
    };
    let (reply, first) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(submit, execute)
    }).await.unwrap();
    assert_eq!(reply.unwrap()["operation_id"].downcast_ref::<&str>().unwrap(), "add");
    assert!(state.pending_trust().await.unwrap().is_none());
    assert_eq!(state.drain_events(0).await.unwrap().len(), 1);

    let remove = (ID, false, "remove");
    let submit = api.call::<_, _, Dictionary>("SetTrust", &remove);
    let lose = async {
        let (_, id, exit) = requests.recv().await.unwrap();
        assert_ne!(id, first);
        denied(helper.call::<_, _, Claim>("Claim", &(&first, uid)).await);
        let _: Claim = helper.call("Claim", &(&id, uid)).await.unwrap();
        exit.send(()).unwrap();
        id
    };
    let (reply, second) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(submit, lose)
    }).await.unwrap();
    assert!(matches!(reply, Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.niti.error.ServiceUnavailable"));
    denied(helper.call::<_, _, ()>("Complete", &(&second, ("remove", ID, false, "Applied"))).await);
    assert_eq!(state.pending_trust().await.unwrap(), Some(TrustRequest::new(uid, ID, false, "remove".into()).unwrap()));
    assert_eq!(state.drain_events(0).await.unwrap().len(), 1);
}
