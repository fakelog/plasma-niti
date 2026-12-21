use std::sync::Arc;

use niti_core::{AgentClient, ApiError, DaemonApi, EthernetBackend, InterfaceClaim, OperationId};
use zbus::{message::Header, Connection};

use crate::authorization::{error, Authorizer, NitiError};

pub use niti_core::ethernet::{
    builtin_provider_id, builtin_provider_identity, register_builtin_providers,
    AdmissionAuthorization, BuiltinProviders, EthernetDriver, EthernetOwnership, EthernetWriter,
    NetworkObserver, NetworkProviderConfig, Observation, ObservedIdentity, NETWORKD_PROVIDER_ID,
    NETWORKMANAGER_PROVIDER_ID,
};

const RECONFIGURE: &str = "org.niti.v1.connection.reconfigure";
const TRANSFER: &str = "org.niti.v1.connection.transfer-ownership";

fn ethernet_error(cause: ApiError) -> NitiError {
    match cause {
        ApiError::NotInstalled => error(ApiError::ServiceUnavailable),
        other => error(other),
    }
}

#[async_trait::async_trait]
trait Transfer: Send + Sync {
    async fn run(
        &self,
        ownership: &EthernetOwnership,
        interface: &str,
        expected: &niti_core::ethernet::WriteCandidate,
        source: EthernetBackend,
        target: EthernetBackend,
    ) -> Result<(), ApiError>;
}

#[async_trait::async_trait]
impl<D: EthernetDriver, F: Fn() -> D + Send + Sync> Transfer for F {
    async fn run(
        &self,
        ownership: &EthernetOwnership,
        interface: &str,
        expected: &niti_core::ethernet::WriteCandidate,
        source: EthernetBackend,
        target: EthernetBackend,
    ) -> Result<(), ApiError> {
        ownership
            .transfer_checked(
                interface,
                expected,
                source,
                target,
                AdmissionAuthorization::Authorized,
                &OperationId::new().to_string(),
                self(),
            )
            .await?;
        Ok(())
    }
}

struct AgentWriter(Arc<dyn AgentClient>);

#[async_trait::async_trait]
impl Transfer for AgentWriter {
    async fn run(
        &self,
        ownership: &EthernetOwnership,
        interface: &str,
        expected: &niti_core::ethernet::WriteCandidate,
        source: EthernetBackend,
        target: EthernetBackend,
    ) -> Result<(), ApiError> {
        ownership
            .transfer_via_agent(
                interface,
                expected,
                source,
                target,
                AdmissionAuthorization::Authorized,
                self.0.clone(),
            )
            .await?;
        Ok(())
    }
}

impl EthernetWriter for AgentWriter {
    async fn apply(
        &mut self,
        interface: &str,
        owner: &ObservedIdentity,
        operation: &str,
    ) -> Result<(), ApiError> {
        if operation != "reconfigure" {
            return Err(ApiError::NotInstalled);
        }
        self.0.reconfigure_ethernet(interface, owner).await
    }
}

struct EthernetApi {
    transfer: Option<Box<dyn Transfer>>,
    ownership: EthernetOwnership,
    agent: Arc<dyn AgentClient>,
    authorizer: Authorizer,
}

#[zbus::interface(name = "org.niti.v1.Ethernet")]
impl EthernetApi {
    async fn transfer_ownership(
        &self,
        link_name: &str,
        expected_provider: &str,
        target_provider: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), NitiError> {
        let request = match (
            EthernetBackend::parse(expected_provider),
            EthernetBackend::parse(target_provider),
        ) {
            (Some(source), Some(target)) if source != target => Ok((source, target)),
            _ => Err(ApiError::InvalidArg),
        };
        let candidate = match request {
            Ok((source, target)) => {
                self.ownership
                    .transfer_candidate(link_name, source, target)
                    .await
            }
            Err(error) => Err(error),
        };
        let attempt = self
            .authorizer
            .begin(connection, &header, TRANSFER, None)
            .await?;
        let result = async {
            let (source, target) = request?;
            let transfer = self.transfer.as_ref().ok_or(ApiError::ServiceUnavailable)?;
            let expected = candidate?;
            transfer
                .run(&self.ownership, link_name, &expected, source, target)
                .await
        }
        .await
        .map_err(ethernet_error);
        attempt.finish(result, "Transferred")
    }

    async fn reconfigure(
        &self,
        link_name: &str,
        expected_provider: &str,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &Connection,
    ) -> Result<(), NitiError> {
        // Authorization may outlive the original device or service instance.
        let expected = self.ownership.current(link_name).await;
        let attempt = self
            .authorizer
            .begin(connection, &header, RECONFIGURE, None)
            .await?;
        let result = async {
            let backend = EthernetBackend::parse(expected_provider).ok_or(ApiError::InvalidArg)?;
            self.ownership
                .execute(
                    &expected?,
                    backend,
                    "reconfigure",
                    AdmissionAuthorization::Authorized,
                    &OperationId::new().to_string(),
                    AgentWriter(self.agent.clone()),
                )
                .await
        }
        .await
        .map_err(ethernet_error);
        attempt.finish(result, "Accepted")
    }
}

pub async fn register_ethernet(
    connection: &Connection,
    ownership: EthernetOwnership,
    agent: Arc<dyn AgentClient>,
    authorizer: Authorizer,
) -> zbus::Result<()> {
    register(connection, ownership, agent, authorizer, None).await
}

pub async fn register_system_ethernet(
    connection: &Connection,
    ownership: EthernetOwnership,
    agent: Arc<dyn AgentClient>,
    authorizer: Authorizer,
) -> zbus::Result<()> {
    let transfer = AgentWriter(agent.clone());
    register(connection, ownership, agent, authorizer, Some(Box::new(transfer))).await
}

pub async fn register_ethernet_with_driver<D: EthernetDriver>(
    connection: &Connection,
    ownership: EthernetOwnership,
    agent: Arc<dyn AgentClient>,
    authorizer: Authorizer,
    driver: impl Fn() -> D + Send + Sync + 'static,
) -> zbus::Result<()> {
    register(
        connection,
        ownership,
        agent,
        authorizer,
        Some(Box::new(driver)),
    )
    .await
}

async fn register(
    connection: &Connection,
    ownership: EthernetOwnership,
    agent: Arc<dyn AgentClient>,
    authorizer: Authorizer,
    transfer: Option<Box<dyn Transfer>>,
) -> zbus::Result<()> {
    connection
        .object_server()
        .at(
            crate::OBJECT_PATH,
            EthernetApi {
                transfer,
                ownership,
                agent,
                authorizer,
            },
        )
        .await?;
    Ok(())
}

pub struct EthernetAdmission<'a> {
    api: &'a DaemonApi,
}

impl<'a> EthernetAdmission<'a> {
    pub fn new(api: &'a DaemonApi) -> Self {
        Self { api }
    }

    pub async fn admit(
        &self,
        interface: &str,
        provider_id: &str,
        backend: EthernetBackend,
        operation: &str,
        authorization: AdmissionAuthorization,
        token: &str,
    ) -> Result<InterfaceClaim, ApiError> {
        self.api
            .admit_ethernet(
                interface,
                provider_id,
                backend,
                operation,
                authorization,
                token,
            )
            .await
    }

    pub async fn authorize_and_admit(
        &self,
        authorizer: &Authorizer,
        header: &Header<'_>,
        action: &str,
        interface: &str,
        provider_id: &str,
        backend: EthernetBackend,
        operation: &str,
        token: &str,
    ) -> Result<InterfaceClaim, ApiError> {
        if !matches!(
            (operation, action),
            ("connect", "org.niti.v1.connection.connect")
                | ("disconnect", "org.niti.v1.connection.disconnect")
                | ("reconfigure", RECONFIGURE)
        ) {
            return Err(ApiError::AuthRequired);
        }
        authorizer.authorize(header, action).await?;
        self.admit(
            interface,
            provider_id,
            backend,
            operation,
            AdmissionAuthorization::Authorized,
            token,
        )
        .await
    }
}

#[cfg(test)]
#[tokio::test]
async fn startup_reconciles_name_arrival_and_loss_during_owner_lookup() {
    #[path = "../tests/common/private_bus.rs"]
    mod private_bus;
    use niti_core::ethernet::{Owners, NETD, NM};

    let bus = private_bus::PrivateBus::start();
    let conn = zbus::connection::Builder::address(bus.address().as_str())
        .build()
        .await
        .unwrap();
    conn.request_name(NETD).await.unwrap();
    let observer = NetworkObserver::fixture(conn.clone(), bus.dir().path().to_owned());
    let (mut stream, snapshot) = observer.subscribe_signals().await.unwrap();
    assert!(snapshot.nm.is_none() && snapshot.netd.is_some());

    let (release, held) = tokio::sync::oneshot::channel();
    let lookup = Owners::initial(&mut stream, async {
        held.await.unwrap();
        Ok(snapshot)
    });
    tokio::pin!(lookup);
    assert!(futures::poll!(&mut lookup).is_pending());
    conn.release_name(NETD).await.unwrap();
    conn.request_name(NM).await.unwrap();
    // The bus replies on the same connection after both NameOwnerChanged signals.
    assert!(futures::poll!(&mut lookup).is_pending());
    release.send(()).unwrap();
    let owners = lookup.await.unwrap();
    assert!(owners.netd.is_none());
    assert_eq!(
        owners.nm.unwrap().as_str(),
        conn.unique_name().unwrap().as_str()
    );
}
