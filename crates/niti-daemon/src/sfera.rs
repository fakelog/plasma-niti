use futures::{FutureExt, StreamExt};
use niti_core::CredentialId;
use zbus::{fdo::DBusProxy, names::WellKnownName, Connection, Proxy};

mod verify;

const SERVICE: &str = "ru.medusa.sfera.MachineCertificates1";
const CATALOG: &str = "/ru/medusa/sfera/MachineCertificates1";
const KEYS: &str = "/ru/medusa/sfera/MachineKeys1";
const INTERFACE: &str = "ru.medusa.sfera.MachineKeys1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    RsaPkcs1Sha256,
    EcdsaSha256,
}

impl Scheme {
    fn name(self) -> &'static str {
        match self {
            Self::RsaPkcs1Sha256 => "rsa-pkcs1-sha256",
            Self::EcdsaSha256 => "ecdsa-sha256",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    Denied,
    NotFound,
    NotBound,
    StorageUnavailable,
    ProviderUnavailable,
    ServiceUnavailable,
    UnsupportedScheme,
    Busy,
    Failed,
    UnknownOutcome,
}

impl Error {
    fn call(error: zbus::Error, fallback: Self) -> Self {
        use zbus::DBusError;
        let name = match &error {
            zbus::Error::MethodError(name, ..) => name.as_str(),
            zbus::Error::FDO(inner) => return Self::named(inner.name().as_str(), fallback),
            _ => return fallback,
        };
        Self::named(name, fallback)
    }

    fn named(name: &str, fallback: Self) -> Self {
        match name {
                "org.freedesktop.DBus.Error.UnknownMethod"
                | "org.freedesktop.DBus.Error.UnknownObject"
                | "org.freedesktop.DBus.Error.UnknownInterface"
                | "org.freedesktop.DBus.Error.ServiceUnknown"
                | "org.freedesktop.DBus.Error.NameHasNoOwner" => Self::ServiceUnavailable,
                "ru.medusa.sfera.Error.InvalidInput" => Self::InvalidInput,
                "ru.medusa.sfera.Error.Denied" | "org.freedesktop.DBus.Error.AccessDenied" => Self::Denied,
                "ru.medusa.sfera.Error.NotFound" => Self::NotFound,
                "ru.medusa.sfera.Error.NotBound" => Self::NotBound,
                "ru.medusa.sfera.Error.StorageUnavailable" => Self::StorageUnavailable,
                "ru.medusa.sfera.Error.ProviderUnavailable" => Self::ProviderUnavailable,
                "ru.medusa.sfera.Error.UnsupportedScheme" => Self::UnsupportedScheme,
                "ru.medusa.sfera.Error.Busy" => Self::Busy,
                "ru.medusa.sfera.Error.Failed" => Self::Failed,
                _ => fallback,
        }
    }
}

impl From<zbus::Error> for Error {
    fn from(error: zbus::Error) -> Self {
        Self::call(error, Self::ServiceUnavailable)
    }
}

struct PinnedOwner {
    name: WellKnownName<'static>,
    owner: zbus::names::OwnedUniqueName,
    changes: zbus::fdo::NameOwnerChangedStream,
}

impl PinnedOwner {
    async fn stable(&mut self, connection: &Connection) -> bool {
        let bus = match DBusProxy::new(connection).await {
            Ok(bus) => bus,
            Err(_) => return false,
        };
        bus.get_name_owner(self.name.clone().into()).await.ok().as_ref() == Some(&self.owner)
            && self.changes.next().now_or_never().is_none()
    }
}

fn valid_der(der: &[u8], id: &str, scheme: Option<Scheme>) -> bool {
    match scheme {
        Some(scheme) => verify::matches(der, id, scheme),
        None => verify::certificate(der, id),
    }
}

async fn get_certificate(
    connection: &Connection,
    id: &str,
    scheme: Option<Scheme>,
) -> Result<(Vec<u8>, PinnedOwner), Error> {
    let bus = DBusProxy::new(connection).await?;
    let name = WellKnownName::try_from(SERVICE).map_err(|_| Error::Failed)?;
    let unavailable = |_| Error::ServiceUnavailable;
    if !bus.name_has_owner(name.clone().into()).await.map_err(unavailable)? {
        bus.start_service_by_name(name.clone(), 0).await.map_err(unavailable)?;
    }
    let changes = bus.receive_name_owner_changed_with_args(&[(0, SERVICE)]).await?;
    let owner = bus.get_name_owner(name.clone().into()).await.map_err(unavailable)?;
    let mut pinned = PinnedOwner { name: name.into_owned(), owner: owner.clone(), changes };
    let reply: Result<Vec<u8>, zbus::Error> = {
        let catalog = Proxy::new(connection, owner.as_str(), CATALOG, SERVICE).await?;
        catalog.call("GetCertificate", &(id,)).await
    };
    if !pinned.stable(connection).await {
        return Err(Error::ServiceUnavailable);
    }
    let der = reply.map_err(|error| Error::call(error, Error::ServiceUnavailable))?;
    if !valid_der(&der, id, scheme) {
        return Err(Error::Failed);
    }
    Ok((der, pinned))
}

/// Read the current open DER certificate through the pinned catalog owner without key use.
pub async fn lookup(connection: &Connection, cert_id: &CredentialId) -> Result<Vec<u8>, Error> {
    let id = cert_id.as_str();
    if !crate::other::is_canonical_credential_id(id) {
        return Err(Error::InvalidInput);
    }
    let (der, _) = get_certificate(connection, id, None).await?;
    Ok(der)
}

/// Use the daemon's existing org.niti.v1 connection, never a new system bus peer.
pub async fn sign(
    connection: &Connection,
    cert_id: &CredentialId,
    scheme: Scheme,
    data: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let id = cert_id.as_str();
    if !crate::other::is_canonical_credential_id(id) || !(1..=16 * 1024 * 1024).contains(&data.len()) {
        return Err(Error::InvalidInput);
    }
    let (der, mut pinned) = get_certificate(connection, id, Some(scheme)).await?;
    let owner = pinned.owner.clone();
    let keys = Proxy::new(connection, owner.as_str(), KEYS, INTERFACE).await?;
    let schemes: Vec<String> = keys.call("GetBinding", &(id,)).await?;
    if !schemes.iter().any(|item| item == scheme.name()) {
        return Err(Error::UnsupportedScheme);
    }
    if schemes.iter().collect::<std::collections::HashSet<_>>().len() != schemes.len() {
        return Err(Error::Failed);
    }
    if !pinned.stable(connection).await {
        return Err(Error::ServiceUnavailable);
    }
    let reply = keys.call::<_, _, Vec<u8>>("Sign", &(id, scheme.name(), data)).await;
    if !pinned.stable(connection).await {
        return Err(Error::UnknownOutcome);
    }
    let signature = reply.map_err(|error| Error::call(error, Error::UnknownOutcome))?;
    if !verify::signature(&der, data, &signature) {
        return Err(Error::Failed);
    }
    Ok((der, signature))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_sign_method_is_not_a_lost_reply() {
        for (error, expected) in [
            (zbus::fdo::Error::UnknownMethod(String::new()), Error::ServiceUnavailable),
            (zbus::fdo::Error::NoReply(String::new()), Error::UnknownOutcome),
        ] {
            assert_eq!(Error::call(zbus::Error::FDO(Box::new(error)), Error::UnknownOutcome), expected);
        }
    }
}
