use std::{collections::HashMap, future::Future, pin::Pin, sync::Arc};

use niti_core::{ApiError, Result};
use zbus::{message::Header, Connection};
use zbus_polkit::policykit1::{AuthorityProxy, CheckAuthorizationFlags, Subject};

#[derive(Clone)]
pub struct Authorizer {
    inner: Arc<dyn Authorization>,
    sink: Option<Arc<dyn Fn(&str) + Send + Sync>>,
}

impl Authorizer {
    pub async fn system(connection: &Connection) -> Result<Self> {
        let proxy = AuthorityProxy::new(connection)
            .await
            .map_err(|_| ApiError::ServiceUnavailable)?;
        Ok(Self {
            inner: Arc::new(proxy),
            sink: Some(crate::audit::stderr_sink()),
        })
    }

    pub fn mock(authorized: bool) -> Self {
        Self {
            inner: Arc::new(MockAuthorization { authorized }),
            sink: None,
        }
    }

    pub fn with_audit_sink(self, sink: Arc<dyn Fn(&str) + Send + Sync>) -> Self {
        Self {
            inner: self.inner,
            sink: Some(sink),
        }
    }

    pub async fn authorize(&self, header: &Header<'_>, action: &str) -> Result<()> {
        self.inner.authorize(header, action, &HashMap::new()).await.map_err(|_| ApiError::AuthRequired)
    }

    pub(crate) async fn begin(
        &self,
        connection: &zbus::Connection,
        header: &Header<'_>,
        action: &'static str,
        trust: Option<(&str, bool)>,
    ) -> NitiResult<crate::audit::Attempt> {
        let trusted = trust.map(|(_, trusted)| trusted);
        let mut details = HashMap::new();
        let fingerprint;
        if let Some((id, trusted)) = trust.filter(|(id, _)| niti_core::CredentialId::is_valid(id)) {
            fingerprint = id.to_ascii_lowercase();
            details.insert("credential_id", fingerprint.as_str());
            details.insert("trusted", if trusted { "true" } else { "false" });
        }
        self.begin_with_details(connection, header, action, trusted, &details).await
    }

    pub(crate) async fn begin_diagnostics(
        &self,
        connection: &Connection,
        header: &Header<'_>,
        operation_id: &str,
    ) -> NitiResult<crate::audit::Attempt> {
        self.begin_with_details(
            connection,
            header,
            "org.niti.v1.diagnostics.read",
            None,
            &HashMap::from([("operation_id", operation_id)]),
        ).await
    }

    async fn begin_with_details(
        &self,
        connection: &Connection,
        header: &Header<'_>,
        action: &'static str,
        trusted: Option<bool>,
        details: &HashMap<&str, &str>,
    ) -> NitiResult<crate::audit::Attempt> {
        let sender = header.sender().map(|s| s.to_string());
        let uid = Self::verified_uid(connection, header).await;
        let attempt = crate::audit::Attempt::new(sender, uid, action, trusted, self.sink.clone());
        match self.inner.authorize(header, action, details).await {
            Ok(()) => Ok(attempt),
            Err(failure) => {
                let result = if matches!(failure, ApiError::AuthRequired) {
                    "Denied"
                } else {
                    "AuthorizationFailed"
                };
                attempt.record(result);
                Err(error(ApiError::AuthRequired))
            }
        }
    }

    async fn verified_uid(connection: &zbus::Connection, header: &Header<'_>) -> Option<u32> {
        let sender = header.sender()?;
        let proxy = zbus::fdo::DBusProxy::new(connection).await.ok()?;
        proxy.get_connection_unix_user(sender.to_owned().into()).await.ok()
    }
}

pub trait Authorization: Send + Sync + 'static {
    fn authorize<'a>(
        &'a self,
        header: &'a Header<'_>,
        action: &'a str,
        details: &'a HashMap<&str, &str>,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;
}

impl Authorization for AuthorityProxy<'static> {
    fn authorize<'a>(
        &'a self,
        header: &'a Header<'_>,
        action: &'a str,
        details: &'a HashMap<&str, &str>,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let subject =
                Subject::new_for_message_header(header).map_err(|_| ApiError::ServiceUnavailable)?;
            let result = self
                .check_authorization(
                    &subject,
                    action,
                    details,
                    CheckAuthorizationFlags::ALLOW_USER_INTERACTION,
                    "",
                )
                .await
                .map_err(|_| ApiError::ServiceUnavailable)?;
            if result.is_authorized {
                Ok(())
            } else {
                Err(ApiError::AuthRequired)
            }
        })
    }
}

#[derive(Clone)]
pub struct MockAuthorization {
    authorized: bool,
}

impl Authorization for MockAuthorization {
    fn authorize<'a>(
        &'a self,
        _header: &'a Header<'_>,
        _action: &'a str,
        _details: &'a HashMap<&str, &str>,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if self.authorized {
                Ok(())
            } else {
                Err(ApiError::AuthRequired)
            }
        })
    }
}

pub type NitiResult<T> = std::result::Result<T, NitiError>;

#[derive(Debug, Clone, zbus::DBusError)]
#[zbus(prefix = "org.niti.error", impl_display = true)]
pub enum NitiError {
    AuthRequired(String),
    InvalidRequest(String),
    InvalidArg(String),
    NotFound(String),
    Conflict(String),
    NotInstalled(String),
    ServiceUnavailable(String),
    Failed(String),
}

impl From<NitiError> for ApiError {
    fn from(error: NitiError) -> Self {
        match error {
            NitiError::AuthRequired(_) => Self::AuthRequired,
            NitiError::InvalidRequest(_) => Self::InvalidRequest,
            NitiError::InvalidArg(_) => Self::InvalidArg,
            NitiError::NotFound(_) => Self::NotFound,
            NitiError::Conflict(_) => Self::Conflict,
            NitiError::NotInstalled(_) => Self::NotInstalled,
            NitiError::ServiceUnavailable(_) => Self::ServiceUnavailable,
            NitiError::Failed(_) => Self::Failed,
        }
    }
}

pub fn error(error: ApiError) -> NitiError {
    let detail = match error {
        ApiError::AuthRequired => "Операция требует авторизации.",
        ApiError::InvalidRequest => "Некорректный запрос.",
        ApiError::InvalidArg => "Параметр не прошёл проверку контракта.",
        ApiError::NotFound => "Объект не найден.",
        ApiError::Conflict => "",
        ApiError::NotInstalled => "Требуемый компонент не установлен.",
        ApiError::ServiceUnavailable => "Служба недоступна.",
        _ => "Не удалось выполнить операцию.",
    }
    .to_string();
    match error {
        ApiError::AuthRequired => NitiError::AuthRequired(detail),
        ApiError::InvalidRequest => NitiError::InvalidRequest(detail),
        ApiError::InvalidArg => NitiError::InvalidArg(detail),
        ApiError::NotFound => NitiError::NotFound(detail),
        ApiError::Conflict => NitiError::Conflict(detail),
        ApiError::NotInstalled => NitiError::NotInstalled(detail),
        ApiError::ServiceUnavailable => NitiError::ServiceUnavailable(detail),
        _ => NitiError::Failed(detail),
    }
}
