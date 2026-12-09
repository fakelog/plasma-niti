use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidRequest,
    InvalidArg,
    NotFound,
    Conflict,
    NotInstalled,
    ServiceUnavailable,
    Failed,
}

impl Error {
    pub fn code(self) -> &'static str {
        match self {
            Error::InvalidRequest => "invalid_request",
            Error::InvalidArg => "invalid_arg",
            Error::NotFound => "not_found",
            Error::Conflict => "conflict",
            Error::NotInstalled => "not_installed",
            Error::ServiceUnavailable => "service_unavailable",
            Error::Failed => "failed",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Reply {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Reply {
    pub fn ok(data: Value) -> Self {
        Reply { ok: true, data: Some(data), error: None, detail: None }
    }

    pub fn err(error: Error, detail: &str) -> Self {
        Reply {
            ok: false,
            data: None,
            error: Some(error.code()),
            detail: Some(detail.to_string()),
        }
    }

    pub fn from_error(error: Error) -> Self {
        Reply {
            ok: false,
            data: None,
            error: Some(error.code()),
            detail: Some(default_detail(error).to_string()),
        }
    }
}

fn default_detail(error: Error) -> &'static str {
    match error {
        Error::InvalidRequest => "Некорректный запрос.",
        Error::InvalidArg => "Параметры неполны или недопустимы.",
        Error::NotFound => "Объект не найден.",
        Error::Conflict => "Операция не может быть выполнена в текущем состоянии.",
        Error::NotInstalled => "Требуемый компонент не установлен.",
        Error::ServiceUnavailable => "Служба не запущена.",
        Error::Failed => "Не удалось выполнить операцию.",
    }
}

pub struct Request {
    pub action: String,
    pub payload: Value,
}

pub fn parse_request(raw: &str) -> Result<Request, Error> {
    let value: Value = serde_json::from_str(raw).map_err(|_| Error::InvalidRequest)?;
    let object = value.as_object().ok_or(Error::InvalidRequest)?;
    let action = object
        .get("action")
        .and_then(Value::as_str)
        .ok_or(Error::InvalidRequest)?
        .to_string();
    let payload = object.get("payload").cloned().unwrap_or(Value::Null);
    Ok(Request { action, payload })
}

impl Request {
    pub fn string(&self, key: &str) -> Result<String, Error> {
        self.payload
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or(Error::InvalidArg)
    }

    pub fn optional_string(&self, key: &str) -> Option<String> {
        self.payload.get(key).and_then(Value::as_str).map(str::to_string)
    }

    pub fn optional_bool(&self, key: &str) -> Option<bool> {
        self.payload.get(key).and_then(Value::as_bool)
    }

    pub fn optional_u64(&self, key: &str) -> Option<u64> {
        self.payload.get(key).and_then(Value::as_u64)
    }

    pub fn string_list(&self, key: &str) -> Vec<String> {
        self.payload
            .get(key)
            .and_then(Value::as_array)
            .map(|items| {
                items.iter().filter_map(Value::as_str).map(str::to_string).collect()
            })
            .unwrap_or_default()
    }
}
