use std::io::Read;
use std::process::ExitCode;

mod cert;
mod errors;
mod paths;
mod profile;
mod swanctl;
mod trust;
mod vpn;

use errors::{Error, Reply};

fn main() -> ExitCode {
    let group = match std::env::args().nth(1) {
        Some(g) => g,
        None => {
            print_reply(Reply::err(Error::InvalidRequest, "Не указана группа операций."));
            return ExitCode::FAILURE;
        }
    };

    let mut raw = String::new();
    if std::io::stdin().read_to_string(&mut raw).is_err() {
        print_reply(Reply::err(Error::InvalidRequest, "Не удалось прочитать тело запроса."));
        return ExitCode::FAILURE;
    }

    let reply = match errors::parse_request(&raw) {
        Ok(request) => dispatch(&group, request),
        Err(err) => Reply::err(err, "Тело запроса не является корректным JSON-объектом."),
    };

    let ok = reply.ok;
    print_reply(reply);
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn dispatch(group: &str, request: errors::Request) -> Reply {
    match group {
        "vpn" => vpn::handle(request),
        "vpn-read" => vpn::handle_read(request),
        "cert" => cert::handle(request),
        "cert-read" => cert::handle_read(request),
        "trust" => trust::handle(request),
        "trust-read" => trust::handle_read(request),
        _ => Reply::err(Error::InvalidRequest, "Неизвестная группа операций."),
    }
}

fn print_reply(reply: Reply) {
    match serde_json::to_string(&reply) {
        Ok(text) => println!("{text}"),
        Err(_) => println!(r#"{{"ok":false,"error":"failed","detail":"Не удалось сформировать ответ."}}"#),
    }
}
