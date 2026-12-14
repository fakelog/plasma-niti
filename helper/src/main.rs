use std::io::Read;
use std::process::ExitCode;

use niti_helper::{cert, errors, trust, vpn};

use errors::{Error, Reply};

#[cfg(feature = "trust-arch")]
mod trust_dispatch;

fn main() -> ExitCode {
    let group = match std::env::args().nth(1) {
        Some(g) => g,
        None => {
            print_reply(Reply::err(Error::InvalidRequest, "Не указана группа операций."));
            return ExitCode::FAILURE;
        }
    };

    #[cfg(feature = "trust-arch")]
    if group == "--initialize-trust" {
        return match trust_dispatch::initialize() {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => {
                eprintln!("Не удалось создать начальный журнал доверия.");
                ExitCode::FAILURE
            }
        };
    }

    let mut raw = String::new();
    if std::io::stdin().read_to_string(&mut raw).is_err() {
        print_reply(Reply::err(Error::InvalidRequest, "Не удалось прочитать тело запроса."));
        return ExitCode::FAILURE;
    }

    let reply = match errors::parse_request(&raw) {
        #[cfg(feature = "trust-arch")]
        Ok(request) if group == "trust" => {
            if request.action != "trust_dispatch" || std::env::args_os().len() != 2 {
                Reply::from_error(Error::InvalidRequest)
            } else {
                match trust_dispatch::run(&raw) {
                    Ok(()) => Reply::ok(serde_json::json!({})),
                    Err(err) => Reply::from_error(err),
                }
            }
        }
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
        #[cfg(not(feature = "trust-arch"))]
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
