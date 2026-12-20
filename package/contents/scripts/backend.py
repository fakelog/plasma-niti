#!/usr/bin/env python3
"""VPN helper bridge, settings launcher and compatibility CLI for niti-network."""

import json
import os
import shutil
import subprocess
import sys

from niti import paths

NETWORK_BIN = "/usr/lib/niti/niti-network"
NETWORK_COMMANDS = ("network_status", "wifi_scan", "wifi_connect", "wifi_disconnect",
                    "wifi_radio", "link_action", "service_action", "flush_dns")

# ==========================================
# Helper bridge: VPN
# ==========================================

HELPER_BIN = "/usr/lib/niti/niti-helper"
PKEXEC_BIN = "/usr/bin/pkexec"
HELPER_GROUPS = ("vpn", "vpn-read")
HELPER_TIMEOUT = 120
HELPER_STATUS_TIMEOUT = 5

HELPER_DETAILS = {
    "auth_required": {
        "vpn": "Для изменения VPN нужны права администратора.",
    },
    "not_installed": "strongSwan не установлен. Установите пакет strongswan.",
    "service_unavailable": "Служба strongSwan не запущена. Включите её: systemctl enable --now strongswan.service.",
    "invalid_arg": "Параметры неполны: проверьте обязательные поля.",
    "not_found": "Профиль или сертификат не найден. Обновите список.",
    "failed": "Не удалось выполнить операцию.",
}

HELPER_HELPER_MISSING = (
    "Служба niti-helper не установлена. Установите пакет plasma-niti."
)
HELPER_PKEXEC_MISSING = "pkexec недоступен, привилегированные операции невозможны."

HELPER_CODE_MAP = {
    "invalid_request": "failed",
    "invalid_arg": "invalid_arg",
    "not_found": "not_found",
    "conflict": "failed",
    "not_installed": "not_installed",
    "service_unavailable": "service_unavailable",
    "failed": "failed",
}

# The helper cannot appear in the middle of a process, so once it reports
# not_installed further calls are answered from this cache instead of spawning
# pkexec on every status poll.
_helper_state = {"skip": None}


def reset_helper_state():
    _helper_state["skip"] = None


def helper_error(code, group, detail=None):
    text = HELPER_DETAILS.get(code, HELPER_DETAILS["failed"])
    if isinstance(text, dict):
        text = text.get(group, HELPER_DETAILS["failed"])
    return {"ok": False, "error": code, "detail": detail or text}


def run_helper(group, action, payload=None, timeout=HELPER_TIMEOUT):
    """The only path to the privileged helper: one pkexec process per request."""
    if group not in HELPER_GROUPS:
        raise ValueError(f"unknown helper group {group}")

    skip = _helper_state["skip"]
    if skip is not None:
        return helper_error("not_installed", group, skip)

    if not os.access(HELPER_BIN, os.X_OK):
        _helper_state["skip"] = HELPER_HELPER_MISSING
        return helper_error("not_installed", group, HELPER_HELPER_MISSING)
    if not os.access(PKEXEC_BIN, os.X_OK):
        return helper_error("failed", group, HELPER_PKEXEC_MISSING)

    request = {"action": action}
    if payload is not None:
        request["payload"] = payload

    env = {k: v for k, v in os.environ.items() if k != "NITI_SECRET_B64"}
    try:
        res = subprocess.run(
            [PKEXEC_BIN, HELPER_BIN, group],
            input=json.dumps(request),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return helper_error("failed", group, "Helper не ответил вовремя.")
    except OSError:
        _helper_state["skip"] = HELPER_HELPER_MISSING
        return helper_error("not_installed", group, HELPER_HELPER_MISSING)

    if res.returncode in (126, 127):
        return helper_error("auth_required", group)

    out = res.stdout.strip()
    reply = None
    if out:
        try:
            reply = json.loads(out)
        except ValueError:
            reply = None

    if not isinstance(reply, dict):
        return helper_error("failed", group, "Некорректный ответ helper.")

    if reply.get("ok") is True and "error" not in reply and "detail" not in reply:
        data = reply.get("data")
        if res.returncode == 0 and isinstance(data, dict):
            return {"ok": True, "data": data}
        return helper_error("failed", group, "Некорректный ответ helper.")

    error = reply.get("error")
    detail = reply.get("detail")
    if (reply.get("ok") is False and "data" not in reply
            and isinstance(error, str) and error in HELPER_CODE_MAP and isinstance(detail, str)):
        code = HELPER_CODE_MAP[error]
        result = helper_error(code, group, detail)
        if code == "not_installed":
            _helper_state["skip"] = result["detail"]
        return result

    return helper_error("failed", group, "Некорректный ответ helper.")


def valid_profile_id(profile_id):
    try:
        paths.check_id(profile_id)
        return True
    except ValueError:
        return False


def read_stdin_json():
    raw = sys.stdin.read() if not sys.stdin.isatty() else ""
    if not raw.strip():
        return None, "Тело запроса не передано в stdin."
    try:
        body = json.loads(raw)
    except ValueError:
        return None, "Тело запроса не является корректным JSON."
    if not isinstance(body, dict):
        return None, "Тело запроса должно быть JSON-объектом."
    return body, None


def vpn_status():
    res = run_helper("vpn-read", "status", timeout=HELPER_STATUS_TIMEOUT)
    if not res["ok"]:
        return res
    data = res["data"]
    return {
        "service": data.get("service") if isinstance(data.get("service"), dict) else {},
        "profiles": data.get("profiles") or [],
        "sas": data.get("sas") or [],
    }


def strongswan_installed():
    return shutil.which("swanctl") is not None


def vpn_summary(status=None):
    """Documented `status.vpn` value: vpn_status without profiles."""
    if status is None:
        status = vpn_status()
    if status.get("ok") is False:
        return {
            "installed": strongswan_installed(),
            "active": False,
            "established": 0,
            "connected": [],
            "error": status.get("detail", HELPER_DETAILS["failed"]),
        }
    service = status.get("service") or {}
    names = {}
    for profile in status.get("profiles") or []:
        if isinstance(profile, dict) and profile.get("id"):
            names[profile["id"]] = profile.get("name") or profile["id"]
    established = [sa for sa in status.get("sas") or [] if isinstance(sa, dict) and sa.get("state") == "ESTABLISHED"]
    connected = []
    for sa in established:
        sa_id = sa.get("id")
        if sa_id and sa_id not in [c["id"] for c in connected]:
            connected.append({"id": sa_id, "name": names.get(sa_id, sa_id)})
    return {
        "installed": bool(service.get("installed")),
        "active": bool(service.get("active")),
        "established": len(established),
        "connected": connected,
    }


def has_secret_field(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if key.lower() in {"eap_secret", "password", "content_b64", "private_key", "key_pem"}:
                return True
            if has_secret_field(child):
                return True
    elif isinstance(value, list):
        return any(has_secret_field(child) for child in value)
    return False


def vpn_save(profile):
    if "NITI_SECRET_B64" in os.environ or has_secret_field(profile):
        return helper_error("invalid_arg", "vpn", "Секреты не принимаются в профиле VPN.")
    res = run_helper("vpn", "save", profile)
    if not res["ok"]:
        return res
    return {"ok": True, "id": res["data"].get("id")}


def vpn_delete(profile_id):
    if not valid_profile_id(profile_id):
        return helper_error("invalid_arg", "vpn", "Недопустимый идентификатор профиля.")
    res = run_helper("vpn", "delete", {"id": profile_id})
    if not res["ok"]:
        return res
    return {"ok": True, "id": res["data"].get("id", profile_id)}


def vpn_connect(profile_id):
    if not valid_profile_id(profile_id):
        return helper_error("invalid_arg", "vpn", "Недопустимый идентификатор профиля.")
    res = run_helper("vpn", "connect", {"id": profile_id})
    if not res["ok"]:
        return res
    return {"ok": True, "id": res["data"].get("id", profile_id),
            "initiated": bool(res["data"].get("initiated"))}


def vpn_disconnect(profile_id):
    if not valid_profile_id(profile_id):
        return helper_error("invalid_arg", "vpn", "Недопустимый идентификатор профиля.")
    res = run_helper("vpn", "disconnect", {"id": profile_id})
    if not res["ok"]:
        return res
    return {"ok": True, "id": res["data"].get("id", profile_id),
            "terminated": bool(res["data"].get("terminated"))}


def vpn_diagnostics(profile_id):
    if not valid_profile_id(profile_id):
        return helper_error("invalid_arg", "vpn", "Недопустимый идентификатор профиля.")
    res = run_helper("vpn", "diagnostics", {"id": profile_id, "lines": 200})
    if not res["ok"]:
        return res
    return {"entries": res["data"].get("entries") or []}


# ==========================================
# Dispatcher / Main Entry
# ==========================================

def open_settings(kcm_id=None):
    kcm = kcm_id or "kcm_networkmanagement"
    if shutil.which("systemsettings"):
        subprocess.Popen(
            ["systemsettings", kcm],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return {"success": True}
    elif shutil.which("kcmshell6"):
        subprocess.Popen(
            ["kcmshell6", kcm],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return {"success": True}
    return {"success": False, "error": "Settings app not found"}


def combined_status():
    try:
        reply = subprocess.run([NETWORK_BIN, "network_status"], check=True, timeout=120,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL)
        data = json.loads(reply.stdout)
        if isinstance(data, dict):
            if data.get("success") is False:
                return data
            if isinstance(data.get("online"), bool):
                return {**data, "vpn": vpn_summary()}
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return {"success": False, "error": "provider_unavailable"}


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    args = sys.argv[2:]

    def arg(index):
        return (args[index] or None) if index < len(args) else None

    if cmd in ("status", "get_status"):
        print(json.dumps(combined_status()))
    elif cmd in NETWORK_COMMANDS:
        if cmd == "wifi_connect" and ("NITI_SECRET_B64" in os.environ or args[2:] not in ([], ["--stdin"])):
            print(json.dumps({"success": False, "error": "invalid_arg"}))
            return
        try:
            os.execv(NETWORK_BIN, [NETWORK_BIN, cmd, *args])
        except OSError:
            print(json.dumps({"success": False, "error": "provider_unavailable"}))
    elif cmd == "vpn_status":
        print(json.dumps(vpn_status()))
    elif cmd == "vpn_save":
        body, err = read_stdin_json()
        if err:
            print(json.dumps(helper_error("invalid_arg", "vpn", err)))
            return
        print(json.dumps(vpn_save(body)))
    elif cmd in ("vpn_delete", "vpn_connect", "vpn_disconnect", "vpn_diagnostics"):
        profile_id = arg(0)
        if profile_id is None:
            print(json.dumps(helper_error("invalid_arg", "vpn",
                                          "Не указан идентификатор профиля.")))
            return
        handler = {
            "vpn_delete": vpn_delete,
            "vpn_connect": vpn_connect,
            "vpn_disconnect": vpn_disconnect,
            "vpn_diagnostics": vpn_diagnostics,
        }[cmd]
        print(json.dumps(handler(profile_id)))
    elif cmd == "open_settings":
        print(json.dumps(open_settings(arg(0))))
    else:
        print(json.dumps({"error": f"Unknown command {cmd}"}))

if __name__ == "__main__":
    main()
