#!/usr/bin/env python3
"""Fixture material for the Sfera e2e suite.

Every artifact is generated at run time into the suite's own temp directory:
nothing is committed, and no private key of the project or the user is touched.
The PKCS#12 containers are created independently with the openssl CLI.

Every process this suite starts - the runner itself, the openssl CLI calls, the
bus, both doubles and the broker - gets an environment built here: HOME, the XDG
user and system paths, TMPDIR and OPENSSL_CONF all point into a private
directory, so neither the caller's environment nor a host configuration file is
read.

The suite needs the `openssl` CLI, `dbus-daemon`, Python `dbus`/`gi`, and the
OpenSSL `libcrypto` the Secret Service double reaches through ctypes; the latter
is also needed when a prebuilt broker is reused with `--no-build`.
"""

import importlib
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone

RSA_PASSWORD = "correct-horse-battery"
EC_PASSWORD = "staple-ec-password"
SUBJECT_RSA = "/CN=Sfera E2E RSA Identity"
SUBJECT_EC = "/CN=Sfera E2E EC Identity"

HERE = os.path.dirname(os.path.abspath(__file__))

# Every module the driver and both doubles import unconditionally at load time,
# with the distribution that provides it. The doubles are imported in a child,
# so their libcrypto lookup is exercised as well.
PYTHON_MODULES = [
    ("dbus", "dbus-python"),
    ("gi", "python-gobject"),
    ("gi.repository.Gio", "python-gobject"),
    ("gi.repository.GLib", "python-gobject"),
]
DOUBLE_MODULES = ("secret_service_double", "polkit_authority_double")

PRIVATE_CONFIG_NAME = "openssl-private.cnf"
PRIVATE_CONFIG_TEXT = """# Private OpenSSL configuration of the Sfera e2e suite: it names no engine,
# provider or directory outside this tree.
[req]
distinguished_name = req_distinguished_name
prompt = no
[req_distinguished_name]
"""


class MissingDependency(Exception):
    """A module or shared library the suite needs is missing."""


def private_openssl_config(directory):
    """Path of a private openssl.cnf inside `directory`, written on first use.

    Handing it to a child as OPENSSL_CONF is what keeps libcrypto - the broker,
    the doubles and the CLI calls below - from reading the host configuration.
    """
    path = os.path.join(directory, PRIVATE_CONFIG_NAME)
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(PRIVATE_CONFIG_TEXT)
    return path


def private_environment(directory):
    """A controlled environment whose every path lies inside `directory`.

    XDG_CONFIG_DIRS and XDG_DATA_DIRS replace the system search paths
    (/etc/xdg, /usr/local/share:/usr/share) with private directories, so a
    child cannot import a host-wide service, provider or trust configuration.
    """
    root = os.path.abspath(directory)
    home = os.path.join(root, "home")
    tmp = os.path.join(root, "tmp")
    paths = {
        "XDG_CONFIG_HOME": os.path.join(home, ".config"),
        "XDG_DATA_HOME": os.path.join(home, ".local", "share"),
        "XDG_STATE_HOME": os.path.join(home, ".local", "state"),
        "XDG_CACHE_HOME": os.path.join(home, ".cache"),
        "XDG_CONFIG_DIRS": os.path.join(root, "xdg-config-dirs"),
        "XDG_DATA_DIRS": os.path.join(root, "xdg-data-dirs"),
    }
    for path in (home, tmp, *paths.values()):
        os.makedirs(path, exist_ok=True)
    return {
        "PATH": os.environ.get("PATH", "/usr/bin"),
        "HOME": home,
        "TMPDIR": tmp,
        **paths,
        "OPENSSL_CONF": private_openssl_config(root),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }


def _importable(module):
    try:
        importlib.import_module(module)
        return True
    except ImportError:
        return False


def check_python_modules():
    """Raise when a module the driver or a double imports at load time is absent."""
    missing = sorted({package for module, package in PYTHON_MODULES
                      if not _importable(module)})
    if missing:
        raise MissingDependency("missing Python modules: " + ", ".join(missing))


def check_dependencies(directory, python=sys.executable):
    """Fail with the precise missing piece before any fixture or process starts.

    This is the suite's only dependency check: the runner calls it once, in the
    driver, before the bus, the doubles, the broker or a build are involved.
    """
    check_python_modules()
    env = private_environment(directory)
    for module in DOUBLE_MODULES:
        result = subprocess.run([python, "-B", "-c", f"import {module}"],
                                cwd=HERE, env=env, capture_output=True, text=True,
                                check=False)
        if result.returncode != 0:
            lines = result.stderr.strip().splitlines()
            raise MissingDependency(f"cannot import the {module} module: "
                                    f"{lines[-1] if lines else 'no diagnostics'}")


def _run(directory, args, *, input_text=None):
    result = subprocess.run(args, input=input_text, capture_output=True, text=True,
                            env=private_environment(directory), check=False)
    if result.returncode != 0:
        raise RuntimeError(f"{' '.join(args)} failed: {result.stderr.strip()}")
    return result


def _der(certificate_path):
    """DER of one PEM certificate, as the broker publishes it over List()."""
    out = subprocess.run(["openssl", "x509", "-in", certificate_path, "-outform", "DER"],
                         capture_output=True, check=False,
                         env=private_environment(os.path.dirname(os.path.abspath(certificate_path))))
    if out.returncode != 0:
        raise RuntimeError(out.stderr.decode(errors="replace").strip())
    return out.stdout


def make_keypair(directory, stem, key_type):
    """Create one self-signed identity and export it as PKCS#12."""
    key = os.path.join(directory, f"{stem}.key")
    certificate = os.path.join(directory, f"{stem}.crt")
    container = os.path.join(directory, f"{stem}.p12")
    password = RSA_PASSWORD if key_type == "rsa" else EC_PASSWORD
    subject = SUBJECT_RSA if key_type == "rsa" else SUBJECT_EC
    algorithm = ["-newkey", "rsa:2048"] if key_type == "rsa" else \
                ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]
    _run(directory, ["openssl", "req", "-x509", "-sha256", "-days", "1", "-nodes", *algorithm,
                     "-subj", subject, "-keyout", key, "-out", certificate])
    _export(directory, key, certificate, stem, password, container)
    return {
        "stem": stem,
        "key_type": key_type,
        "password": password,
        "container": container,
        "certificate": certificate,
        "key": key,
        "der": _der(certificate),
    }


def _export(directory, key, certificate, stem, password, output):
    _run(directory, ["openssl", "pkcs12", "-export", "-inkey", key, "-in", certificate,
                     "-name", stem, "-passout", "stdin", "-out", output],
         input_text=password + "\n")


def _utc(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _openssl_ca_time(value):
    return _utc(value).strftime("%y%m%d%H%M%SZ")


def _ca_config(ca_dir):
    return f"""[ca]
default_ca = CA_default

[CA_default]
dir = {ca_dir}
database = $dir/index.txt
new_certs_dir = $dir/newcerts
certificate = $dir/ca.crt
private_key = $dir/ca.key
serial = $dir/serial
crlnumber = $dir/crlnumber
default_md = sha256
default_days = 365
default_crl_days = 30
policy = policy_any
unique_subject = no
copy_extensions = copy

[policy_any]
countryName = optional
stateOrProvinceName = optional
organizationName = optional
organizationalUnitName = optional
commonName = supplied
emailAddress = optional
"""


def ensure_test_ca(directory, issuer_subject=None):
    """Create a private CA used only for fixture certificates in `directory`."""
    ca_dir = os.path.join(directory, "ca")
    os.makedirs(os.path.join(ca_dir, "newcerts"), exist_ok=True)
    key = os.path.join(ca_dir, "ca.key")
    certificate = os.path.join(ca_dir, "ca.crt")
    subject = issuer_subject or "/CN=Sfera Fixture CA/O=Sfera Fixtures"
    if not os.path.exists(key) or not os.path.exists(certificate):
        _run(directory, ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                         "-sha256", "-days", "3650", "-subj", subject,
                         "-keyout", key, "-out", certificate])
    index = os.path.join(ca_dir, "index.txt")
    if not os.path.exists(index):
        with open(index, "w", encoding="utf-8"):
            pass
    for name, value in (("serial", "01\n"), ("crlnumber", "01\n")):
        path = os.path.join(ca_dir, name)
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(value)
    config = os.path.join(ca_dir, "ca.cnf")
    with open(config, "w", encoding="utf-8") as handle:
        handle.write(_ca_config(ca_dir))
    return config


def make_ca_signed_identity(directory, stem, key_type, subject, issuer_subject,
                            not_before, not_after):
    """Create one CA-signed fixture certificate with explicit validity bounds."""
    config = ensure_test_ca(directory, issuer_subject)
    key = os.path.join(directory, f"{stem}.key")
    pending = os.path.join(directory, f"{stem}.csr")
    certificate = os.path.join(directory, f"{stem}.crt")
    algorithm = ["-newkey", "rsa:2048"] if key_type == "rsa" else \
                ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]
    _run(directory, ["openssl", "req", "-new", "-sha256", "-nodes", *algorithm,
                     "-subj", subject, "-keyout", key, "-out", pending])
    _run(directory, ["openssl", "ca", "-batch", "-notext", "-config", config,
                     "-startdate", _openssl_ca_time(not_before),
                     "-enddate", _openssl_ca_time(not_after),
                     "-in", pending, "-out", certificate])
    return {
        "stem": stem,
        "key": key,
        "certificate": certificate,
        "der": _der(certificate),
    }


def make_kcm_fixtures(directory, now=None):
    """Prepare distinct personal, machine and expired identities.

    They share one private test issuer and differ by subject and validity.
    They are generated inside the caller's private workspace and are not
    connected to any system trust store.
    """
    now = _utc(now or datetime.now(timezone.utc))
    issuer = "/CN=Sfera KCM Test CA/O=Sfera Fixtures"
    personal = make_ca_signed_identity(
        directory, "personal", "rsa", "/CN=Sfera Personal Owner/O=Sfera Fixtures",
        issuer, now - timedelta(days=1), now + timedelta(days=30))
    machine = make_ca_signed_identity(
        directory, "machine", "ec", "/CN=Sfera Machine Owner/O=Sfera Fixtures",
        issuer, now - timedelta(days=1), now + timedelta(days=60))
    expired = make_ca_signed_identity(
        directory, "expired", "rsa", "/CN=Sfera Expired Owner/O=Sfera Fixtures",
        issuer, now - timedelta(days=60), now - timedelta(days=1))
    return {"personal": personal, "machine": machine, "expired": expired}


def make_wrong_password_container(identity, directory):
    """A PKCS#12 whose password does not match its MAC."""
    wrong = os.path.join(directory, f"{identity['stem']}-wrong.p12")
    _export(directory, identity["key"], identity["certificate"], identity["stem"],
            "definitely-not-the-password", wrong)
    return wrong


def make_corrupt_container(identity, directory):
    """A file that is not PKCS#12 at all."""
    path = os.path.join(directory, f"{identity['stem']}-corrupt.p12")
    with open(path, "wb") as handle:
        handle.write(b"this is not a PKCS#12 container\n" * 4)
    return path


def make_empty_password_container(identity, directory):
    """A valid PKCS#12 with an empty password."""
    path = os.path.join(directory, f"{identity['stem']}-empty.p12")
    _export(directory, identity["key"], identity["certificate"], identity["stem"], "", path)
    return path


def verify_signature(directory, identity, payload, signature):
    """Verify with openssl against the fixture certificate, independent of the broker."""
    data = os.path.join(directory, "verify-payload.bin")
    sig = os.path.join(directory, "verify-payload.sig")
    public = os.path.join(directory, "verify-public.pem")
    with open(data, "wb") as handle:
        handle.write(payload)
    with open(sig, "wb") as handle:
        handle.write(signature)
    # openssl dgst -verify needs a public key, not a certificate.
    _run(directory, ["openssl", "x509", "-in", identity["certificate"], "-pubkey", "-noout",
                     "-out", public])
    result = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", public, "-signature", sig, data],
        capture_output=True, text=True, check=False, env=private_environment(directory))
    return result.returncode == 0, (result.stdout + result.stderr).strip()


def certificate_subject(certificate_path):
    return _run(os.path.dirname(os.path.abspath(certificate_path)),
                ["openssl", "x509", "-in", certificate_path, "-noout", "-subject"]).stdout.strip()
