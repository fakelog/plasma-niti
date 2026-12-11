#!/usr/bin/env python3
"""Fixture material for the Sfera e2e suite.

Every artifact is generated at run time into the suite's own temp directory:
nothing is committed, and no private key of the project or the user is touched.
The PKCS#12 containers are created independently with the openssl CLI.
"""

import os
import subprocess

RSA_PASSWORD = "correct-horse-battery"
EC_PASSWORD = "staple-ec-password"
SUBJECT_RSA = "/CN=Sfera E2E RSA Identity"
SUBJECT_EC = "/CN=Sfera E2E EC Identity"


def _run(args, *, input_text=None):
    result = subprocess.run(args, input=input_text, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"{' '.join(args)} failed: {result.stderr.strip()}")
    return result


def _der(certificate_path):
    """DER of one PEM certificate, as the broker publishes it over List()."""
    out = subprocess.run(["openssl", "x509", "-in", certificate_path, "-outform", "DER"],
                         capture_output=True, check=False)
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
    _run(["openssl", "req", "-x509", "-sha256", "-days", "1", "-nodes", *algorithm,
          "-subj", subject, "-keyout", key, "-out", certificate])
    _export(key, certificate, stem, password, container)
    return {
        "stem": stem,
        "key_type": key_type,
        "password": password,
        "container": container,
        "certificate": certificate,
        "key": key,
        "der": _der(certificate),
    }


def _export(key, certificate, stem, password, output):
    _run(["openssl", "pkcs12", "-export", "-inkey", key, "-in", certificate,
          "-name", stem, "-passout", "stdin", "-out", output], input_text=password + "\n")


def make_wrong_password_container(identity, directory):
    """A PKCS#12 whose password does not match its MAC."""
    wrong = os.path.join(directory, f"{identity['stem']}-wrong.p12")
    _export(identity["key"], identity["certificate"], identity["stem"], "definitely-not-the-password", wrong)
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
    _export(identity["key"], identity["certificate"], identity["stem"], "", path)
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
    _run(["openssl", "x509", "-in", identity["certificate"], "-pubkey", "-noout", "-out", public])
    result = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", public, "-signature", sig, data],
        capture_output=True, text=True, check=False)
    return result.returncode == 0, (result.stdout + result.stderr).strip()


def certificate_subject(certificate_path):
    return _run(["openssl", "x509", "-in", certificate_path, "-noout", "-subject"]).stdout.strip()
