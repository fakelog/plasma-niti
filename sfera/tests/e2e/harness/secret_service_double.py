#!/usr/bin/env python3
"""Simulated Secret Service for the Sfera e2e contract suite.

This is NOT the real provider. It speaks the org.freedesktop.Secret wire
protocol so the production broker's real libsecret-1 client code is exercised
end to end, and it implements the same encrypted session libsecret negotiates,
so private material never crosses the provider bus in cleartext. Storage is an
in-memory dict in this process; the suite reports these cases as "simulated
provider" and keeps them apart from the real-provider lane (README.md).

Session: libsecret always asks for dh-ietf1024-sha256-aes128-cbc-pkcs7. The
double performs RFC 2409 group-2 Diffie-Hellman and derives the AES-128 key the
way libsecret does: HKDF-SHA256 with a 32-byte zero salt, empty info, over the
128-byte big-endian shared secret. The AES-128-CBC step runs in process through
the OpenSSL EVP API of the libcrypto the broker links, so the session key never
reaches another process's argv, environment or output. The test-only mode
"plain-only" offers one unencrypted session but refuses secret transfers.

Everything the harness uses to inspect or perturb the store is on a separate,
test-only interface `org.niti.sfera.test.Store`; production code never
references it.
"""

import ctypes
import hashlib
import hmac
import json
import os
import sys

import dbus
import dbus.mainloop.glib
import dbus.service

_GLIB = ctypes.CDLL("libglib-2.0.so.0")
_GLIB.g_main_loop_new.restype = ctypes.c_void_p
_GLIB.g_main_loop_new.argtypes = [ctypes.c_void_p, ctypes.c_int]
_GLIB.g_main_loop_run.restype = None
_GLIB.g_main_loop_run.argtypes = [ctypes.c_void_p]
_GLIB.g_main_loop_unref.restype = None
_GLIB.g_main_loop_unref.argtypes = [ctypes.c_void_p]

BUS_NAME = "org.freedesktop.secrets"
SERVICE_PATH = "/org/freedesktop/secrets"
COLLECTION_PATH = "/org/freedesktop/secrets/collection/sfera"
# libsecret resolves the "default" alias through the well-known alias path first.
DEFAULT_ALIAS_PATH = "/org/freedesktop/secrets/aliases/default"
CONTROL_PATH = "/org/niti/sfera/test"
CONTROL_IFACE = "org.niti.sfera.test.Store"
NO_PROMPT = "/"

SESSION_IFACE = "org.freedesktop.Secret.Session"
COLLECTION_IFACE = "org.freedesktop.Secret.Collection"
ITEM_IFACE = "org.freedesktop.Secret.Item"
SERVICE_IFACE = "org.freedesktop.Secret.Service"
DH_ALGORITHM = "dh-ietf1024-sha256-aes128-cbc-pkcs7"
PLAIN_ALGORITHM = "plain"

# RFC 2409 group 2 (1024-bit MODP): the group named by dh-ietf1024-*.
DH_PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)
DH_GENERATOR = 2
DH_BYTES = 128


def _hkdf_sha256(ikm, length):
    """HKDF-SHA256, empty salt and info, as libsecret derives the session key."""
    prk = hmac.new(bytes(32), ikm, hashlib.sha256).digest()
    okm = b""
    block = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + b"" + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def _load_libcrypto():
    """Load the libcrypto the broker links, by its soname; no filename probing."""
    for soname in ("libcrypto.so.3", "libcrypto.so.1.1"):
        try:
            return ctypes.CDLL(soname)
        except OSError:
            continue
    raise RuntimeError(
        "libcrypto.so.3/libcrypto.so.1.1 unavailable: the Sfera e2e secret-service "
        "double needs OpenSSL libcrypto for its AES-128-CBC session")


LIBCRYPTO = _load_libcrypto()
LIBCRYPTO.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
LIBCRYPTO.EVP_CIPHER_CTX_new.argtypes = []
LIBCRYPTO.EVP_CIPHER_CTX_free.restype = None
LIBCRYPTO.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
LIBCRYPTO.EVP_aes_128_cbc.restype = ctypes.c_void_p
LIBCRYPTO.EVP_aes_128_cbc.argtypes = []
LIBCRYPTO.EVP_CipherInit_ex.restype = ctypes.c_int
LIBCRYPTO.EVP_CipherInit_ex.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]
LIBCRYPTO.EVP_CIPHER_CTX_set_padding.restype = ctypes.c_int
LIBCRYPTO.EVP_CIPHER_CTX_set_padding.argtypes = [ctypes.c_void_p, ctypes.c_int]
LIBCRYPTO.EVP_CipherUpdate.restype = ctypes.c_int
LIBCRYPTO.EVP_CipherUpdate.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int),
    ctypes.c_char_p, ctypes.c_int]
LIBCRYPTO.EVP_CipherFinal_ex.restype = ctypes.c_int
LIBCRYPTO.EVP_CipherFinal_ex.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]


def _aes_cbc(key, iv, data, decrypt):
    """AES-128-CBC without padding, via EVP_CipherInit_ex/EVP_CipherUpdate.

    EVP_CIPHER_CTX_set_padding(ctx, 0) is the -nopad of the previous invocation;
    the PKCS#7 layer stays in _pad/_unpad.
    """
    key = bytes(key)
    iv = bytes(iv)
    data = bytes(data)
    if len(key) != 16 or len(iv) != 16:
        raise ValueError("AES-128-CBC needs a 16-byte key and a 16-byte IV")
    if len(data) % 16:
        raise ValueError("ciphertext is not a whole number of AES blocks")
    ctx = LIBCRYPTO.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        if LIBCRYPTO.EVP_CipherInit_ex(
                ctx, LIBCRYPTO.EVP_aes_128_cbc(), None, key, iv,
                0 if decrypt else 1) != 1:
            raise RuntimeError("EVP_CipherInit_ex failed")
        if LIBCRYPTO.EVP_CIPHER_CTX_set_padding(ctx, 0) != 1:
            raise RuntimeError("EVP_CIPHER_CTX_set_padding failed")
        out = ctypes.create_string_buffer(len(data) + 16)
        written = ctypes.c_int(0)
        total = 0
        if LIBCRYPTO.EVP_CipherUpdate(ctx, ctypes.addressof(out),
                                      ctypes.byref(written), data, len(data)) != 1:
            raise RuntimeError("EVP_CipherUpdate failed")
        total += written.value
        if LIBCRYPTO.EVP_CipherFinal_ex(ctx, ctypes.addressof(out) + total,
                                        ctypes.byref(written)) != 1:
            raise RuntimeError("EVP_CipherFinal_ex failed")
        total += written.value
        return out.raw[:total]
    finally:
        LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)


def _pad(data):
    pad = 16 - len(data) % 16
    return data + bytes([pad]) * pad


def _unpad(data):
    if not data or len(data) % 16:
        raise ValueError("ciphertext is not a whole number of AES blocks")
    pad = data[-1]
    if not 1 <= pad <= 16 or not data.endswith(bytes([pad]) * pad):
        raise ValueError("invalid PKCS#7 padding")
    return data[:-pad]


class Session:
    """One negotiated Secret Service session."""

    def __init__(self, path, algorithm, peer_public=None):
        self.path = path
        self.algorithm = algorithm
        self.key = None
        if algorithm == DH_ALGORITHM and peer_public is not None:
            private = int.from_bytes(os.urandom(64), "big")
            public = pow(DH_GENERATOR, private, DH_PRIME).to_bytes(DH_BYTES, "big")
            shared = pow(int.from_bytes(peer_public, "big"), private, DH_PRIME)
            self.shared = shared
            self.public = public
            self.key = _hkdf_sha256(shared.to_bytes(DH_BYTES, "big"), 16)

    def encrypt(self, value):
        iv = os.urandom(16)
        return iv, _aes_cbc(self.key, iv, _pad(bytes(value)), decrypt=False)
    def decrypt(self, iv, ciphertext):
        return _unpad(_aes_cbc(self.key, bytes(iv), bytes(ciphertext), decrypt=True))


class Store:
    """In-memory item store, addressable from the control interface."""

    def __init__(self):
        self.items = {}
        self.sessions = {}
        self.next_id = 1
        self.next_session = 1
        self.mode = "ok"
        self.calls = []
        self.plaintext_secrets_seen = []

    def record(self, entry):
        self.calls.append(entry)

    def add(self, label, attributes, secret, content_type):
        path = f"{COLLECTION_PATH}/{self.next_id}"
        self.next_id += 1
        self.items[path] = {
            "label": str(label),
            "attributes": {str(k): str(v) for k, v in attributes.items()},
            "secret": bytes(secret),
            "content_type": str(content_type),
            "created": 1700000000 + self.next_id,
            "modified": 1700000000 + self.next_id,
        }
        return path

    def search(self, attributes):
        wanted = {str(k): str(v) for k, v in attributes.items()}
        return [
            path
            for path, item in self.items.items()
            if all(item["attributes"].get(k) == v for k, v in wanted.items())
        ]

    def dump(self):
        """Public metadata only: never a secret value, not even a digest of it."""
        return {
            "mode": self.mode,
            "count": len(self.items),
            "items": {
                path: {
                    "label": item["label"],
                    "attributes": item["attributes"],
                    "content_type": item["content_type"],
                    "secret_length": len(item["secret"]),
                }
                for path, item in self.items.items()
            },
        }


STORE = Store()
BUS = None
OBJECTS = {}


def unavailable(what):
    STORE.record({"denied": what})
    raise dbus.exceptions.DBusException(
        f"{what} is unavailable in this test run",
        name="org.freedesktop.DBus.Error.UnknownMethod")


def not_supported(what):
    STORE.record({"unsupported": what})
    raise dbus.exceptions.DBusException(
        f"{what} is not supported", name="org.freedesktop.Secret.Error.NotSupported")


def secret_struct(session, iv, payload, content_type):
    return dbus.Struct((
        dbus.ObjectPath(session),
        dbus.Array(iv, signature="y"),
        dbus.Array(payload, signature="y"),
        dbus.String(content_type),
    ), signature="(oayays)")


def open_secret(session_path, iv, payload):
    """Decode a secret the client sent, recording the session it used."""
    session = STORE.sessions[str(session_path)]
    STORE.record({"secret_read_session": session.algorithm})
    if session.key is None:
        # A plain session would put private material on the bus in cleartext.
        STORE.plaintext_secrets_seen.append(True)
        not_supported("plain session for private material")
    return session.decrypt(iv, payload)


class Control(dbus.service.Object):
    @dbus.service.method(CONTROL_IFACE, in_signature="", out_signature="s")
    def Dump(self):
        return json.dumps(STORE.dump(), sort_keys=True)

    @dbus.service.method(CONTROL_IFACE, in_signature="", out_signature="s")
    def Calls(self):
        return json.dumps(STORE.calls)

    @dbus.service.method(CONTROL_IFACE, in_signature="", out_signature="as")
    def PlaintextSecretsSeen(self):
        return STORE.plaintext_secrets_seen

    @dbus.service.method(CONTROL_IFACE, in_signature="", out_signature="as")
    def SessionAlgorithms(self):
        return [session.algorithm for session in STORE.sessions.values()]

    @dbus.service.method(CONTROL_IFACE, in_signature="s", out_signature="")
    def SetMode(self, mode):
        STORE.mode = str(mode)

    @dbus.service.method(CONTROL_IFACE, in_signature="", out_signature="")
    def ClearCalls(self):
        STORE.calls.clear()

    @dbus.service.method(CONTROL_IFACE, in_signature="", out_signature="")
    def ClearSessions(self):
        STORE.record({"clear_sessions": True})
        STORE.calls.clear()
        STORE.sessions.clear()

    @dbus.service.method(CONTROL_IFACE, in_signature="", out_signature="")
    def Clear(self):
        STORE.items.clear()
        STORE.sessions.clear()
        STORE.calls.clear()
        STORE.plaintext_secrets_seen.clear()


def item_properties(properties):
    """Map libsecret's fully qualified property names onto their short names."""
    mapped = {}
    for key, value in properties.items():
        name = str(key)
        prefix = "org.freedesktop.Secret.Item."
        if name.startswith(prefix):
            name = name[len(prefix):]
        mapped[name] = value
    return mapped


class SessionObject(dbus.service.Object):
    @dbus.service.method(SESSION_IFACE, in_signature="", out_signature="")
    def Close(self):
        STORE.record({"close_session": self._object_path})
        STORE.sessions.pop(self._object_path, None)


class Item(dbus.service.Object):
    def __init__(self, bus, path):
        super().__init__(bus, path)
        self.path = path

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="ss", out_signature="v")
    def Get(self, interface, prop):
        values = self.GetAll(interface)
        if prop not in values:
            raise dbus.exceptions.DBusException(
                f"no property {prop}", name="org.freedesktop.DBus.Error.InvalidArgs")
        return values[prop]

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        del interface
        if STORE.mode != "ok":
            unavailable("Item.Properties.GetAll")
        item = STORE.items[self.path]
        return {
            "Attributes": dbus.Dictionary(item["attributes"], signature="ss"),
            "Label": dbus.String(item["label"]),
            "Locked": dbus.Boolean(False),
            "Created": dbus.UInt64(item["created"]),
            "Modified": dbus.UInt64(item["modified"]),
        }

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="ssv", out_signature="")
    def Set(self, interface, prop, value):
        del interface
        if prop == "Label":
            STORE.items[self.path]["label"] = str(value)

    @dbus.service.method(ITEM_IFACE, in_signature="o", out_signature="(oayays)")
    def GetSecret(self, session):
        STORE.record({"get_secret": self.path})
        if STORE.mode != "ok":
            unavailable("Item.GetSecret")
        negotiated = STORE.sessions[str(session)]
        item = STORE.items[self.path]
        if negotiated.key is None:
            STORE.plaintext_secrets_seen.append(True)
            not_supported("plain session for private material")
        iv, payload = negotiated.encrypt(item["secret"])
        return secret_struct(session, iv, payload, item["content_type"])

    @dbus.service.method(ITEM_IFACE, in_signature="(oayays)", out_signature="")
    def SetSecret(self, secret):
        STORE.record({"set_secret": True})
        STORE.items[self.path]["secret"] = open_secret(secret[0], secret[1], secret[2])
        STORE.items[self.path]["content_type"] = str(secret[3])

    @dbus.service.method(ITEM_IFACE, in_signature="", out_signature="o")
    def Delete(self):
        STORE.items.pop(self.path, None)
        STORE.record({"delete": self.path})
        return dbus.ObjectPath(NO_PROMPT)


class Collection(dbus.service.Object):
    def __init__(self, bus, path):
        super().__init__(bus, path)

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="ss", out_signature="v")
    def Get(self, interface, prop):
        values = self.GetAll(interface)
        if prop not in values:
            raise dbus.exceptions.DBusException(
                f"no property {prop}", name="org.freedesktop.DBus.Error.InvalidArgs")
        return values[prop]

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        del interface
        if STORE.mode != "ok":
            unavailable("Collection.Properties.GetAll")
        return {
            "Items": dbus.Array(sorted(STORE.items), signature="o"),
            "Label": dbus.String("Sfera (simulated)"),
            "Locked": dbus.Boolean(False),
            "Created": dbus.UInt64(1700000000),
            "Modified": dbus.UInt64(1700000000),
        }

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="ssv", out_signature="")
    def Set(self, interface, prop, value):
        del interface, prop, value

    @dbus.service.method(COLLECTION_IFACE, in_signature="a{sv}(oayays)b", out_signature="oo")
    def CreateItem(self, properties, secret, replace):
        labels = item_properties(properties)
        STORE.record({"create_item": sorted(labels), "replace": bool(replace)})
        if STORE.mode != "ok":
            unavailable("Collection.CreateItem")
        attributes = labels.get("Attributes", {})
        existing = STORE.search(attributes)
        if existing and not replace:
            # Re-import must keep the existing key, so a duplicate is a conflict.
            raise dbus.exceptions.DBusException(
                "an item with these attributes already exists",
                name="org.freedesktop.Secret.Error.IsLocked")
        value = open_secret(secret[0], secret[1], secret[2])
        if existing:
            STORE.items[existing[0]]["secret"] = value
            return dbus.ObjectPath(existing[0]), dbus.ObjectPath(NO_PROMPT)
        path = STORE.add(labels.get("Label", ""), attributes, value, secret[3])
        publish(Item, path)
        return dbus.ObjectPath(path), dbus.ObjectPath(NO_PROMPT)

    @dbus.service.method(COLLECTION_IFACE, in_signature="a{ss}", out_signature="ao")
    def SearchItems(self, attributes):
        if STORE.mode != "ok":
            unavailable("Collection.SearchItems")
        return dbus.Array(STORE.search(attributes), signature="o")

    @dbus.service.method(COLLECTION_IFACE, in_signature="", out_signature="o")
    def Delete(self):
        STORE.items.clear()
        return dbus.ObjectPath(NO_PROMPT)


class Service(dbus.service.Object):
    def __init__(self, bus, path=SERVICE_PATH):
        super().__init__(bus, path)

    @dbus.service.method(SERVICE_IFACE, in_signature="sv", out_signature="vo")
    def OpenSession(self, algorithm, input_value):
        STORE.record({"open_session": str(algorithm)})
        if STORE.mode == "plain-only":
            if str(algorithm) != PLAIN_ALGORITHM:
                raise dbus.exceptions.DBusException(
                    "encrypted sessions unavailable", name="org.freedesktop.DBus.Error.NotSupported")
            session = Session(f"{SERVICE_PATH}/session/{STORE.next_session}", PLAIN_ALGORITHM)
            STORE.next_session += 1
            STORE.sessions[session.path] = session
            publish(SessionObject, session.path)
            STORE.mode = "ok"
            return dbus.String(""), dbus.ObjectPath(session.path)
        if STORE.mode != "ok":
            unavailable("Service.OpenSession")
        if str(algorithm) == PLAIN_ALGORITHM:
            # Refused: a plain session would carry private material in cleartext.
            self._plain_refused = True
            not_supported("plain session for private material")
        if str(algorithm) != DH_ALGORITHM:
            not_supported(f"session algorithm {algorithm}")
        session = Session(f"{SERVICE_PATH}/session/{STORE.next_session}", DH_ALGORITHM,
                          bytes(bytearray(input_value)))
        STORE.next_session += 1
        STORE.sessions[session.path] = session
        publish(SessionObject, session.path)
        return dbus.ByteArray(session.public), dbus.ObjectPath(session.path)

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="ss", out_signature="v")
    def Get(self, interface, prop):
        values = self.GetAll(interface)
        if prop not in values:
            raise dbus.exceptions.DBusException(
                f"no property {prop}", name="org.freedesktop.DBus.Error.InvalidArgs")
        return values[prop]

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        del interface
        if STORE.mode != "ok":
            unavailable("Service.Properties.GetAll")
        return {"Collections": dbus.Array([COLLECTION_PATH], signature="o")}

    @dbus.service.method(dbus.PROPERTIES_IFACE, in_signature="ssv", out_signature="")
    def Set(self, interface, prop, value):
        del interface, prop, value

    @dbus.service.method(SERVICE_IFACE, in_signature="s", out_signature="o")
    def ReadAlias(self, name):
        STORE.record({"read_alias": str(name)})
        if STORE.mode != "ok":
            unavailable("Service.ReadAlias")
        return dbus.ObjectPath(COLLECTION_PATH if str(name) == "default" else "/")

    @dbus.service.method(SERVICE_IFACE, in_signature="so", out_signature="")
    def SetAlias(self, name, collection):
        STORE.record({"set_alias": [str(name), str(collection)]})

    @dbus.service.method(SERVICE_IFACE, in_signature="a{ss}", out_signature="aoao")
    def SearchItems(self, attributes):
        STORE.record({"search": sorted(str(k) for k in attributes)})
        if STORE.mode != "ok":
            unavailable("Service.SearchItems")
        found = STORE.search(attributes)
        return dbus.Array(found, signature="o"), dbus.Array([], signature="o")

    @dbus.service.method(SERVICE_IFACE, in_signature="ao", out_signature="aoo")
    def Unlock(self, objects):
        if STORE.mode != "ok":
            unavailable("Service.Unlock")
        return dbus.Array(objects, signature="o"), dbus.ObjectPath(NO_PROMPT)

    @dbus.service.method(SERVICE_IFACE, in_signature="ao", out_signature="aoo")
    def Lock(self, objects):
        del objects
        return dbus.Array([], signature="o"), dbus.ObjectPath(NO_PROMPT)

    @dbus.service.method(SERVICE_IFACE, in_signature="aoo", out_signature="a{o(oayays)}")
    def GetSecrets(self, items, session):
        STORE.record({"get_secrets": len(items)})
        if STORE.mode != "ok":
            unavailable("Service.GetSecrets")
        negotiated = STORE.sessions[str(session)]
        result = {}
        for path in items:
            item = STORE.items[str(path)]
            if negotiated.key is None:
                STORE.plaintext_secrets_seen.append(True)
                not_supported("plain session for private material")
            iv, payload = negotiated.encrypt(item["secret"])
            result[dbus.ObjectPath(path)] = secret_struct(
                session, iv, payload, item["content_type"])
        return dbus.Dictionary(result, signature="o(oayays)")

    @dbus.service.method(SERVICE_IFACE, in_signature="a{sv}s", out_signature="oo")
    def CreateCollection(self, properties, alias):
        STORE.record({"create_collection": str(alias)})
        if STORE.mode != "ok":
            unavailable("Service.CreateCollection")
        return dbus.ObjectPath(COLLECTION_PATH), dbus.ObjectPath(NO_PROMPT)


def publish(cls, path):
    obj = cls(BUS, path)
    OBJECTS[path] = obj
    return obj


def main():
    global BUS
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    address = os.environ.get("DBUS_SESSION_BUS_ADDRESS")
    if not address:
        sys.exit("DBUS_SESSION_BUS_ADDRESS is not set")
    BUS = dbus.bus.BusConnection(address)
    OBJECTS["name"] = dbus.service.BusName(BUS_NAME, BUS)
    publish(Service, SERVICE_PATH)
    publish(Collection, COLLECTION_PATH)
    publish(Collection, DEFAULT_ALIAS_PATH)
    publish(Control, CONTROL_PATH)
    print(f"secret-service double owning {BUS_NAME}", flush=True)
    loop = _GLIB.g_main_loop_new(None, 0)
    try:
        _GLIB.g_main_loop_run(loop)
    finally:
        _GLIB.g_main_loop_unref(loop)


if __name__ == "__main__":
    main()
