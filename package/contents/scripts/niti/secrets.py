"""Secret Service (org.freedesktop.secrets) integration.

User-scoped secrets (Wi-Fi passphrases, key passphrases) are stored through
the existing Secret Service — on KDE that is ksecretd. No Niti-owned secret
store is created. System-scoped secrets needed before login (EAP secrets for
Always On VPN) stay in strongSwan's own storage, not here.

Secrets are never passed on a command line, never logged, never echoed.
"""

import os

APP = "plasma-niti"
SCHEMA_NAME = "org.kde.niti.Secret"

_service = None
_schema = None
_available = None


def _load():
    global _service, _schema, _available
    if _available is not None:
        return _available
    try:
        import gi
        gi.require_version("Secret", "1")
        from gi.repository import Secret

        _service = Secret.Service.get_sync(Secret.ServiceFlags.OPEN_SESSION, None)
        if _service is not None:
            _service.load_collections_sync(None)
        _schema = Secret.Schema.new(
            SCHEMA_NAME,
            Secret.SchemaFlags.NONE,
            {
                "application": Secret.SchemaAttributeType.STRING,
                "profile": Secret.SchemaAttributeType.STRING,
                "key": Secret.SchemaAttributeType.STRING,
            },
        )
        _available = _service is not None
    except Exception:
        _available = False
    return _available


def available():
    """True when a Secret Service (ksecretd/gnome-keyring) is reachable."""
    return _load()


def _secret():
    if not _load():
        raise RuntimeError("Secret Service недоступен.")
    from gi.repository import Secret
    return Secret


def _default_collection(Secret):
    """Resolve the default Secret Service collection, ksecretd included."""
    try:
        collection = Secret.Collection.for_alias_sync(
            _service, "default", Secret.CollectionFlags.NONE, None
        )
        if collection is not None:
            return collection
    except Exception:
        pass
    _service.load_collections_sync(None)
    collections = _service.get_collections() or []
    return collections[0] if collections else None


def _attributes(profile, key):
    return {"application": APP, "profile": profile, "key": key}


def get(profile, key):
    """Read a secret. Returns the value or None. Never raises on absence."""
    if not _load():
        return None
    Secret = _secret()
    try:
        items = Secret.Service.search_sync(
            _service,
            _schema,
            _attributes(profile, key),
            Secret.SearchFlags.UNLOCK | Secret.SearchFlags.ALL,
            None,
        )
        for item in items or []:
            if item.get_locked():
                continue
            if not item.load_secret_sync(None):
                continue
            secret_value = item.get_secret()
            if secret_value is not None:
                value = secret_value.get_text()
                if value is not None:
                    return value
    except Exception:
        return None
    return None


def store(profile, key, value, label=None):
    """Store a user secret in Secret Service. Returns True on success."""
    if not _load():
        return False
    Secret = _secret()
    try:
        collection = _default_collection(Secret)
        if collection is None:
            return False
        secret_value = Secret.Value.new(value, len(value), "text/plain")
        Secret.Item.create_sync(
            collection,
            _schema,
            _attributes(profile, key),
            label or f"Plasma Niti: {profile} / {key}",
            secret_value,
            True,  # replace
            None,
        )
        return True
    except Exception:
        return False


def delete(profile, key):
    """Delete a stored user secret. Returns True when something was removed."""
    if not _load():
        return False
    Secret = _secret()
    try:
        items = Secret.Service.search_sync(
            _service,
            _schema,
            _attributes(profile, key),
            Secret.SearchFlags.UNLOCK | Secret.SearchFlags.ALL,
            None,
        )
        removed = False
        for item in items or []:
            if not item.get_locked():
                item.delete_sync(None)
                removed = True
        return removed
    except Exception:
        return False
