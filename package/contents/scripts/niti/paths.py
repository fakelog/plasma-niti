import os
import re

NITI_SHARE = "/usr/share/niti"
SWANCTL_DIR = "/etc/swanctl"
SWANCTL_CONF_D = os.path.join(SWANCTL_DIR, "conf.d")
SWANCTL_X509 = os.path.join(SWANCTL_DIR, "x509")
SWANCTL_X509CA = os.path.join(SWANCTL_DIR, "x509ca")
SWANCTL_PRIVATE = os.path.join(SWANCTL_DIR, "private")
SWANCTL_PKCS12 = os.path.join(SWANCTL_DIR, "pkcs12")
NITI_STATE_DIR = "/var/lib/niti"
NITI_STATE_FILE = os.path.join(NITI_STATE_DIR, "state.json")
TRUST_ANCHOR_DIR = "/etc/ca-certificates/trust-source/anchors"
PROFILE_PREFIX = "niti-"

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def check_id(value):
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ValueError("invalid identifier")
    return value


def profile_path(profile_id):
    return os.path.join(SWANCTL_CONF_D, PROFILE_PREFIX + check_id(profile_id) + ".conf")


def profile_id_from_path(path):
    name = os.path.basename(path)
    if not name.startswith(PROFILE_PREFIX) or not name.endswith(".conf"):
        return None
    return name[len(PROFILE_PREFIX):-len(".conf")]
