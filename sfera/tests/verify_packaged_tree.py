#!/usr/bin/env python3
"""Verify the Sfera deliverables `make install` writes into a DESTDIR tree.

The check runs against a temporary DESTDIR (CI: `make install DESTDIR=<temp>`)
and the matching build directory; nothing is installed into the system and
no service, bus name or systemd unit is started or activated. Presence, exact
destinations, regular non-symlink files, modes, nonempty binaries, binary
content identity with the build outputs and metadata content identity with
the sfera sources are verified. The temporary tree belongs to the staging
user. Runtime identities and permissions are checked as declarations only:
this neither applies tmpfiles/sysusers nor tests access as another UID.
"""
import os
import shlex
import stat
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

BINARY = "binary"
METADATA = "metadata"
RULES = "49-sfera-niti.rules"
RULES_DEST = "usr/share/polkit-1/rules.d/49-sfera-niti.rules"
NITI_ACCOUNT = "niti"
KEYS_INTERFACE = "ru.medusa.sfera.MachineKeys1"
KEYS_PATH = "/ru/medusa/sfera/MachineKeys1"
ALL_MACHINE_ACTIONS = {f"ru.medusa.sfera.machine.{op}" for op in ("read", "import", "delete", "binding", "sign")}
MACHINE_NONINTERACTIVE = {f"ru.medusa.sfera.machine.{op}" for op in ("binding", "sign")}

# (destination relative to DESTDIR, expected mode, kind, build basename / sfera source)
DELIVERABLES = [
    ("usr/lib/qt6/plugins/plasma/kcms/systemsettings/kcm_sfera.so", 0o755, BINARY, "kcm_sfera.so"),
    ("usr/libexec/sfera-broker", 0o755, BINARY, "sfera-broker"),
    ("usr/libexec/sfera-machine-certificates", 0o755, BINARY, "sfera-machine-certificates"),
    ("usr/share/dbus-1/services/ru.medusa.sfera.Credentials1.service", 0o644, METADATA, "ru.medusa.sfera.Credentials1.service"),
    ("usr/share/polkit-1/actions/ru.medusa.sfera.policy", 0o644, "metadata", "ru.medusa.sfera.policy"),
    ("usr/share/dbus-1/system.d/ru.medusa.sfera.MachineCertificates1.conf", 0o644, "metadata", "ru.medusa.sfera.MachineCertificates1.conf"),
    ("usr/share/dbus-1/system-services/ru.medusa.sfera.MachineCertificates1.service", 0o644, "metadata", "ru.medusa.sfera.MachineCertificates1.service"),
    ("usr/share/polkit-1/actions/ru.medusa.sfera.machine.policy", 0o644, "metadata", "ru.medusa.sfera.machine.policy"),
    ("usr/lib/systemd/system/sfera-machine-certificates.service", 0o644, "metadata", "systemd/sfera-machine-certificates.service"),
    ("usr/lib/sysusers.d/sfera-machine.conf", 0o644, "metadata", "systemd/sfera-sysusers.conf"),
    ("usr/lib/tmpfiles.d/sfera-machine.conf", 0o644, "metadata", "systemd/sfera-tmpfiles.conf"),
    (RULES_DEST, 0o644, METADATA, RULES),
]

ACCOUNT = "sfera-machine"
BUS_NAME = "ru.medusa.sfera.MachineCertificates1"
BUS_PATH = "/ru/medusa/sfera/MachineCertificates1"
UNIT = "sfera-machine-certificates.service"
CREDENTIALS = "/var/lib/niti/credentials"
PARENTS = {"/var/lib/niti", CREDENTIALS, f"{CREDENTIALS}/metadata", f"{CREDENTIALS}/certificates"}
PRIVATE = {f"{CREDENTIALS}/{kind}/sfera" for kind in ("metadata", "certificates")}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def lines(text, comments):
    text = text.replace("\r\n", "\n")
    require("\r" not in text and "\0" not in text, "invalid line separator")
    for raw in text.split("\n"):
        line = raw.strip(" \t")
        if line and not line.startswith(comments):
            require("\\" not in line, "unsupported escape or continuation")
            yield line


def records(text):
    for line in lines(text, "#"):
        yield shlex.split(line)


def sysusers(text):
    entries = list(records(text))
    require(len(entries) == 1 and entries[0][:3] == ["u!", ACCOUNT, "-"]
            and len(entries[0]) in (3, 4), "expected only the locked machine account")


def tmpfiles(text):
    expected = {path: ("0755", "root", "root") for path in PARENTS}
    expected.update({path: ("0700", ACCOUNT, ACCOUNT) for path in PRIVATE})
    for fields in records(text):
        require(len(fields) >= 5 and fields[0] == "d" and fields[5:] in ([], ["-"], ["-", "-"]),
                "expected directory declarations without cleanup or extra operations")
        _, path, mode, user, group = fields[:5]
        require(path in expected, "unexpected or duplicate catalog directory")
        require(mode.isascii() and mode.isdigit() and (mode.zfill(4), user, group) == expected.pop(path),
                f"incorrect mode or ownership for {path}")
    require(not expected, "missing catalog directory declaration")


def sections(text):
    # Accept the package's single-line subset, not INI defaults, interpolation
    # or last-value-wins parsing of repeated systemd capability/path lists.
    result = {}
    section = None
    for line in lines(text, ("#", ";")):
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1]
            require(name not in result, "duplicate section")
            section = result[name] = {}
        else:
            key, sep, value = line.partition("=")
            key = key.strip(" \t")
            require(section is not None and sep and key and key not in section,
                    "invalid or repeated service directive")
            section[key] = value.strip(" \t")
    return result


def machine_service(text):
    unit = sections(text)
    require(set(unit) == {"Unit", "Service"}, "unexpected service sections")
    service = unit["Service"]
    paths = service.pop("ReadWritePaths", "").replace("\t", " ").split(" ")
    paths = [path for path in paths if path]
    require(sorted(paths) == sorted(PRIVATE), "write access must cover only the two private directories")
    expected = {
        "Type": "dbus", "BusName": BUS_NAME, "User": ACCOUNT, "Group": ACCOUNT,
        "ExecStart": "/usr/libexec/sfera-machine-certificates",
        "CapabilityBoundingSet": "", "AmbientCapabilities": "",
        "ProtectSystem": "strict", "ProtectProc": "invisible", "RestrictAddressFamilies": "AF_UNIX",
    }
    for key, value in expected.items():
        require(service.pop(key, None) == value, f"missing or unsafe {key}")
    require(service.pop("UMask", "") in ("077", "0077"), "expected private UMask")
    for key in (
        "NoNewPrivileges", "PrivateTmp", "PrivateDevices", "ProtectHome", "ProtectKernelTunables",
        "ProtectKernelModules", "ProtectKernelLogs", "ProtectControlGroups", "ProtectClock",
        "ProtectHostname", "RestrictNamespaces", "RestrictRealtime", "RestrictSUIDSGID", "LockPersonality",
    ):
        require(service.pop(key, "").lower() in ("1", "yes", "true", "on"), f"missing or unsafe {key}")
    require(set(service) <= {"Restart"}, "unexpected service directive")


def activation(text, machine):
    if machine:
        expected = {"Name": BUS_NAME, "User": ACCOUNT, "Exec": "/bin/false", "SystemdService": UNIT}
    else:
        expected = {"Name": "ru.medusa.sfera.Credentials1", "Exec": "/usr/libexec/sfera-broker"}
    require(sections(text) == {"D-BUS Service": expected}, "unexpected bus activation identity or executable")


def bus_policy(text):
    root = ET.fromstring(text)
    require(root.tag == "busconfig" and not root.attrib and len(root) == 3
            and all(p.tag == "policy" for p in root), "unexpected bus policy scope")
    owner = root.find(f"policy[@user='{ACCOUNT}']")
    default = root.find("policy[@context='default']")
    niti = root.find(f"policy[@user='{NITI_ACCOUNT}']")
    require(owner is not None and default is not None and niti is not None, "missing a required policy block")
    require(owner.attrib == {"user": ACCOUNT} and len(owner) == 1
            and owner[0].tag == "allow" and owner[0].attrib == {"own": BUS_NAME}
            and not len(owner[0]), "only the machine account may own the bus name")
    require(default is not None and default.attrib == {"context": "default"} and len(default)
            and default[0].tag == "deny" and default[0].attrib == {"send_destination": BUS_NAME}
            and not len(default[0]), "expected default deny before method grants")
    allowed = {(BUS_NAME, method) for method in (
        "ListCertificates", "GetCertificate", "ImportCertificate", "DeleteCertificate",
    )}
    allowed.add(("org.freedesktop.DBus.Introspectable", "Introspect"))
    for rule in default[1:]:
        method = (rule.get("send_interface"), rule.get("send_member"))
        require(rule.tag == "allow" and not len(rule) and method in allowed and rule.attrib == {
            "send_destination": BUS_NAME, "send_path": BUS_PATH,
            "send_interface": method[0], "send_member": method[1],
        }, "unexpected or duplicate machine bus grant")
        allowed.remove(method)
    require(not allowed, "missing machine bus method grant")
    require(niti.attrib == {"user": NITI_ACCOUNT} and len(niti) == 2,
            "niti bus policy must contain exactly the two MachineKeys1 grants")
    keys_grants = set()
    for rule in niti:
        require(rule.tag == "allow" and not len(rule) and set(rule.attrib) == {
            "send_destination", "send_path", "send_interface", "send_member",
        }, "niti bus grants must name destination, path, interface and member only")
        require(rule.attrib["send_destination"] == BUS_NAME, "niti grant must target the sfera bus name")
        require(rule.attrib["send_path"] == KEYS_PATH, "niti grant must point at the MachineKeys1 object")
        require(rule.attrib["send_interface"] == KEYS_INTERFACE, "niti grant must name the MachineKeys1 interface")
        require(rule.attrib["send_member"] in ("GetBinding", "Sign"), "unexpected niti method grant")
        keys_grants.add(rule.attrib["send_member"])
    require(keys_grants == {"GetBinding", "Sign"}, "expected exactly the two MachineKeys1 method grants for niti")


def polkit(text, machine):
    root = ET.fromstring(text)
    require(root.tag == "policyconfig" and not root.attrib, "invalid polkit policy")
    if machine:
        actions = set(ALL_MACHINE_ACTIONS)
        noninteractive = MACHINE_NONINTERACTIVE
    else:
        actions = {f"ru.medusa.sfera.{op}" for op in ("import", "sign", "delete")}
        noninteractive = set()
    for action in root:
        if action.tag == "vendor" and not len(action):
            continue
        name = action.get("id")
        require(action.tag == "action" and name in actions and len(action.attrib) == 1,
                "unexpected or duplicate polkit action")
        actions.remove(name)
        for item in action:
            require(item.tag == "defaults" or (item.tag in ("description", "message", "icon_name", "annotate")
                    and not len(item)), f"unexpected policy element for {name}")
        defaults = action.findall("defaults")
        require(len(defaults) == 1 and not defaults[0].attrib, f"expected one defaults block for {name}")
        expected = {"allow_any": "no", "allow_inactive": "no",
                    "allow_active": "no" if name in noninteractive else ("auth_admin" if machine else "auth_self")}
        for rule in defaults[0]:
            require(not rule.attrib and not len(rule) and rule.tag in expected
                    and (rule.text or "").strip() == expected.pop(rule.tag), f"unsafe defaults for {name}")
        require(not expected, f"missing defaults for {name}")
        annotations = action.findall("annotate")
        if machine:
            require(len(annotations) == 1
                    and annotations[0].attrib == {"key": "org.freedesktop.policykit.owner"}
                    and (annotations[0].text or "").strip() == f"unix-user:{ACCOUNT}",
                    f"unexpected polkit owner or grant for {name}")
        else:
            require(not annotations, f"unexpected polkit grant for {name}")
    require(not actions, "missing polkit action")


DECLARATIONS = {
    "systemd/sfera-sysusers.conf": sysusers,
    "systemd/sfera-tmpfiles.conf": tmpfiles,
    f"systemd/{UNIT}": machine_service,
    f"{BUS_NAME}.service": lambda text: activation(text, machine=True),
    "ru.medusa.sfera.Credentials1.service": lambda text: activation(text, machine=False),
    f"{BUS_NAME}.conf": bus_policy,
    "ru.medusa.sfera.machine.policy": lambda text: polkit(text, machine=True),
    "ru.medusa.sfera.policy": lambda text: polkit(text, machine=False),
}


def check(destdir, build_dir, source_root):
    failures = []
    staged = {}
    walk_failures = []
    try:
        root_stat = destdir.lstat()
    except OSError:
        return ["cannot stat staging root"]
    if not stat.S_ISDIR(root_stat.st_mode) or root_stat.st_mode & 0o022:
        return ["expected a real staging directory without group or other write access"]
    staging_owner = (root_stat.st_uid, root_stat.st_gid)

    def onerror(exc):
        walk_failures.append(f"{exc.filename}: {exc.strerror or exc}")

    expected_files = {rel for rel, _, _, _ in DELIVERABLES}
    expected_dirs = set()
    for rel in expected_files:
        parts = rel.split("/")
        for depth in range(1, len(parts)):
            expected_dirs.add("/".join(parts[:depth]))

    for root, dirs, files in os.walk(destdir, onerror=onerror):
        for name in dirs + files:
            entry = Path(root) / name
            try:
                info = os.lstat(entry)
                mode = info.st_mode
            except OSError as exc:
                failures.append(f"{entry.relative_to(destdir)}: cannot stat: {exc.strerror or exc}")
                continue
            rel = str(entry.relative_to(destdir))
            if (info.st_uid, info.st_gid) != staging_owner:
                failures.append(f"{rel}: owner or group differs from staging root")
            if stat.S_ISLNK(mode):
                failures.append(f"{rel}: symlink rejected")
            elif stat.S_ISDIR(mode):
                if rel in expected_dirs:
                    if stat.S_IMODE(mode) != 0o755:
                        failures.append(f"{rel}: expected parent directory mode 0755")
                else:
                    failures.append(f"{rel}: unexpected directory")
            elif stat.S_ISREG(mode):
                staged[rel] = entry
                if info.st_nlink != 1:
                    failures.append(f"{rel}: hard link rejected")
                if mode & (stat.S_ISUID | stat.S_ISGID):
                    failures.append(f"{rel}: setuid/setgid bit set")
            else:
                failures.append(f"{rel}: unexpected file kind")
    failures.extend(walk_failures)

    for rel in sorted(expected_files - set(staged)):
        failures.append(f"{rel}: missing regular file")
    for rel in sorted(set(staged) - expected_files):
        failures.append(f"{rel}: unexpected staged file")

    for rel, expected_mode, kind, reference in DELIVERABLES:
        path = destdir / rel
        if rel not in staged:
            continue
        try:
            mode = stat.S_IMODE(os.lstat(path).st_mode)
        except OSError as exc:
            failures.append(f"{rel}: cannot stat: {exc.strerror or exc}")
            continue
        if mode != expected_mode:
            failures.append(f"{rel}: mode {oct(mode)} expected {oct(expected_mode)}")
        if kind == BINARY:
            try:
                if path.stat().st_size == 0:
                    failures.append(f"{rel}: empty binary rejected")
            except OSError as exc:
                failures.append(f"{rel}: cannot read: {exc.strerror or exc}")
            built = build_dir / reference
            if not built.is_file():
                failures.append(f"{rel}: matching build output {reference} missing in build dir")
            else:
                try:
                    if path.read_bytes() != built.read_bytes():
                        failures.append(f"{rel}: content differs from build dir {reference}")
                except OSError as exc:
                    failures.append(f"{rel}: cannot compare with build dir {reference}: {exc.strerror or exc}")
        else:
            source = source_root / reference
            try:
                data = path.read_bytes()
                if not source.is_file():
                    failures.append(f"{rel}: sfera source {reference} missing")
                elif data != source.read_bytes():
                    failures.append(f"{rel}: content differs from sfera/{reference}")
                if reference in DECLARATIONS:
                    DECLARATIONS[reference](data.decode("utf-8"))
            except OSError as exc:
                failures.append(f"{rel}: cannot read: {exc.strerror or exc}")
            except (UnicodeError, ET.ParseError, LookupError):
                failures.append(f"{rel}: malformed metadata")
            except ValueError as exc:
                failures.append(f"{rel}: {exc}")
    return failures


def main(argv):
    if len(argv) != 3:
        print("usage: verify_packaged_tree.py <destdir> <build_dir>", file=sys.stderr)
        return 2
    destdir = Path(argv[1])
    build_dir = Path(argv[2])
    source_root = Path(__file__).resolve().parent.parent
    if not destdir.is_dir():
        print(f"{destdir}: not a directory", file=sys.stderr)
        return 2
    if not build_dir.is_dir():
        print(f"{build_dir}: not a directory", file=sys.stderr)
        return 2
    failures = check(destdir, build_dir, source_root)
    if failures:
        print("FAIL")
        for failure in failures:
            print(f"  {failure}")
        return 1
    print("PASS: staged Sfera files and declared catalog access policies match; runtime permissions not tested")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))