"""Manage only the user-local Plasma Niti overlay, never the system package."""
import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

from overlay_tray import prepare_tray, restore_tray


PLUGIN = "org.kde.plasma.networkmanagement"
APPLET = Path("plasma/plasmoids") / PLUGIN
DESKTOP = Path("applications/kcm_networkmanagement.desktop")
CATALOGS = tuple(Path(f"locale/tr/LC_MESSAGES/plasma_applet_{name}.mo")
                 for name in (PLUGIN, "org.kde.plasma.networkd"))
SHARE = Path(".local/share")
STATE = Path(".local/state/plasma-niti/overlay-v1.json")
TRAY = Path(".config/plasma-org.kde.plasma.desktop-appletsrc")


def checked(root, relative):
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("Invalid overlay path")
    for part in (Path(), *reversed(relative.parents[:-1]), relative):
        path = root / part
        if path.is_symlink():
            raise ValueError(f"Refusing symbolic link: {path}")
        if path.exists():
            info = path.stat()
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError(f"Refusing shared or foreign path: {path}")
    return path


def digest(path):
    if not path.is_file():
        raise ValueError(f"Not a regular file: {path}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(source, home, translations):
    package = checked(source, Path("package"))
    metadata = checked(package, Path("metadata.json"))
    if json.loads(metadata.read_bytes())["KPlugin"]["Id"] != PLUGIN:
        raise ValueError("Unexpected applet ID")
    sources = {APPLET / "metadata.json": metadata, DESKTOP: checked(source, Path("kcm") / DESKTOP.name)}
    for path in checked(package, Path("contents")).rglob("*"):
        relative = path.relative_to(package)
        if path.is_symlink():
            raise ValueError(f"Refusing symbolic link: {path}")
        if path.is_dir() or "__pycache__" in relative.parts or relative.parts[1] == "locale":
            continue
        sources[APPLET / relative] = path
    if translations:
        for catalog in CATALOGS:
            path = checked(package, Path("contents") / catalog)
            sources[APPLET / "contents" / catalog] = sources[catalog] = path

    for relative in (STATE, SHARE / APPLET, *(SHARE / name for name in sources)):
        target = checked(home, relative)
        if target.exists():
            raise FileExistsError(f"Refusing to overwrite {target}; remove the previous overlay first")
    tray = checked(home, TRAY)
    original = tray.read_bytes().decode() if tray.exists() else None
    updated, changes = prepare_tray(original, PLUGIN) if original is not None else (None, [])
    files = {str(name): digest(path) for name, path in sources.items()}
    return sources, {"version": 1, "files": files, "tray": changes}, (original, updated)


def update_tray(path, original, text):
    if original == text:
        return
    if path.stat().st_nlink != 1:
        raise ValueError("Refusing a hard-linked tray configuration")
    temporary = path.with_name(path.name + ".niti-new")
    with temporary.open("xb") as stream:
        os.fchmod(stream.fileno(), path.stat().st_mode & 0o777)
        stream.write(text.encode())
    if path.read_bytes() != original.encode():
        temporary.unlink()
        raise ValueError("Tray configuration changed during the operation")
    temporary.replace(path)


def publish(path, content, mode):
    # Link only a complete file and never replace a concurrent creator.
    with tempfile.NamedTemporaryFile(dir=path.parent) as stream:
        stream.write(content)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.link(stream.name, path)


def install(source, home, translations):
    sources, receipt, tray_edit = prepare(source, home, translations)
    state = home / STATE
    state.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    published = {}
    applet = checked(home, SHARE / APPLET)
    applet.mkdir(parents=True)
    try:
        for relative, source_file in sources.items():
            target = checked(home, SHARE / relative)
            target.parent.mkdir(parents=True, exist_ok=True)
            content = source_file.read_bytes()
            expected = receipt["files"][str(relative)]
            if hashlib.sha256(content).hexdigest() != expected:
                raise ValueError("Overlay source changed during installation")
            publish(target, content, 0o755 if relative == APPLET / "contents/scripts/backend.py" else 0o644)
            published[str(relative)] = expected
        publish(state, json.dumps(receipt).encode(), 0o600)
    except (OSError, ValueError):
        if published:
            remove_files(home, published)
        elif not any(applet.iterdir()):
            applet.rmdir()
        raise
    update_tray(checked(home, TRAY), *tray_edit)


def remove(home):
    state = checked(home, STATE)
    if state.stat().st_mode & 0o077 or not state.is_file():
        raise ValueError("Expected a private overlay receipt")
    receipt = json.loads(state.read_bytes())
    if not isinstance(receipt, dict) or receipt.get("version") != 1:
        raise ValueError("Invalid overlay receipt")
    files = receipt.get("files")
    if not isinstance(files, dict) or str(APPLET / "metadata.json") not in files:
        raise ValueError("Missing overlay inventory")
    remove_files(home, files, receipt["tray"])
    state.unlink()


def remove_files(home, files, changes=None):
    targets = []
    directories = set()
    for name, expected in files.items():
        relative = Path(name)
        if relative not in (DESKTOP, *CATALOGS, APPLET / "metadata.json") and \
                APPLET / "contents" not in relative.parents:
            raise ValueError("Unexpected overlay destination")
        target = checked(home, SHARE / relative)
        if target.exists():
            if digest(target) != expected:
                raise ValueError(f"Refusing to remove modified file: {target}")
            targets.append((relative, expected))
        directories.update(parent for parent in target.parents if parent.is_relative_to(home / SHARE / APPLET))

    tray = checked(home, TRAY)
    if tray.exists() and changes:
        original = tray.read_bytes().decode()
        update_tray(tray, original, restore_tray(original, PLUGIN, changes))
    for relative, expected in targets:
        target = checked(home, SHARE / relative)
        if digest(target) != expected:
            raise ValueError(f"File changed during removal: {target}")
        target.unlink()
    for directory in sorted(directories, key=lambda path: len(path.parts), reverse=True):
        if directory.is_dir() and not any(directory.iterdir()):
            directory.rmdir()


if __name__ == "__main__":
    try:
        home = Path.home()
        if os.geteuid() == 0 or not home.is_absolute() or home == Path("/"):
            raise ValueError("A non-root user and an absolute home directory are required")
        os.umask(0o077)
        if sys.argv[1:] == ["install"]:
            install(Path(__file__).resolve().parent, home, shutil.which("msgfmt") is not None)
        elif sys.argv[1:] == ["remove"]:
            remove(home)
        else:
            raise ValueError("Expected install or remove")
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"Plasma Niti overlay: {error}")
