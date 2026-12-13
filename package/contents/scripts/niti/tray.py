"""Pure KConfig transformation shared by the local installer and fixtures."""
import re

GENERAL = re.compile(r"^\[Containments\]\[\d+\](?:\[Applets\]\[\d+\])?\[General\]$")
LISTS = ("shownItems", "extraItems", "knownItems")
SYSTRAY = "org.kde.plasma.systemtray"


def _dedupe_plugin(items, plugin_id):
    """Drop repeated Niti entries only; other duplicates stay as the user left them."""
    if plugin_id not in items:
        return items + [plugin_id]
    seen = False
    result = []
    for item in items:
        if item == plugin_id:
            if seen:
                continue
            seen = True
        result.append(item)
    return result


def _value(line):
    return line.partition("=")[2].strip().strip('"')


def _plugin(lines):
    return next((_value(line) for line in lines if line.strip().startswith("plugin=")), "")


def _tray_targets(lines_by_header):
    """General sections the systray applet owns, per its Plasma 6 configuration."""
    targets = set()
    for header, lines in lines_by_header.items():
        if _plugin(lines) != SYSTRAY:
            continue
        containment = ""
        for other, other_lines in lines_by_header.items():
            if not other.startswith(header + "[Configuration"):
                continue
            containment = next((_value(line) for line in other_lines
                                if line.startswith("SystrayContainmentId=")), "")
            if containment:
                break
        if containment.isdigit():
            targets.add("[Containments][" + containment + "][General]")
        else:
            targets.add(header + "[General]")
    return targets


def configure_tray(text, plugin_id):
    sections = re.split(r"(?m)(?=^\[)", text)
    lines_by_header = {}
    for section in sections:
        lines = section.splitlines()
        if lines:
            lines_by_header.setdefault(lines[0], lines)
    targets = _tray_targets(lines_by_header)
    # A stale containment reference must not enable the legacy list fallback.
    legacy = not targets
    for target in targets.copy():
        parent = target.removesuffix("[General]")
        if _plugin(lines_by_header.get(parent, ())) not in ("", SYSTRAY, "org.kde.plasma.private.systemtray"):
            targets.remove(target)
    for i, section in enumerate(sections):
        lines = section.splitlines()
        if not lines:
            continue
        group = lines[0] + "[General]"
        if group in targets and group not in lines_by_header and "[Applets]" not in lines[0]:
            if not section.endswith("\n"):
                sections[i] += "\n"
            sections.insert(i + 1, group + "\n")
        if not GENERAL.fullmatch(lines[0]):
            continue
        keys = {line.partition("=")[0]: j for j, line in enumerate(lines) if "=" in line}
        # A detected systray owns only its own containment; without one, the older
        # layout is recognised by its two item lists.
        if lines[0] not in targets and (not legacy or not {"knownItems", "extraItems"} <= keys.keys()):
            continue
        for key in LISTS:
            if key not in keys:
                lines.append(key + "=" + plugin_id)
                continue
            j = keys[key]
            items = [item.strip() for item in lines[j].partition("=")[2].split(",") if item.strip()]
            lines[j] = key + "=" + ",".join(_dedupe_plugin(items, plugin_id))
        sections[i] = "\n".join(lines) + "\n"
    return "".join(sections)
