"""Pure reversible Plasma tray transformation for the local overlay (MED-68).

``prepare_tray`` applies the existing ``configure_tray`` transformation and
records, as a JSON-serializable receipt, *only* the changes made to the tray
item list keys (``shownItems``/``extraItems``/``knownItems``): the previous
line for each touched key (``before``) or ``null`` when the key was missing,
plus the General sections ``configure_tray`` had to create (a missing
``[...][General]`` group or a missing key restores to absence on
``restore_tray``).

``restore_tray`` reverts exactly those recorded changes and nothing else:
user edits to other keys or sections survive untouched, preexisting plugin
membership is kept (no edit is recorded where nothing changed), and any
malformed receipt is rejected without touching the text. No secrets or
unrelated config values are ever recorded.
"""
import re
import sys
from pathlib import Path

_SCRIPTS_DIR = Path(__file__).resolve().parent / "package" / "contents" / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from niti.tray import GENERAL, LISTS, SYSTRAY, _plugin, _tray_targets, configure_tray

VERSION = 1

_MALFORMED = "malformed tray changes"


def _sections(text):
    """Ordered (header, lines, raw block) list; raw blocks join back to text."""
    sections = []
    for block in re.split(r"(?m)(?=^\[)", text):
        lines = block.splitlines()
        sections.append({"header": lines[0] if lines else "", "lines": lines, "raw": block})
    return sections


def _find_key(lines, prefix):
    for line in reversed(lines):
        if line.startswith(prefix):
            return line
    return None


def _empty_changes(plugin_id):
    return {"version": VERSION, "plugin_id": plugin_id, "edits": [], "created_sections": []}


def prepare_tray(text, plugin_id):
    """Return (updated_text, changes) for the tray lists of plugin_id.

    updated_text is exactly ``configure_tray(text, plugin_id)``; changes only
    describes the tray list key lines that transformation actually touched
    (plus the General sections it had to create).
    """
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    if not isinstance(plugin_id, str) or not plugin_id:
        raise ValueError("plugin_id must be a non-empty string")
    updated = configure_tray(text, plugin_id)
    if text and not text.endswith("\n") and GENERAL.fullmatch(_sections(text)[-1]["header"]):
        updated = updated.removesuffix("\n")
    if updated == text:
        return updated, _empty_changes(plugin_id)
    sections = _sections(text)
    updated_sections = _sections(updated)
    original_by_header = {}
    for section in sections:
        original_by_header.setdefault(section["header"], section)
    original_headers = set(original_by_header)
    edits = []
    seen_pairs = set()
    created = []
    seen_created = set()
    for section in updated_sections:
        header = section["header"]
        if not GENERAL.fullmatch(header):
            continue
        original = original_by_header.get(header)
        for key in LISTS:
            prefix = key + "="
            before = _find_key(original["lines"], prefix) if original else None
            after = _find_key(section["lines"], prefix)
            if before == after:
                continue
            pair = (header, key)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            edits.append({"header": header, "key": key, "before": before, "after": after})
        if header not in original_headers and header not in seen_created:
            seen_created.add(header)
            anchor = header.removesuffix("[General]")
            anchor_raw = original_by_header.get(anchor, {}).get("raw", "")
            created.append(
                {
                    "header": header,
                    "anchor": anchor,
                    "anchor_trailing_newline": anchor_raw.endswith("\n"),
                }
            )
    return updated, {
        "version": VERSION,
        "plugin_id": plugin_id,
        "edits": edits,
        "created_sections": created,
    }


def _validate_changes(changes, plugin_id):
    """Return (edits, created) or raise ValueError; never touches text."""
    if not isinstance(changes, dict):
        raise ValueError(f"{_MALFORMED}: changes must be a dict")
    if set(changes) != {"version", "plugin_id", "edits", "created_sections"}:
        raise ValueError(f"{_MALFORMED}: unexpected fields")
    if changes["version"] != VERSION:
        raise ValueError(f"{_MALFORMED}: unsupported version")
    if changes["plugin_id"] != plugin_id:
        raise ValueError(f"{_MALFORMED}: plugin_id does not match the changes record")
    edits = changes["edits"]
    created = changes["created_sections"]
    if not isinstance(edits, list) or not isinstance(created, list):
        raise ValueError(f"{_MALFORMED}: edits and created_sections must be lists")
    seen_pairs = set()
    for edit in edits:
        if not isinstance(edit, dict) or set(edit) != {"header", "key", "before", "after"}:
            raise ValueError(f"{_MALFORMED}: bad edit entry")
        header = edit["header"]
        key = edit["key"]
        before = edit["before"]
        after = edit["after"]
        if (
            not isinstance(header, str)
            or not GENERAL.fullmatch(header)
            or "\n" in header
            or key not in LISTS
        ):
            raise ValueError(f"{_MALFORMED}: bad tray key location")
        prefix = key + "="
        if before is not None and (not isinstance(before, str) or not before.startswith(prefix) or before.splitlines() != [before]):
            raise ValueError(f"{_MALFORMED}: bad recorded before value")
        if not isinstance(after, str) or not after.startswith(prefix) or after.splitlines() != [after] or plugin_id not in after[len(prefix):].split(","):
            raise ValueError(f"{_MALFORMED}: bad recorded after value")
        pair = (header, key)
        if pair in seen_pairs:
            raise ValueError(f"{_MALFORMED}: duplicate edit")
        seen_pairs.add(pair)
    seen_created = set()
    for entry in created:
        if not isinstance(entry, dict) or set(entry) != {"header", "anchor", "anchor_trailing_newline"}:
            raise ValueError(f"{_MALFORMED}: bad created-section entry")
        header = entry["header"]
        anchor = entry["anchor"]
        trailing = entry["anchor_trailing_newline"]
        if (
            not isinstance(header, str)
            or not GENERAL.fullmatch(header)
            or "\n" in header
            or not isinstance(anchor, str)
            or header != anchor + "[General]"
            or not isinstance(trailing, bool)
        ):
            raise ValueError(f"{_MALFORMED}: bad created-section header or anchor")
        if header in seen_created:
            raise ValueError(f"{_MALFORMED}: duplicate created section")
        seen_created.add(header)
    return edits, created


def _apply_edit(lines, edit, plugin_id):
    key = edit["key"]
    prefix = key + "="
    index = next((i for i in reversed(range(len(lines))) if lines[i].startswith(prefix)), None)
    before = edit["before"]
    after = edit["after"]
    if index is None:
        return
    if lines[index] == after and before is not None:
        lines[index] = before
    elif before is None or plugin_id not in (item.strip() for item in before[len(prefix):].split(",")):
        if plugin_id not in (item.strip() for item in lines[index][len(prefix):].split(",")):
            return
        items = [
            item
            for item in lines[index][len(prefix):].split(",")
            if item.strip() and item.strip() != plugin_id
        ]
        if items or before is not None:
            lines[index] = prefix + ",".join(items)
        else:
            del lines[index]


def restore_tray(text, plugin_id, changes):
    """Restore the tray list keys to their state before ``prepare_tray``.

    Only the recorded tray key lines and General sections created by
    ``prepare_tray`` are touched; everything else (including any user edits
    made after ``prepare_tray``) passes through unchanged. Malformed changes
    raise ValueError and leave the text untouched.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    if not isinstance(plugin_id, str) or not plugin_id:
        raise ValueError("plugin_id must be a non-empty string")
    if changes in (None, [], {}):
        return text
    edits, created = _validate_changes(changes, plugin_id)
    if not edits and not created:
        return text
    sections = _sections(text)
    groups = {section["header"]: section["lines"] for section in sections}
    targets = _tray_targets(groups)
    edits_by_header = {}
    for edit in edits:
        edits_by_header.setdefault(edit["header"], []).append(edit)
    created_headers = {entry["header"] for entry in created}
    created_by_header = {entry["header"]: entry for entry in created}
    new_blocks = []
    created_dropped_at_end = False
    for index, section in enumerate(sections):
        header = section["header"]
        section_edits = edits_by_header.get(header, [])
        parent = header.removesuffix("[General]")
        owner = _plugin(groups.get(parent, ()))
        if (not section_edits and header not in created_headers
                or owner not in ("", SYSTRAY, "org.kde.plasma.private.systemtray")
                or targets and header not in targets):
            new_blocks.append(section["raw"])
            continue
        lines = list(section["lines"])
        for edit in section_edits:
            _apply_edit(lines, edit, plugin_id)
        if header in created_headers:
            created_info = created_by_header[header]
            body = lines[1:]
            if not any(line.strip() for line in body):
                if index == len(sections) - 1 and not created_info["anchor_trailing_newline"]:
                    created_dropped_at_end = True
                continue
        new_blocks.append("\n".join(lines) + ("\n" if section["raw"].endswith("\n") else ""))
    result = "".join(new_blocks)
    if created_dropped_at_end:
        result = result[:-1] if result.endswith("\n") else result
    return result
