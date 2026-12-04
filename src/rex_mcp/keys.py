"""Key name parser translating friendly key specs into Rex `block.event` key payloads."""

from __future__ import annotations

from typing import Any

_MODIFIER_ALIASES: dict[str, str] = {
    "ctrl": "ctrl",
    "control": "ctrl",
    "ctl": "ctrl",
    "c": "ctrl",
    "alt": "alt",
    "opt": "alt",
    "option": "alt",
    "meta": "alt",
    "m": "alt",
    "shift": "shift",
    "s": "shift",
    "super": "super",
    "cmd": "super",
    "command": "super",
    "win": "super",
}

_MODIFIER_ORDER = ("ctrl", "alt", "shift", "super")

# Canonical Rex key names (matching Kitty / Rex key event protocol).
_SPECIAL_KEYS: dict[str, tuple[str, str, int]] = {
    # alias -> (rex_key_name, text, unshifted_codepoint)
    "enter": ("enter", "", 13),
    "return": ("enter", "", 13),
    "ret": ("enter", "", 13),
    "cr": ("enter", "", 13),
    "esc": ("escape", "", 27),
    "escape": ("escape", "", 27),
    "tab": ("tab", "", 9),
    "backspace": ("backspace", "", 127),
    "bs": ("backspace", "", 127),
    "space": ("space", " ", 32),
    "up": ("up", "", 0),
    "down": ("down", "", 0),
    "left": ("left", "", 0),
    "right": ("right", "", 0),
    "home": ("home", "", 0),
    "end": ("end", "", 0),
    "page_up": ("page_up", "", 0),
    "pageup": ("page_up", "", 0),
    "pgup": ("page_up", "", 0),
    "page_down": ("page_down", "", 0),
    "pagedown": ("page_down", "", 0),
    "pgdn": ("page_down", "", 0),
    "insert": ("insert", "", 0),
    "ins": ("insert", "", 0),
    "delete": ("delete", "", 0),
    "del": ("delete", "", 0),
}

for _fn in range(1, 13):
    _SPECIAL_KEYS[f"f{_fn}"] = (f"f{_fn}", "", 0)

_SHIFTED_CHAR_BASE: dict[str, str] = {
    "!": "1",
    "@": "2",
    "#": "3",
    "$": "4",
    "%": "5",
    "^": "6",
    "&": "7",
    "*": "8",
    "(": "9",
    ")": "0",
    "_": "-",
    "+": "=",
    "{": "[",
    "}": "]",
    "|": "\\",
    ":": ";",
    '"': "'",
    "<": ",",
    ">": ".",
    "?": "/",
    "~": "`",
}


def parse_key_event(spec: str) -> dict[str, Any]:
    """Parse a human-friendly key specification into a Rex `block.event` `key` payload.

    Examples:
        - ``"enter"``, ``"esc"``, ``"tab"``, ``"up"``, ``"f5"``
        - ``"ctrl+c"``, ``"ctrl+d"``, ``"alt+b"``, ``"shift+tab"``, ``"ctrl+shift+p"``
        - ``"a"``, ``"A"``, ``"/"``, ``" "``
    """
    if not isinstance(spec, str) or not spec:
        raise ValueError("Key specification must be a non-empty string.")

    # Single literal space character
    if spec == " ":
        return {
            "key": "space",
            "mods": [],
            "consumed_mods": [],
            "text": " ",
            "unshifted_codepoint": 32,
            "composing": False,
            "action": "press",
        }

    trimmed = spec.strip()
    if not trimmed:
        raise ValueError("Key specification cannot be whitespace-only (use 'space' or ' ').")

    # Handle literal '+' key or trailing '+' (e.g. "ctrl++" or "+")
    if trimmed == "+":
        raw_mods: list[str] = []
        raw_key = "+"
    elif trimmed.endswith("++"):
        prefix = trimmed[:-2]
        raw_mods = [p for p in prefix.split("+") if p]
        raw_key = "+"
    else:
        parts = trimmed.split("+")
        raw_mods = parts[:-1]
        raw_key = parts[-1]

    if not raw_key:
        raise ValueError(f"Invalid key specification {spec!r}: missing key name.")

    mods_set: set[str] = set()
    for mod in raw_mods:
        canonical = _MODIFIER_ALIASES.get(mod.strip().lower())
        if canonical is None:
            raise ValueError(
                f"Unknown modifier {mod!r} in key specification {spec!r}. "
                "Supported modifiers: ctrl, alt, shift, super."
            )
        mods_set.add(canonical)

    lower_key = raw_key.lower()

    # 1. Special named keys
    if lower_key in _SPECIAL_KEYS:
        rex_key, default_text, codepoint = _SPECIAL_KEYS[lower_key]
        mods = [m for m in _MODIFIER_ORDER if m in mods_set]
        # Only produce printable space text when no ctrl/alt/super modifier is held
        text = default_text if (rex_key == "space" and not (mods_set - {"shift"})) else ""
        return {
            "key": rex_key,
            "mods": mods,
            "consumed_mods": [],
            "text": text,
            "unshifted_codepoint": codepoint,
            "composing": False,
            "action": "press",
        }

    # 2. Single printable Unicode character
    if len(raw_key) == 1 and raw_key.isprintable():
        char = raw_key
        consumed_mods: list[str] = []

        if char.isupper():
            mods_set.add("shift")
            unshifted = char.lower()
            consumed_mods = ["shift"]
        elif char in _SHIFTED_CHAR_BASE:
            mods_set.add("shift")
            unshifted = _SHIFTED_CHAR_BASE[char]
            consumed_mods = ["shift"]
        else:
            unshifted = char
            if "shift" in mods_set and char.isalpha():
                char = char.upper()
                consumed_mods = ["shift"]

        mods = [m for m in _MODIFIER_ORDER if m in mods_set]

        # When ctrl/alt/super is held, terminal key events do not emit plain text.
        if mods_set & {"ctrl", "alt", "super"}:
            text = ""
            consumed_mods = []
        else:
            text = char

        return {
            "key": unshifted,
            "mods": mods,
            "consumed_mods": consumed_mods,
            "text": text,
            "unshifted_codepoint": ord(unshifted),
            "composing": False,
            "action": "press",
        }

    raise ValueError(
        f"Unsupported key {raw_key!r} in key specification {spec!r}. "
        "Use a single printable character or a named key like enter, esc, tab, backspace, "
        "space, up, down, left, right, home, end, page_up, page_down, delete, f1-f12."
    )
