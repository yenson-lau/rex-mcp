"""Tests for friendly key specification parsing."""

from __future__ import annotations

import pytest

from rex_mcp.keys import parse_key_event


def test_special_keys() -> None:
    enter = parse_key_event("enter")
    assert enter == {
        "key": "enter",
        "mods": [],
        "consumed_mods": [],
        "text": "",
        "unshifted_codepoint": 13,
        "composing": False,
        "action": "press",
    }

    esc = parse_key_event("esc")
    assert esc["key"] == "escape"
    assert esc["unshifted_codepoint"] == 27

    f12 = parse_key_event("F12")
    assert f12["key"] == "f12"

    space_literal = parse_key_event(" ")
    assert space_literal["key"] == "space"
    assert space_literal["text"] == " "


def test_modifier_combinations() -> None:
    ctrl_c = parse_key_event("ctrl+c")
    assert ctrl_c["key"] == "c"
    assert ctrl_c["mods"] == ["ctrl"]
    assert ctrl_c["text"] == ""
    assert ctrl_c["unshifted_codepoint"] == ord("c")

    shift_tab = parse_key_event("shift+tab")
    assert shift_tab["key"] == "tab"
    assert shift_tab["mods"] == ["shift"]

    combo = parse_key_event("shift+ctrl+alt+p")
    assert combo["key"] == "p"
    assert combo["mods"] == ["ctrl", "alt", "shift"]
    assert combo["text"] == ""

    ctrl_plus = parse_key_event("ctrl++")
    assert ctrl_plus["key"] == "="
    assert ctrl_plus["mods"] == ["ctrl", "shift"]
    assert ctrl_plus["text"] == ""


def test_printable_and_shifted_chars() -> None:
    lower = parse_key_event("a")
    assert lower["key"] == "a"
    assert lower["text"] == "a"
    assert lower["mods"] == []

    upper = parse_key_event("A")
    assert upper["key"] == "a"
    assert upper["text"] == "A"
    assert upper["mods"] == ["shift"]
    assert upper["consumed_mods"] == ["shift"]

    bang = parse_key_event("!")
    assert bang["key"] == "1"
    assert bang["text"] == "!"
    assert bang["mods"] == ["shift"]
    assert bang["consumed_mods"] == ["shift"]

    plus = parse_key_event("+")
    assert plus["key"] == "="
    assert plus["text"] == "+"
    assert plus["mods"] == ["shift"]


@pytest.mark.parametrize("bad", ["", "   ", "unknownkey", "hyper+a", "ctrl+"])
def test_invalid_keys_rejected(bad: str) -> None:
    with pytest.raises(ValueError):
        parse_key_event(bad)
