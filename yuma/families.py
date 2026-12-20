"""Group temp entries by the tool that made them.

`webscout-crv-tab-profile-65036` and `webscout-crv-tab-profile-50965` are the same family:
`webscout-crv-tab-profile-#`. Random suffixes become `<rnd>`, GUIDs `<guid>`, digit runs `#`.
"""
import re
from functools import lru_cache

_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
# Require at least one letter in extensions so numeric suffixes like `tmp.12345` collapse to `tmp.#`
_EXT = re.compile(r"^(.+?)(\.(?=[A-Za-z0-9]{1,5}$)(?![0-9]+$)[A-Za-z0-9]{1,5})$")
_SEP = re.compile(r"([-_ .])")
_WORD_DIGITS = re.compile(r"^[A-Za-z]+\d+$")
_DIGITS = re.compile(r"\d+")


def _segment(s: str) -> str:
    if not s or s in "-_ ." or "<" in s:
        return s
    if s.isdigit():
        return "#"
    has_digit = any(c.isdigit() for c in s)
    has_alpha = any(c.isalpha() for c in s)
    if has_digit and has_alpha:
        if _WORD_DIGITS.match(s):  # dir1234 -> dir#
            return _DIGITS.sub("#", s)
        if len(s) >= 5:
            return "<rnd>"
    if has_digit:
        return _DIGITS.sub("#", s)
    # mixed-case gibberish such as zrZvbK
    if len(s) >= 5 and s.isalpha() and any(c.isupper() for c in s[1:]) and any(c.islower() for c in s):
        return "<rnd>"
    return s


@lru_cache(maxsize=8192)  # ~1 MB at most; a temp folder repeats far fewer names than that
def family_of(name: str) -> str:
    """Cached: the same few thousand temp names are classified on every snapshot (the dashboard
    takes one every few seconds)."""
    name = _GUID.sub("<guid>", name)
    ext = ""
    m = _EXT.match(name)
    if m:
        name, ext = m.groups()
    return "".join(_segment(p) for p in _SEP.split(name)) + ext
