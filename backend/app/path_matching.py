"""Path matching helpers: env-token expansion and wildcard-aware compares."""

from __future__ import annotations

import fnmatch
import ntpath
import posixpath
import re

_USER_LOCAL_RE = re.compile(r"^[a-z]:\\users\\[^\\]+\\appdata\\local\\", re.IGNORECASE)
_USER_ROAMING_RE = re.compile(r"^[a-z]:\\users\\[^\\]+\\appdata\\roaming\\", re.IGNORECASE)
_USER_HOME_RE = re.compile(r"^[a-z]:\\users\\[^\\]+\\", re.IGNORECASE)

# Token -> concrete prefixes used when expanding canonical paths for comparison.
_WINDOWS_TOKEN_EXPANSIONS: dict[str, tuple[str, ...]] = {
    "%programfiles%": (r"c:\program files",),
    "%programfiles(x86)%": (r"c:\program files (x86)",),
    "%programdata%": (r"c:\programdata",),
    "%systemroot%": (r"c:\windows",),
    "%windir%": (r"c:\windows",),
    # User-scoped tokens keep a placeholder user that we later generalize.
    "%localappdata%": (r"c:\users\*\appdata\local",),
    "%appdata%": (r"c:\users\*\appdata\roaming",),
    "%userprofile%": (r"c:\users\*",),
}


def tokenize_windows_path(path: str) -> str:
    """Replace concrete Windows profile/program roots with env tokens."""
    lowered = path.replace("/", "\\").lower()
    lowered = _USER_LOCAL_RE.sub(lambda _m: "%localappdata%\\", lowered)
    lowered = _USER_ROAMING_RE.sub(lambda _m: "%appdata%\\", lowered)
    # Only replace remaining user home after AppData tokens are applied.
    if "%localappdata%" not in lowered and "%appdata%" not in lowered:
        lowered = _USER_HOME_RE.sub(lambda _m: "%userprofile%\\", lowered)
    lowered = lowered.replace("c:\\program files (x86)\\", "%programfiles(x86)%\\")
    lowered = lowered.replace("c:\\program files\\", "%programfiles%\\")
    lowered = lowered.replace("c:\\programdata\\", "%programdata%\\")
    lowered = lowered.replace("c:\\windows\\", "%systemroot%\\")
    return lowered


def expand_canonical_windows(canonical: str) -> list[str]:
    """Expand env tokens in a canonical path into concrete/wildcard forms."""
    path = canonical.replace("/", "\\").lower().strip()
    results = [path]
    # Iteratively expand known tokens (longest first to prefer ProgramFiles(x86)).
    for token in sorted(_WINDOWS_TOKEN_EXPANSIONS, key=len, reverse=True):
        next_results: list[str] = []
        for candidate in results:
            if token not in candidate:
                next_results.append(candidate)
                continue
            for expansion in _WINDOWS_TOKEN_EXPANSIONS[token]:
                next_results.append(candidate.replace(token, expansion))
        results = next_results
    return results


def paths_match(observed: str, canonical: str, os_name: str) -> bool:
    """Return True when observed path matches a canonical path (tokens/wildcards)."""
    if os_name != "windows":
        obs = posixpath.normpath(observed.replace("\\", "/"))
        can = posixpath.normpath(canonical.replace("\\", "/"))
        return fnmatch.fnmatchcase(obs, can) or obs == can

    obs = ntpath.normpath(observed.replace("/", "\\")).lower()
    tokenized_obs = tokenize_windows_path(obs)
    tokenized_can = tokenize_windows_path(canonical.replace("/", "\\").lower())
    if fnmatch.fnmatchcase(tokenized_obs, tokenized_can) or tokenized_obs == tokenized_can:
        return True
    for expanded in expand_canonical_windows(canonical):
        expanded_norm = ntpath.normpath(expanded)
        if fnmatch.fnmatchcase(obs, expanded_norm) or obs == expanded_norm:
            return True
        # Also compare tokenized forms after expansion (handles * user segments).
        if fnmatch.fnmatchcase(tokenized_obs, tokenize_windows_path(expanded_norm)):
            return True
    return False
