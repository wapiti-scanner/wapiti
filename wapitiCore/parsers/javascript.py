import re
from typing import List

RE_JS_REDIR = re.compile(
    r"\b(window\.|document\.|top\.|self\.)?location(\.href)?\s*=\s*(\"|')([^'\"]+)\3\s*(;|}|$)"
)

# Template literals are only followed when they hold no ${...} substitution
RE_JS_REDIR_TEMPLATE = re.compile(
    r"\b(window\.|document\.|top\.|self\.|parent\.)?location(\.href)?\s*=\s*`([^`$\\]+)`\s*(;|}|$)"
)

# location.replace("/x") and location.assign("/x"). The only escapes accepted are "\/" and "\\", unescaped below
RE_JS_LOCATION_CALL = re.compile(
    r"\b(?:(?:window|document|top|self|parent)\.)?location\.(?:replace|assign)"
    r"\(\s*(\"|'|`)((?:[^'\"`$\\]|\\[/\\])+)\1\s*\)"
)

# The URL may be followed by the target and features arguments: window.open("/x", "_blank")
RE_WINDOW_OPEN = re.compile(
    r"\bwindow\.open\(\s*(\"|')([^'\"]+)\1\s*(?:\)|,)"
)


def extract_js_redirections(text: str) -> List[str]:
    redirections = set()
    for search in re.finditer(RE_JS_REDIR, text):
        redirections.add(search.group(4))
    for search in re.finditer(RE_JS_REDIR_TEMPLATE, text):
        redirections.add(search.group(3))
    for search in re.finditer(RE_JS_LOCATION_CALL, text):
        redirections.add(search.group(2))
    for search in re.finditer(RE_WINDOW_OPEN, text):
        redirections.add(search.group(2))
    # In a JS string "\/" is a plain slash (json_encode writes URLs that way) and "\\" a backslash
    return [re.sub(r"\\([/\\])", r"\1", url) for url in redirections]
