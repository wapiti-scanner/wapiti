# Based on the original mitmproxy stickycookie addon
import collections
from http import cookiejar
from typing import List, Optional, Tuple, Dict

from tld import is_tld

from wapitiCore.net.headers import header_bytes, set_raw_header
from wapitiCore.net.jsoncookie import cookie_domain
from wapitiCore.net.proxy.flow import Flow, is_expired_cookie

TOrigin = Tuple[str, int, str]


def default_path(target: str) -> str:
    """The path of a cookie set without a valid Path attribute, see RFC 6265 section 5.1.4.

    It is the directory of the request path, as browsers and http.cookiejar do: storing it with "/" instead
    gave two cookies of the same name once the server set it again during the attack phase.
    """
    path = target.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/") or path.count("/") == 1:
        return "/"
    return path[:path.rindex("/")]


def is_public_suffix(domain: str, host: str) -> bool:
    """Tell whether a cookie of domain would be shared by unrelated sites, host being the one that set it.

    That is a public suffix (com, co.uk, github.io...) or a single label (corp, local, internal...: browsers treat
    any unknown top-level domain as a public suffix), unless it is the host itself: RFC 6265 section 5.3 step 5 then
    keeps the cookie for that host, and dotless hosts (localhost, intranet) keep their cookies.
    """
    domain = domain.strip(".").lower()
    if domain == host.strip(".").lower():
        return False
    return "." not in domain or is_tld(domain)


def ckey(attrs: Dict[str, str], f: Flow) -> Optional[TOrigin]:
    """
        Returns a (domain, port, path) tuple, or None when the cookie must be ignored.

        The domain is the host for a cookie without Domain attribute, the attribute with a leading dot otherwise: the
        cookie is then also sent to the subdomains (domain_match). A cookie for a public suffix is ignored, as
        browsers do, see is_public_suffix.
    """
    domain = f.request.host
    path = attrs.get("path", "")
    if not path.startswith("/"):
        path = default_path(f.request.target)
    attribute = attrs.get("domain", "").strip(".").lower()
    if attribute:
        if is_public_suffix(attribute, f.request.host):
            return None
        if "." in attribute and not is_tld(attribute):
            # Domain=example.com is Domain=.example.com (RFC 6265): without the dot, domain_match never sent it to
            # the subdomains, and the cookie set by www.example.com was even dropped.
            # A public suffix or dotless host naming itself keeps a cookie for the host only.
            domain = "." + attribute
    return domain, f.request.port, path


def domain_match(a: str, b: str) -> bool:
    if cookiejar.domain_match(a, b):  # type: ignore
        return True
    if cookiejar.domain_match(a, b.strip(".")):  # type: ignore
        return True
    return False


def path_match(target: str, path: str) -> bool:
    """Tell whether a cookie of path is sent with a request to target, see RFC 6265 section 5.1.4.

    A cookie for /admin goes to /admin and /admin/users, but not to /administrator.
    """
    request_path = target.split("?", 1)[0].split("#", 1)[0]
    if not request_path.startswith(path):
        return False
    return path.endswith("/") or request_path[len(path):len(path) + 1] in ("", "/")


class AsyncStickyCookie:
    def __init__(self, cookie_jar: cookiejar.CookieJar):
        # Structure looks like defaultdict(<class 'dict'>, {('httpbin.org', 80, '/'): {'foo': 'bar'}})
        self.jar: Dict[TOrigin, Dict[str, str]] = collections.defaultdict(dict)
        for cookie in cookie_jar:
            domain = cookie.domain.strip(".")
            # The jar given at start may come from the login, whose client accepts a cookie for .co.uk
            if cookie.domain.startswith(".") and is_public_suffix(domain, ""):
                continue
            # Port is not always specified in real cases
            port = 0 if not cookie.port else int(cookie.port)
            self.jar[(domain, port, cookie.path)][cookie.name] = cookie.value

    async def response(self, flow: Flow):
        for name, value, attrs in flow.response.set_cookies:
            # valid RFC 822/1123 datetime specifications for expiry. Sigh.
            dom_port_path = ckey(attrs, flow)

            if dom_port_path and domain_match(flow.request.host, dom_port_path[0]):
                if is_expired_cookie(attrs):
                    # Remove the cookie from jar
                    self.jar[dom_port_path].pop(name, None)

                    # If all cookies of a dom_port_path have been removed
                    # then remove it from the jar itself
                    if not self.jar[dom_port_path]:
                        self.jar.pop(dom_port_path, None)
                else:
                    self.jar[dom_port_path][name] = value

    async def request(self, flow: Flow):
        cookie_list: List[Tuple[str, str]] = []
        host = flow.request.host
        # Initial cookies carry the domain http.cookiejar expects: "localhost.local" or "[::1].local"
        # for dotless hosts, with brackets around IPv6 addresses (see jsoncookie.cookie_domain)
        cookie_host = cookie_domain(f"[{host}]" if ":" in host else host)
        for (domain, port, path), c in self.jar.items():
            match = [
                domain_match(host, domain) or domain_match(cookie_host, domain),
                flow.request.port == port or not port,
                path_match(flow.request.target, path)
            ]
            if all(match):
                cookie_list.extend(c.items())

        if cookie_list:
            flow.metadata["stickycookie"] = True
            cookies = "; ".join(f"{name}={value}" for name, value in cookie_list)
            set_raw_header(flow.request.headers, "cookie", header_bytes(cookies))
