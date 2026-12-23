from typing import Generator, Any

from wapitiCore.attack.modules.passive.base import PassiveModule
from wapitiCore.definitions.cleartext_password_submission import CleartextPasswordSubmissionFinding
from wapitiCore.language.vulnerability import HIGH_LEVEL, MEDIUM_LEVEL
from wapitiCore.main.log import log_red

from wapitiCore.model.vulnerability import VulnerabilityInstance
from wapitiCore.net import Request, Response
from wapitiCore.parsers.html_parser import Html


class ModuleUnsecurePassword(PassiveModule):
    """
    Detects passwords sent over a non-encrypted (TLS) channel
    """
    name = "unsecure_password"

    def analyze(self, request: Request, response: Response) -> Generator[VulnerabilityInstance, Any, None]:
        if "text/html" not in response.type:
            return

        page = Html(response.content, request.url)
        for form in page.iter_forms():
            # What matters is where the form submits, not only the scheme of
            # the page holding it: an HTTPS page can post a password to an
            # HTTP action (or a submit button formaction). An action that
            # cannot be requested (javascript:, mailto:, malformed port...)
            # comes back empty from iter_forms(); fall back to the scheme
            # of the page for those. An HTTP page posting to HTTPS does not
            # send the password in clear text, but the page itself is clear
            # text, so a network attacker can tamper with the form target
            # (SSLStrip): report that too, at a lower severity.
            targets = {form.action, *form.form_actions}
            page_is_http = form.url.lower().startswith("http://")
            cleartext_targets = sorted(
                target for target in targets if target.lower().startswith("http://")
            )
            if cleartext_targets or (page_is_http and "" in targets):
                severity = HIGH_LEVEL
                # The target the finding is about: the HTTP action/formaction,
                # or the page itself when the action cannot be requested.
                target = cleartext_targets[0] if cleartext_targets else form.url
            elif page_is_http and targets and all(
                target.lower().startswith("https://") for target in targets
            ):
                severity = MEDIUM_LEVEL
                target = sorted(targets)[0]
            else:
                continue
            # Scheme of that target, for deduplication below: an HTTP page
            # holding both an HTTPS form (medium) and an HTTP form (high)
            # with the same method and field name must report both.
            target_scheme = target.split(":", 1)[0].lower()

            for field in form.fields:
                if field.tag_type != "password":
                    continue
                # Deduplicate on the page URL without its query string:
                # crawled variants differing only by parameters (e.g.
                # ?RetURL=...) point to the very same form and must not
                # flood the report. The exact URL is still displayed.
                form_identifier = (request.path, form.method.upper(), field.name, target_scheme)

                if not self.should_report(form_identifier, CleartextPasswordSubmissionFinding):
                    continue

                # Messages are built with f-strings only: the target and the
                # field name come from the scanned page and may hold braces,
                # which must not be read as format placeholders.
                if severity == HIGH_LEVEL:
                    log_message = (
                        "Cleartext transmission of sensitive information: "
                        f"Password field '{field.name}' is sent over unencrypted connections "
                        f"to {target} from URL {request.url}"
                    )
                    info_message = (
                        f"Password field {field.name} sent in clear text "
                        f"to {target} from URL {request.url}"
                    )
                else:
                    log_message = (
                        "Password form served over HTTP: "
                        f"Password field '{field.name}' is in a form served over HTTP, "
                        f"so its submission target can be tampered with, from URL {request.url}"
                    )
                    info_message = (
                        f"Password field {field.name} in a form served over HTTP, "
                        f"so its submission target can be tampered with, from URL {request.url}"
                    )
                log_red(log_message)

                yield VulnerabilityInstance(
                    finding_class=CleartextPasswordSubmissionFinding,
                    request=request,
                    response=response,
                    info=info_message,
                    severity=severity,
                    parameter=field.name
                )
