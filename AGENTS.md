# Rules for contributors and AI assistants

## Wapiti is a scanner, not a browser

Wapiti sends malformed and unexpected data on purpose. Code that looks broken on the sending side is usually
intended.

**Sending: never "fix" what goes on the wire.**

- Don't normalize, validate, or decode then re-encode a URL, a query string or a body. `../`, `..\`, `//`, `%00`,
  `%ZZ`, overlong UTF-8, `&&`, duplicated parameters and parameters without a value must reach the target as they were
  given.
- `httpx` removes the dot segments of a URL (`/a/../b` becomes `/b`). `AsyncCrawler._set_target` restores the exact
  target: don't bypass it, and don't rebuild an attack URL with `httpx.URL`.
- A request stored in the session database and read back must produce the same bytes. Attack modules mutate stored
  requests.
- Only the attacked parameter changes in a mutated request, the others keep their original encoding.

**Reading: follow what browsers do.** Links, redirects, cookies, headers and CSP found in a response are interpreted
the way a browser would. This never applies to payloads.

**Don't add browser safeguards to what the operator configured** (refusing HTTPS to HTTP, blocking a login URL...).
Show what happens in the output instead.

These tests freeze the bytes that are sent:

- `tests/web/test_request_target.py`: request line and body received on a real socket
- `tests/web/test_persister_wire_bytes.py`: same bytes after a trip through the session database
- `tests/attack/test_mutator.py`: only the attacked parameter changes

If one of them fails, the change is probably wrong. Don't update the expected bytes to make it pass without explaining
why in the pull request.

## Detections

- Check the specification, or what real software returns, before changing a detection. Don't rely on memory.
- Test both sides: what must be reported and what must not. Keep real responses as fixtures.

## Before opening a pull request

- `pylint --rcfile=.pylintrc wapitiCore` must print no message. Read the messages: the score can show 10.00/10 with one
  left, and the CI fails anyway.
- Run the tests related to the change. Unit tests can't reach the Internet: mock remote servers with `respx`.
- Add a line to the `Unreleased` section of `doc/ChangeLog_Wapiti` for a change users can notice.
- Keep pull requests small, one subject each, rebased on `master`. Commits land on `master` as they are: use short
  messages such as `fix(csp): ...`.
- Say in the pull request what you ran and what you did not.
