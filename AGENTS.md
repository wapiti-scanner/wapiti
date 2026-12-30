# Rules for contributors and AI assistants

## Wapiti is a scanner, not a browser

Wapiti sends malformed and unexpected data on purpose. Code that looks broken on the sending side is usually
intended.

Being more permissive than a browser is a feature when sending: a browser refuses, repairs or encodes some requests,
and those are often the ones that reveal a vulnerability. "A browser would never send this" is not a reason to drop or
clean a payload.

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

**Following browsers should add, not remove.** Use the standard to find what Wapiti misses. If a change also drops a
parameter, a URL or a request that Wapiti attacks today, say it in the pull request and explain why the loss is
acceptable: it was only a parsing error (half a URL), or it is still attacked where the application expects it.

**Don't add browser safeguards to what the operator configured** (refusing HTTPS to HTTP, blocking a login URL...).
Show what happens in the output instead.

These tests freeze the bytes that are sent:

- `tests/web/test_request_target.py`: request line and body received on a real socket
- `tests/web/test_persister_wire_bytes.py`: same bytes after a trip through the session database
- `tests/attack/test_mutator.py`: only the attacked parameter changes

If one of them fails, the change is probably wrong. Don't update the expected bytes to make it pass without explaining
why in the pull request.

## The number of requests matters

Each parameter of a stored request is attacked by every module with every payload: one more parameter can mean hundreds
of requests, and the duration of the scan depends on it.

- Before adding parameters or requests, measure how many attack requests they generate, including on a large page (a
  select or a list of 100 checkboxes), and give the numbers in the pull request.
- Parameters sharing a name are usually handled by the same code: send all of them, but attack two of them at most by
  default (the first and the last).

## Detections

- Check the specification, or what real software returns, before changing a detection. Don't rely on memory.
- Test both sides: what must be reported and what must not. Keep real responses as fixtures.
- When reading a value like browsers do, compare with a reference implementation or the algorithm of the
  specification, not only with the examples of the bug: `new URL()` in Node for URLs, RFC 6265bis for cookies.
- A stricter check can expose an older limit of the parser that feeds it. Test the module from the HTTP response to the
  finding, including repeated headers, not only the helper.
- A new reason to report must not hide the others: check the deduplication key.
- Headers set by the operator (`-H`, `--auth-user`) are in `request.sent_headers`, not in `request.headers`. Test
  through the crawler, not only with a hand-built `Request`.

## Errors

- Never add a broad `except` (`Exception`, `BaseException`, bare) in a module. An unexpected error must reach the
  scanner, whose crash reports are how bugs are found. Catch the precise exception you expect, around the call that
  raises it, and add a test.
- Responses come from an untrusted target. Before parsing a value with a library (dates, numbers, IP addresses, URLs),
  check every exception it can raise: `parsedate_to_datetime` raises `OverflowError` on a huge year.

## Before opening a pull request

- `pylint --rcfile=.pylintrc wapitiCore` must print no message. Read the messages: the score can show 10.00/10 with one
  left, and the CI fails anyway.
- Run the tests related to the change. Unit tests can't reach the Internet: mock remote servers with `respx`.
- Add a line to the `Unreleased` section of `doc/ChangeLog_Wapiti` for a change users can notice.
- Keep pull requests small, one subject each, rebased on `master`. Commits land on `master` as they are: use short
  messages such as `fix(csp): ...`.
- Say in the pull request what you ran and what you did not.
