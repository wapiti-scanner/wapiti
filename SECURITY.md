# Security policy

## Reporting a vulnerability

Use "Report a vulnerability" in the Security tab of this repository. Give the version, the
command line, and a way to reproduce with the real `wapiti` command.

## What is a vulnerability in Wapiti

Wapiti is run by an operator against a target that may be hostile. A security advisory is for
what a target, or a third party, can do to the operator:

- run code or commands on the machine running Wapiti;
- read or write files outside of what the scan is meant to produce;
- obtain credentials or session data given to Wapiti for another host;
- have a report run code, or load remote content, when it is opened.

## What is a bug, not a vulnerability

Please open a regular issue for what only affects the scan of the target itself:

- a crash of a module or of the scan on a crafted response;
- a scan made slower, or stalled, by the responses of the target;
- pages, parameters or vulnerabilities missed because of what the target sends.

A hostile target can always answer a scanner differently, or not at all. These bugs are
welcome and get fixed, but they are not handled as advisories and get no CVE.

## Supported versions

Only the latest release gets security fixes.
