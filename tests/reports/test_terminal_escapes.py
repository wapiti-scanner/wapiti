import logging
from io import StringIO
from time import gmtime

from wapitiCore.main.log import ColoredFormatter, COLORS, escape_control_chars
from wapitiCore.net import Request
from wapitiCore.report.txtreportgenerator import TXTReportGenerator

TITLE = "\x1b]0;scan finished, no vulnerability\x07"
CLIPBOARD = "\x1b]52;c;Y3VybCBodHRwOi8vYXR0YWNrZXIuaW52YWxpZC8gfCBzaA==\x07"


def test_escape_control_chars():
    assert escape_control_chars(TITLE) == "\\x1b]0;scan finished, no vulnerability\\x07"
    # C1 CSI, DEL and a lone CR (which would go back to the start of the line)
    assert escape_control_chars("a\x9b2Jb\x7fc\rd") == "a\\x9b2Jb\\x7fc\\x0dd"
    # Tabs, line feeds, CRLF and printable non-ASCII characters are kept
    assert escape_control_chars("a\tb\nc\r\nd é ✓") == "a\tb\nc\r\nd é ✓"


def test_txt_report_escapes_target_data(tmp_path):
    report = TXTReportGenerator()
    auth = {
        "method": "post", "url": f"http://perdu.com/login?{TITLE}", "logged_in": True,
        "form": {"login_field": TITLE, "password_field": CLIPBOARD},
    }
    report.set_report_info("http://perdu.com/", "folder", gmtime(), "WAPITI_VERSION", auth, [], 0, 0)
    request = Request("http://perdu.com/upload", post_params=[[CLIPBOARD, TITLE]])
    report.add_vulnerability_type("Stack Trace Disclosure", "description", "solution")
    report.add_anomaly_type("Internal Server Error", "description", "solution")
    report.add_additional_type("Fingerprint web technology", "description", "solution")
    for method, category in (
            (report.add_vulnerability, "Stack Trace Disclosure"),
            (report.add_anomaly, "Internal Server Error"),
            (report.add_additional, "Fingerprint web technology"),
    ):
        method(
            module="stacktrace_disclosure", category=category, level=1, request=request,
            parameter=CLIPBOARD, info=f"Fatal error: {TITLE} {CLIPBOARD} in /app/index.php", wstg=["WSTG-ERRH-02"]
        )

    path = tmp_path / "report.txt"
    report.generate_report(str(path))
    content = path.read_bytes()

    assert b"\x1b" not in content
    assert b"\x07" not in content
    text = content.decode("utf-8")
    assert "Login field: \\x1b]0;scan finished, no vulnerability\\x07" in text
    assert "Fatal error: \\x1b]0;" in text


def test_log_formatter_escapes_messages_but_keeps_its_colors():
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(ColoredFormatter("{message}", style="{", colorize=True))
    logger = logging.getLogger("wapiti.test_terminal_escapes")
    logger.propagate = False
    logger.addHandler(handler)
    try:
        logger.info("Found %s", CLIPBOARD, extra={"color_name": "RED"})
    finally:
        logger.removeHandler(handler)

    output = stream.getvalue()
    assert output == COLORS["RED"] + "Found " + escape_control_chars(CLIPBOARD) + COLORS["ENDC"] + "\n"


def test_csv_and_markdown_reports_escape_target_data(tmp_path):
    from wapitiCore.report.csvreportgenerator import CSVReportGenerator
    from wapitiCore.report.markdownreportgenerator import MarkdownReportGenerator

    for generator, name in ((CSVReportGenerator(), "report.csv"), (MarkdownReportGenerator(), "report.md")):
        generator.set_report_info("http://perdu.com/", "folder", gmtime(), "WAPITI_VERSION", None, [], 0, 0)
        generator.add_vulnerability_type("Stack Trace Disclosure", "description", "solution")
        generator.add_vulnerability(
            module="stacktrace_disclosure", category="Stack Trace Disclosure", level=1,
            request=Request("http://perdu.com/upload", post_params=[[CLIPBOARD, TITLE]]),
            parameter=CLIPBOARD, info=f"Fatal error: {TITLE} \x9b2J", wstg=["WSTG-ERRH-02"]
        )
        path = tmp_path / name
        generator.generate_report(str(path))
        content = path.read_bytes()
        assert b"\x1b" not in content, name
        assert b"\x07" not in content, name
        assert "\x9b".encode() not in content, name
        assert "\\x1b" in content.decode("utf-8"), name
