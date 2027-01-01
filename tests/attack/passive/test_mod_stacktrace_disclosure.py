import os
import time
from unittest.mock import MagicMock
from typing import Generator, Any

import pytest

from wapitiCore.attack.modules.passive.mod_stacktrace_disclosure import (
    ModuleStacktraceDisclosure,
)
from wapitiCore.definitions.stacktrace_disclosure import StacktraceDisclosureFinding
from wapitiCore.language.vulnerability import MEDIUM_LEVEL
from wapitiCore.model.vulnerability import VulnerabilityInstance
from wapitiCore.net import Request, Response

# pylint: disable=redefined-outer-name


def create_mock_objects(content: str, content_type: str = "text/html"):
    """Helper to create mock Request and Response objects."""
    request = MagicMock(spec=Request)
    request.url = "http://test.com/"
    response = MagicMock(spec=Response)
    response.content = content
    response.type = content_type
    return request, response


@pytest.fixture
def module():
    """Fixture to provide a fresh instance of the module."""
    return ModuleStacktraceDisclosure()


def get_all_vulnerabilities(
    module: ModuleStacktraceDisclosure, request: Request, response: Response
) -> Generator[VulnerabilityInstance, Any, None]:
    """Helper to get all vulnerabilities from the generator."""
    yield from module.analyze(request, response)


PYTHON_TRACEBACK = (
    "Traceback (most recent call last):\n"
    '  File "/app/views.py", line 42, in index\n'
    "    return 1 / 0\n"
    "ZeroDivisionError: division by zero\n"
)

PHP_FATAL = (
    "<b>Fatal error</b>: Uncaught Error: Call to undefined function foo() "
    "in /var/www/html/index.php:12\nStack trace:\n#0 {main}\n"
    "  thrown in /var/www/html/index.php on line 12"
)

JAVA_TRACE = (
    "java.lang.NullPointerException\n"
    "\tat com.example.app.Service.process(Service.java:88)\n"
    "\tat com.example.app.Controller.handle(Controller.java:33)\n"
    "Caused by: java.lang.IllegalStateException\n"
)

DOTNET_YSOD = (
    "Server Error in '/' Application.\n"
    "[SqlException (0x80131904): Invalid column name 'foo'.]\n"
    "   at System.Data.SqlClient.SqlConnection.OnError(SqlException ex) in "
    "C:\\src\\SqlConnection.cs:line 1024\n"
)

NODE_TRACE = (
    "Error: connect ECONNREFUSED 127.0.0.1:5432\n"
    "    at TCPConnectWrap.afterConnect (node:net:1494:16)\n"
    "    at Object.<anonymous> (/app/server.js:10:15)\n"
)

RUBY_TRACE = (
    "/app/controllers/users_controller.rb:24:in `show'\n"
    "  from /app/lib/router.rb:8:in `dispatch'\n"
)

GO_PANIC = (
    "panic: runtime error: invalid memory address or nil pointer dereference\n"
    "goroutine 1 [running]:\n"
    "main.handler(0x0, 0x0)\n"
)


@pytest.mark.parametrize(
    "content, expected_label",
    [
        (PYTHON_TRACEBACK, "Python"),
        (PHP_FATAL, "PHP"),
        (JAVA_TRACE, "Java"),
        (DOTNET_YSOD, ".NET"),
        (NODE_TRACE, "Node.js"),
        (RUBY_TRACE, "Ruby"),
        (GO_PANIC, "Go"),
    ],
)
def test_stacktrace_detected(module, content, expected_label):
    """Each language-specific stack trace is detected with MEDIUM severity."""
    request, response = create_mock_objects(content)
    vulns = list(get_all_vulnerabilities(module, request, response))

    assert len(vulns) >= 1
    assert any(expected_label in vuln.info for vuln in vulns)
    assert all(vuln.severity == MEDIUM_LEVEL for vuln in vulns)
    assert all(vuln.finding_class == StacktraceDisclosureFinding for vuln in vulns)


def test_no_stacktrace_in_clean_response(module):
    """No vulnerability is reported on benign content."""
    content = (
        "<html><body><h1>Welcome</h1>"
        "<p>Everything is working as expected.</p></body></html>"
    )
    request, response = create_mock_objects(content)
    vulns = list(get_all_vulnerabilities(module, request, response))
    assert len(vulns) == 0


DOTNET_404 = (
    "<html><head><title>The resource cannot be found.</title></head><body>\n"
    "<h2>Server Error in '/' Application.</h2>\n"
    "<h3>The resource cannot be found.</h3>\n"
    "Description: HTTP 404. The resource you are looking for has been removed, "
    "had its name changed, or is temporarily unavailable.\n"
    "Requested URL: /missing\n"
    "</body></html>"
)

# Classic ASP.NET (full framework) Yellow Screen of Death, release build with
# no PDB: the frames carry no source path, but the "[SqlException (0x…): …]"
# tag still discloses the SQL error. Observed format.
DOTNET_YSOD_NO_SOURCE = (
    "Server Error in '/' Application.\n"
    "[SqlException (0x80131904): Invalid column name 'foo'.]\n"
    "   System.Data.SqlClient.SqlConnection.OnError(SqlException ex) +5314379\n"
    "   System.Data.SqlClient.SqlInternalConnection.OnError(SqlException ex) +239\n"
)

DOTNET_YSOD_CLASSIC = (
    "[NullReferenceException: Object reference not set to an instance of an object.]\n"
    "   WebApplication1._Default.Page_Load(Object sender, EventArgs e) in "
    "c:\\inetpub\\wwwroot\\Default.aspx.cs:42\n"
)

# ASP.NET Core, release build (no PDB), a custom exception handler echoing
# Exception.ToString(): no frame has a source path, yet the message leaks the
# full SQL query and a connection string with credentials. Reproduced with
# a real .NET 8 app under Linux/Docker.
DOTNET_NO_PDB_SQL_LEAK = (
    "System.InvalidOperationException: Error executing query "
    "[SELECT id, name, secret_password FROM users WHERE name = 'admin'] "
    "against connection Server=db-prod-01;Database=customers;User Id=sa;\n"
    "   at Program.<>c.<<Main>$>b__0_2()\n"
    "   at lambda_method2(Closure, Object, HttpContext)\n"
)


def test_dotnet_404_page_is_not_a_false_positive(module):
    """A plain ASP.NET 404 page (banner only, no exception) must not trigger."""
    request, response = create_mock_objects(DOTNET_404)
    vulns = list(get_all_vulnerabilities(module, request, response))
    assert len(vulns) == 0


def test_dotnet_ysod_without_source_path_is_reported(module):
    """A YSOD exception tag without a source path is still a disclosure."""
    request, response = create_mock_objects(DOTNET_YSOD_NO_SOURCE)
    vulns = list(get_all_vulnerabilities(module, request, response))
    assert len(vulns) == 1
    assert ".NET" in vulns[0].info


def test_dotnet_no_pdb_message_leak_is_reported(module):
    """A pathless release-build trace still leaks SQL/credentials via the message."""
    request, response = create_mock_objects(DOTNET_NO_PDB_SQL_LEAK)
    vulns = list(get_all_vulnerabilities(module, request, response))
    assert len(vulns) == 1
    assert ".NET" in vulns[0].info


def test_dotnet_lowercase_log_key_is_not_a_false_positive(module):
    """A lowercase dotted log key ('app.db.error:') must not be taken for a type."""
    content = "app.db.error: connection refused\napp.cache.warning: stale entry"
    request, response = create_mock_objects(content)
    vulns = list(get_all_vulnerabilities(module, request, response))
    assert len(vulns) == 0


def test_dotnet_classic_ysod_frame_with_path_is_reported(module):
    """The classic YSOD frame form (no 'at'/'line', but a source path) triggers."""
    request, response = create_mock_objects(DOTNET_YSOD_CLASSIC)
    vulns = list(get_all_vulnerabilities(module, request, response))
    assert len(vulns) == 1
    assert ".NET" in vulns[0].info


def test_node_timestamp_line_is_not_a_false_positive(module):
    """An indented 'at HH:MM:SS' log/timestamp line must not look like a V8 frame."""
    content = "job started\n    at 12:30:45\n    at 02:00:00\nfinished"
    request, response = create_mock_objects(content)
    vulns = list(get_all_vulnerabilities(module, request, response))
    assert len(vulns) == 0


def test_java_trace_is_not_misreported_as_dotnet(module):
    """A JVM trace (lowercase package) must yield only a Java finding, not .NET."""
    request, response = create_mock_objects(JAVA_TRACE)
    vulns = list(get_all_vulnerabilities(module, request, response))
    labels = {label for label in ("Java", ".NET") if any(label in v.info for v in vulns)}
    assert labels == {"Java"}


def test_no_false_positive_on_prose_mentioning_at(module):
    """Plain prose that merely mentions 'at' or '.java' must not trigger."""
    content = (
        "Our team meets at 10:00 to discuss the Main.java refactoring "
        "and review the traceback handling guidelines."
    )
    request, response = create_mock_objects(content)
    vulns = list(get_all_vulnerabilities(module, request, response))
    assert len(vulns) == 0


def test_unsupported_content_type_skipped(module):
    """Binary/unsupported content types are not analyzed."""
    request, response = create_mock_objects(PYTHON_TRACEBACK, content_type="image/png")
    vulns = list(get_all_vulnerabilities(module, request, response))
    assert len(vulns) == 0


def test_empty_content_skipped(module):
    """Empty responses produce no finding."""
    request, response = create_mock_objects("")
    vulns = list(get_all_vulnerabilities(module, request, response))
    assert len(vulns) == 0


def test_detected_in_json_response(module):
    """Stack traces leaked inside a JSON error body are detected."""
    content = (
        '{"error": "Internal Server Error", "trace": '
        '"Traceback (most recent call last):\\n  File ..."}'
    )
    request, response = create_mock_objects(content, content_type="application/json")
    vulns = list(get_all_vulnerabilities(module, request, response))
    assert len(vulns) == 1
    assert "Python" in vulns[0].info


def test_deduplication_same_trace(module):
    """The same trace appearing twice is reported only once."""
    content = PYTHON_TRACEBACK + "\n...\n" + PYTHON_TRACEBACK
    request, response = create_mock_objects(content)
    vulns = list(get_all_vulnerabilities(module, request, response))
    assert len(vulns) == 1


def _analyze_all(module, contents, urls=None):
    vulns = []
    for content, url in zip(contents, urls or ["http://test.com/"] * len(contents)):
        request, response = create_mock_objects(content)
        request.url = url
        vulns.extend(get_all_vulnerabilities(module, request, response))
    return vulns


def test_dotnet_same_exception_type_on_different_endpoints_is_reported_per_endpoint(module):
    vulns = _analyze_all(
        module,
        [
            "System.Data.SqlClient.SqlException: Invalid column name 'cc_number'.",
            "System.Data.SqlClient.SqlException: Cannot open database \"HR_Payroll\".",
            "System.Data.SqlClient.SqlException: Invalid column name 'other'.",
        ],
        ["http://shop.test.com/products.aspx", "http://hr.test.com/pay.aspx?id=1", "http://hr.test.com/pay.aspx?id=2"],
    )
    assert len(vulns) == 2
    assert module.suppressed_findings == 1


def test_dotnet_wrapped_exceptions_are_keyed_on_the_inner_exception(module):
    wrapper = "System.Web.HttpUnhandledException (0x80004005): Exception of type 'X' was thrown. ---&gt; "
    vulns = _analyze_all(module, [
        wrapper + "System.Data.SqlClient.SqlException: Invalid column name 'a'.",
        wrapper + "System.IO.FileNotFoundException: Could not find file 'D:\\backups\\web.config.bak'.",
        wrapper + "System.Data.SqlClient.SqlException: Invalid column name 'b'.",
    ])
    assert len(vulns) == 2
    assert module.suppressed_findings == 1


def test_go_panic_on_different_connections_is_reported_once(module):
    """The goroutine number depends on the connection serving the request, not on the panic."""
    vulns = _analyze_all(module, [f"panic: boom\n\ngoroutine {number} [running]:\nmain.handler()" for number in (7, 23, 51)])
    assert len(vulns) == 1
    assert module.suppressed_findings == 2


def test_php_error_in_an_uppercase_file_name_is_reported_once(module):
    vulns = _analyze_all(module, [
        f"Warning: include({payload}): failed to open stream in C:\\inetpub\\wwwroot\\INDEX.PHP on line 3"
        for payload in ("a", "b")
    ])
    assert len(vulns) == 1


def test_php_error_echoing_a_long_payload_is_reported_once(module):
    """The key is computed before the evidence is truncated to 150 characters, which would cut off
    the file and line."""
    vulns = _analyze_all(module, [
        f"Warning: include({payload * 120}): failed to open stream in /var/www/html/page.php on line 3"
        for payload in ("A", "B")
    ])
    assert len(vulns) == 1
    assert module.suppressed_findings == 1


def test_dotnet_error_echoing_each_payload_is_reported_once(module):
    """The exception message echoes the payload: attack modules must not get one finding per payload."""
    vulns = _analyze_all(module, [
        "System.Data.SqlClient.SqlException: Unclosed quotation mark after the character string '1'''.",
        "System.Data.SqlClient.SqlException: Unclosed quotation mark after the character string '1\"'.",
        "[SqlException (0x80131904): Incorrect syntax near 'x'.]",
        "[SqlException (0x80131904): Incorrect syntax near 'y'.]",
    ])
    assert len(vulns) == 2  # one per exception form: namespaced type, then YSOD tag
    assert module.suppressed_findings == 2


def test_dotnet_different_exception_types_are_reported_separately(module):
    vulns = _analyze_all(module, [
        "System.Data.SqlClient.SqlException: Incorrect syntax near 'x'.",
        "System.NullReferenceException: Object reference not set to an instance of an object.",
    ])
    assert len(vulns) == 2


def test_php_error_echoing_each_payload_is_reported_once(module):
    vulns = _analyze_all(module, [
        "Warning: include(/etc/passwd): failed to open stream in /var/www/html/page.php on line 3",
        "Warning: include(../../etc/shadow): failed to open stream in /var/www/html/page.php on line 3",
    ])
    assert len(vulns) == 1
    assert module.suppressed_findings == 1


def test_php_errors_at_different_locations_are_reported_separately(module):
    vulns = _analyze_all(module, [
        "Warning: include(x): failed to open stream in /var/www/html/page.php on line 3",
        "Warning: include(x): failed to open stream in /var/www/html/other.php on line 3",
    ])
    assert len(vulns) == 2


def test_multiple_languages_reported_separately(module):
    """Different language traces in one response yield distinct findings."""
    content = PYTHON_TRACEBACK + "\n" + GO_PANIC
    request, response = create_mock_objects(content)
    vulns = list(get_all_vulnerabilities(module, request, response))
    labels = {label for label in ("Python", "Go") if any(label in v.info for v in vulns)}
    assert labels == {"Python", "Go"}


# SOAP faults as real services sent them, shortened to a few stack frames:
# Axis2 1.8.2 on Tomcat 9 (sendStacktraceDetailsWithFaults), CXF 4.0.3 (faultStackTraceEnabled),
# CoreWCF 1.5.2 on .NET 8 (IncludeExceptionDetailInFaults) and the SoapServer class of PHP 8.3
SOAP_FAULTS_DIRECTORY = os.path.join(os.path.dirname(__file__), "..", "..", "data", "soap_faults")


def read_soap_fault(name: str) -> str:
    with open(os.path.join(SOAP_FAULTS_DIRECTORY, name), encoding="utf-8") as fault_file:
        return fault_file.read()


@pytest.mark.parametrize(
    "fault, content_type, expected_label, expected_evidence",
    [
        (
            "axis2_stacktrace.xml", "text/xml;charset=utf-8", "Java",
            "at org.apache.axis2.rpc.receivers.RPCMessageReceiver.invokeBusinessLogic(RPCMessageReceiver.java:217)",
        ),
        # CXF has its own layout for frames (class!method!file!line), it is found by its "Caused by:" lines
        ("cxf_stacktrace.xml", "text/xml;charset=UTF-8", "Java", "Caused by: java.lang.RuntimeException"),
        (
            "wcf_stacktrace.xml", "text/xml; charset=utf-8", ".NET",
            "at System.Number.ThrowFormatException[TChar](ReadOnlySpan`1 value)",
        ),
        # the same service built without debug symbols: no source path in the frames
        (
            "wcf_stacktrace_no_pdb.xml", "text/xml; charset=utf-8", ".NET",
            "at System.Number.ThrowFormatException[TChar](ReadOnlySpan`1 value)",
        ),
        # the same fault from a SOAP 1.2 endpoint
        (
            "wcf_stacktrace.xml", "application/soap+xml; charset=utf-8", ".NET",
            "at System.Number.ThrowFormatException[TChar](ReadOnlySpan`1 value)",
        ),
    ],
)
def test_stacktrace_in_soap_fault(module, fault, content_type, expected_label, expected_evidence):
    request, response = create_mock_objects(read_soap_fault(fault), content_type=content_type)
    vulns = list(get_all_vulnerabilities(module, request, response))

    assert len(vulns) == 1
    assert vulns[0].info == f"Response discloses a {expected_label} stack trace or error message: {expected_evidence}"


@pytest.mark.parametrize(
    "fault",
    [
        # what the same services answer to the same requests with their default settings
        "axis2_default.xml",
        "cxf_default.xml",
        "wcf_default.xml",
        # a request without the SOAPAction header
        "wcf_action_not_supported.xml",
        # PHP only gives the message of the error in a fault
        "php_fault.xml",
    ],
)
def test_soap_fault_without_stacktrace_is_not_reported(module, fault):
    request, response = create_mock_objects(read_soap_fault(fault), content_type="text/xml; charset=utf-8")
    assert not list(get_all_vulnerabilities(module, request, response))


def test_svg_image_is_not_analyzed(module):
    request, response = create_mock_objects(f"<svg><text>{JAVA_TRACE}</text></svg>", content_type="image/svg+xml")
    assert not list(get_all_vulnerabilities(module, request, response))


@pytest.mark.parametrize("line", ["\n", "        \n", "\t\r\n"])
def test_blank_lines_do_not_slow_the_search(module, line):
    """Each line start used to scan the rest of a run of blank lines: seconds for a few KiB."""
    request, response = create_mock_objects("<a>" + line * 50000 + JAVA_TRACE + "</a>", content_type="text/xml")

    start = time.perf_counter()
    vulns = list(get_all_vulnerabilities(module, request, response))

    assert time.perf_counter() - start < 2
    assert len(vulns) == 1


def test_repeated_frame_starts_do_not_slow_the_search(module):
    """Each ") in " of a line used to read the rest of that line: 4 s for 128 KiB."""
    request, response = create_mock_objects("at A(A) in " * 100000 + "\n" + JAVA_TRACE, content_type="text/plain")

    start = time.perf_counter()
    vulns = list(get_all_vulnerabilities(module, request, response))

    assert time.perf_counter() - start < 5
    assert len(vulns) == 1


# Output of PHP 7.4.33 and 8.6.1 (php-cgi, default settings), with other paths and messages
PHP_HTML_ERRORS = [
    (
        "<br />\n<b>Warning</b>:  include(missing.php): failed to open stream: No such file or directory "
        "in <b>/var/www/html/include.php</b> on line <b>3</b><br />\n"
    ),
    (
        '<br />\n<b>Warning</b>:  Undefined array key "id" '
        "in <b>/var/www/html/undef.php</b> on line <b>3</b><br />\n"
    ),
    (
        "<br />\n<b>Parse error</b>:  syntax error, unexpected token &quot;;&quot; "
        "in <b>C:\\inetpub\\wwwroot\\parse.php</b> on line <b>2</b><br />\n"
    ),
    "<br />\n<b>Notice</b>:  hello <i>x</i> in <b>/var/www/html/user.php</b> on line <b>3</b><br />\n",
    "<br />\n<b>Deprecated</b>:  old in <b>/var/www/html/user.php</b> on line <b>2</b><br />\n",
    (
        "<br />\n<b>Fatal error</b>:  Uncaught Exception: boom in /var/www/html/uncaught.php:2\nStack trace:\n"
        "#0 /var/www/html/uncaught.php(3): f(1)\n#1 {main}\n"
        "  thrown in <b>/var/www/html/uncaught.php</b> on line <b>2</b><br />\n"
    ),
]


@pytest.mark.parametrize("content", PHP_HTML_ERRORS)
def test_php_error_in_html_format(module, content):
    request, response = create_mock_objects(content)

    results = list(get_all_vulnerabilities(module, request, response))

    assert len(results) == 1
    assert "PHP" in results[0].info
    assert "<b>" not in results[0].info and "</b>" not in results[0].info


def test_php_error_is_reported_once_in_both_formats(module):
    results = []
    for content in (
        'Warning: Undefined array key "id" in /var/www/html/undef.php on line 3',
        '<b>Warning</b>:  Undefined array key "id" in <b>/var/www/html/undef.php</b> on line <b>3</b><br />',
    ):
        request, response = create_mock_objects(content)
        results.extend(get_all_vulnerabilities(module, request, response))

    assert len(results) == 1


def test_php_html_errors_are_reported_once_per_location(module):
    results = []
    for payload, line in (("a.txt", 3), ("b.txt", 3), ("a.txt", 4)):
        content = (
            f"<br />\n<b>Warning</b>:  include({payload}): failed to open stream: No such file or directory "
            f"in <b>/var/www/html/include.php</b> on line <b>{line}</b><br />\n"
        )
        request, response = create_mock_objects(content)
        results.extend(get_all_vulnerabilities(module, request, response))

    assert len(results) == 2


def test_bold_warning_without_php_location_is_not_reported(module):
    content = "<p><b>Warning</b>: the prices in <b>the table</b> on line <b>2</b> changed, see page.php</p>"
    request, response = create_mock_objects(content)

    assert not list(get_all_vulnerabilities(module, request, response))
