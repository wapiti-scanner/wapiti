import json
import os
import os.path
import shutil
from time import gmtime
import tempfile

import httpx2
import pytest

from wapitiCore.report import GENERATORS
from wapitiCore.report.htmlreportgenerator import level_to_css_class
from wapitiCore.net import Request
from wapitiCore.definitions import additionals, anomalies, vulnerabilities, flatten_references
from wapitiCore.language.vulnerability import CRITICAL_LEVEL, HIGH_LEVEL, MEDIUM_LEVEL, LOW_LEVEL, INFO_LEVEL
from wapitiCore.net.sql_persister import Response

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")

# Set this to True to regenerate fixture files
REGENERATE_FIXTURES = False


@pytest.mark.parametrize("report_format", GENERATORS.keys())
def test_reports(report_format):
    report_gen = GENERATORS[report_format]()

    report_gen.set_report_info(
        "http://perdu.com",
        "folder",
        gmtime(0),
        "WAPITI_VERSION",
        None,
        None,
        123456,
        0
    )

    for vul in vulnerabilities:
        report_gen.add_vulnerability_type(
            vul.name(),
            vul.description(),
            vul.solution(),
            flatten_references(vul.references()),
            vul.wstg_code()
        )

    for anomaly in anomalies:
        report_gen.add_anomaly_type(
            anomaly.name(),
            anomaly.description(),
            anomaly.solution(),
            flatten_references(anomaly.references()),
            anomaly.wstg_code()
        )

    for additional in additionals:
        report_gen.add_additional_type(
            additional.name(),
            additional.description(),
            additional.solution(),
            flatten_references(additional.references()),
            additional.wstg_code()
        )

    request = Request("http://perdu.com/riri?foo=bar")
    report_gen.add_vulnerability(
        category="Reflected Cross Site Scripting",
        level=1,
        request=request,
        parameter="foo",
        info="This is dope",
        module="xss",
        wstg=["WSTG-INPV-01"]
    )

    request = Request("http://perdu.com/fifi")
    report_gen.add_anomaly(
        category="Internal Server Error",
        level=2,
        request=request,
        parameter=None,
        info="This is the way",
        module="xss",
        wstg=["WSTG-ERRH-01"]
    )

    request = Request("http://perdu.com/?foo=bar")
    report_gen.add_additional(
        category="Fingerprint web technology",
        level=3,
        request=request,
        parameter="foo",
        info="loulou",
        module="wapp",
        wstg=["WSTG-INFO-02", "WSTG-INFO-08"]
    )

    if REGENERATE_FIXTURES:
        fixture_path = os.path.join(DATA_DIR, f"report.{report_format}")
        if report_format == "html":
            with tempfile.TemporaryDirectory() as temp_dir:
                report_gen.generate_report(temp_dir)
                shutil.copy(report_gen.final_path, fixture_path)
        else:
            report_gen.generate_report(fixture_path)
        pytest.skip(f"Generated fixture for {report_format}")

    if report_format == "html":
        temp_obj = tempfile.TemporaryDirectory()
        output = temp_obj.name
    else:
        # Use a temporary file not deleted on close
        temp_file = tempfile.NamedTemporaryFile(delete=False, mode='w', encoding='utf-8')
        output = temp_file.name
        temp_file.close()

    report_gen.generate_report(output)

    if report_format == "html":
        generated_path = report_gen.final_path
    else:
        generated_path = output

    fixture_path = os.path.join(DATA_DIR, f"report.{report_format}")
    with (
        open(fixture_path, "r", encoding="utf-8") as expected_fd,
        open(generated_path, "r", encoding="utf-8") as generated_fd
    ):
        if report_format == "json":
            expected = json.load(expected_fd)
            generated = json.load(generated_fd)
            assert expected == generated
        else:
            assert expected_fd.read() == generated_fd.read()

    if report_format != "html":
        os.remove(output)


@pytest.mark.parametrize("level", [1, 2])
@pytest.mark.parametrize("report_format", GENERATORS.keys())
def test_detailed_reports(report_format, level):
    report_gen = GENERATORS[report_format]()

    crawled_pages_level_1 = [
        {
            "request": {
                "url": "http://perdu.com/",
                "method": "GET",
                "headers": [],
                "referer": None,
                "enctype": "application/x-www-form-urlencoded",
                "encoding": "utf-8",
                "depth": 0,
            },
            "response": {
                "status_code": 200
            },
        }
    ]

    crawled_pages_level_2 = [
        {
            "request": {
                "url": "http://perdu.com/",
                "method": "GET",
                "headers": [],
                "referer": None,
                "enctype": "application/x-www-form-urlencoded",
                "encoding": "utf-8",
                "depth": 0,
            },
            "response": {
                "status_code": 200,
                "body": "Hello from crawled page",
                "headers": [["Content-Type", "text/html"]],
            },
        }
    ]

    report_gen.set_report_info(
        "http://perdu.com",
        "folder",
        gmtime(0),
        "WAPITI_VERSION",
        None,
        crawled_pages_level_1 if level == 1 else crawled_pages_level_2,
        1,
        level
    )

    for vul in vulnerabilities:
        report_gen.add_vulnerability_type(
            vul.name(),
            vul.description(),
            vul.solution(),
            flatten_references(vul.references()),
            vul.wstg_code()
        )

    for anomaly in anomalies:
        report_gen.add_anomaly_type(
            anomaly.name(),
            anomaly.description(),
            anomaly.solution(),
            flatten_references(anomaly.references()),
            anomaly.wstg_code()
        )

    for additional in additionals:
        report_gen.add_additional_type(
            additional.name(),
            additional.description(),
            additional.solution(),
            flatten_references(additional.references()),
            additional.wstg_code()
        )

    request = Request("http://perdu.com/riri?foo=bar")
    response = Response(
        httpx2.Response(
            status_code=200,
            headers=httpx2.Headers([["Content-Type", "text/html"]]),
            text="<html><body>riri</body></html>"
        ),
        url="http://perdu.com/riri?foo=bar"
    )
    report_gen.add_vulnerability(
        category="Reflected Cross Site Scripting",
        level=1,
        request=request,
        response=response,
        parameter="foo",
        info="This is dope",
        module="xss",
        wstg=["WSTG-INPV-01"]
    )

    if REGENERATE_FIXTURES:
        fixture_path = os.path.join(DATA_DIR, f"report_level{level}.{report_format}")
        if report_format == "html":
            with tempfile.TemporaryDirectory() as temp_dir:
                report_gen.generate_report(temp_dir)
                shutil.copy(report_gen.final_path, fixture_path)
        else:
            report_gen.generate_report(fixture_path)
        pytest.skip(f"Generated fixture for {report_format} level {level}")

    if report_format == "html":
        temp_obj = tempfile.TemporaryDirectory()
        output = temp_obj.name
    else:
        # Use a temporary file not deleted on close
        temp_file = tempfile.NamedTemporaryFile(delete=False, mode='w', encoding='utf-8')
        output = temp_file.name
        temp_file.close()

    report_gen.generate_report(output)

    if report_format == "html":
        generated_path = report_gen.final_path
    else:
        generated_path = output

    fixture_path = os.path.join(DATA_DIR, f"report_level{level}.{report_format}")
    with (
        open(fixture_path, "r", encoding="utf-8") as expected_fd,
        open(generated_path, "r", encoding="utf-8") as generated_fd
    ):
        if report_format == "json":
            expected = json.load(expected_fd)
            generated = json.load(generated_fd)
            assert expected == generated
        else:
            assert expected_fd.read() == generated_fd.read()

    if report_format != "html":
        os.remove(output)


def test_html_report_escapes_target_controlled_data():
    """The HTML report must not render target-controlled data as raw HTML.

    Login form field names are auto-detected from the scanned target (see
    Html.find_login_form): a malicious login page can name an input
    `user"><script>...` and it ends up in the report auth section. The Mako
    template must HTML-escape it, otherwise opening the report executes the
    injected script in the auditor's browser (stored XSS).
    """
    payload = "\"><script>alert('XSS')</script>"

    report_gen = GENERATORS["html"]()
    report_gen.set_report_info(
        f"http://perdu.com/?p={payload}",
        "folder",
        gmtime(0),
        "WAPITI_VERSION",
        {
            "url": f"http://perdu.com/login?{payload}",
            "logged_in": True,
            "form": {"login_field": f"user{payload}", "password_field": f"pass{payload}"},
        },
        None,
        123456,
        0,
    )

    with tempfile.TemporaryDirectory() as output:
        report_gen.generate_report(output)
        with open(report_gen.final_path, "r", encoding="utf-8") as report_fd:
            report = report_fd.read()

    # The raw payload must never appear; only its HTML-escaped form may.
    assert "<script>alert('XSS')</script>" not in report
    assert "&lt;script&gt;alert(&#39;XSS&#39;)&lt;/script&gt;" in report


@pytest.mark.parametrize("report_format", ["txt", "md", "json", "xml", "html"])
def test_reports_surface_suppressed_passive_findings(report_format):
    """A non-zero suppression count for a category is reflected in the report."""
    category = "Content Security Policy Configuration"
    report_gen = GENERATORS[report_format]()

    report_gen.set_report_info(
        "http://perdu.com", "folder", gmtime(0), "WAPITI_VERSION", None, None, 1, 0
    )
    for vul in vulnerabilities:
        report_gen.add_vulnerability_type(
            vul.name(), vul.description(), vul.solution(),
            flatten_references(vul.references()), vul.wstg_code()
        )

    request = Request("http://perdu.com/")
    response = Response(
        httpx2.Response(status_code=200, headers=httpx2.Headers([["Content-Type", "text/html"]]), text="x"),
        url="http://perdu.com/"
    )
    report_gen.add_vulnerability(
        category=category, level=1, request=request, response=response,
        parameter="", info="No CSP", module="csp", wstg=["WSTG-CONF-12"]
    )
    report_gen.set_suppressed_findings({category: 7})

    if report_format == "html":
        with tempfile.TemporaryDirectory() as temp_dir:
            report_gen.generate_report(temp_dir)
            with open(report_gen.final_path, encoding="utf-8") as report_fd:
                content = report_fd.read()
    else:
        temp_file = tempfile.NamedTemporaryFile(delete=False, mode="w", encoding="utf-8")
        temp_file.close()
        report_gen.generate_report(temp_file.name)
        with open(temp_file.name, encoding="utf-8") as report_fd:
            content = report_fd.read()
        os.remove(temp_file.name)

    if report_format == "json":
        generated = json.loads(content)
        assert generated["suppressed_findings"] == {category: 7}
    elif report_format == "xml":
        assert 'suppressed="7"' in content
    else:
        assert "7" in content
        assert "suppressed" in content.lower()


def test_level_to_css_class():
    assert level_to_css_class(CRITICAL_LEVEL) == "severity-critical"
    assert level_to_css_class(HIGH_LEVEL) == "severity-high"
    assert level_to_css_class(MEDIUM_LEVEL) == "severity-medium"
    assert level_to_css_class(LOW_LEVEL) == "severity-low"
    assert level_to_css_class(INFO_LEVEL) == "severity-info"
    assert level_to_css_class(999) == ""


@pytest.mark.parametrize("report_format", ["txt", "md", "json", "xml", "html", "csv"])
def test_reports_show_where_the_credentials_were_submitted(report_format):
    report_gen = GENERATORS[report_format]()
    auth = {
        "url": "http://perdu.com/login",
        "logged_in": True,
        "form": {"login_field": "user", "password_field": "pass", "submitted_to": "https://idp.example/authenticate"},
    }
    report_gen.set_report_info("http://perdu.com", "folder", gmtime(0), "WAPITI_VERSION", auth, None, 1, 0)
    for vul in vulnerabilities:
        report_gen.add_vulnerability_type(
            vul.name(), vul.description(), vul.solution(), flatten_references(vul.references()), vul.wstg_code()
        )
    # CSV only has rows for findings, each with the authentication
    report_gen.add_vulnerability(
        category="Content Security Policy Configuration", level=1, request=Request("http://perdu.com/"),
        response=None, parameter="", info="No CSP", module="csp", wstg=["WSTG-CONF-12"]
    )

    with tempfile.TemporaryDirectory() as temp_dir:
        output = temp_dir if report_format == "html" else os.path.join(temp_dir, f"report.{report_format}")
        report_gen.generate_report(output)
        path = report_gen.final_path if report_format == "html" else output
        with open(path, encoding="utf-8") as report_fd:
            content = report_fd.read()

    assert "https://idp.example/authenticate" in content
