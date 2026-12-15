from time import gmtime

import pytest

from wapitiCore.net import Request
from wapitiCore.report.markdownreportgenerator import MarkdownReportGenerator, as_text, code_block


def generate_report(path, parameter: str, info: str, request: Request = None, auth=None) -> str:
    report = MarkdownReportGenerator()
    report.set_report_info("http://perdu.com/", "folder", gmtime(), "WAPITI_VERSION", auth, [], 0, 0)
    request = request or Request("http://perdu.com/login", post_params=[["user", "value"]])
    report.add_vulnerability_type("Cleartext Submission of Password", "description", "solution")
    report.add_anomaly_type("Internal Server Error", "description", "solution")
    report.add_additional_type("Fingerprint web technology", "description", "solution")
    report.add_vulnerability(
        module="unsecure_password", category="Cleartext Submission of Password", level=1, request=request,
        parameter=parameter, info=info, wstg=["WSTG-CONF-07"]
    )
    report.add_anomaly(
        module="xss", category="Internal Server Error", level=2, request=request,
        parameter=parameter, info=info, wstg=["WSTG-ERRH-01"]
    )
    report.add_additional(
        module="wapp", category="Fingerprint web technology", level=3, request=request,
        parameter=parameter, info=info, wstg=["WSTG-INFO-02"]
    )
    report.generate_report(str(path))
    return path.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "value, expected",
    [
        ('<img src="http://evil/t" onerror="alert(1)">', '&lt;img src="http://evil/t" onerror="alert(1)"&gt;'),
        ("![x](http://evil/t)", "!\\[x\\](http://evil/t)"),
        ("[click](http://evil/)", "\\[click\\](http://evil/)"),
        ("a\n\n<script>alert(1)</script>", "a  &lt;script&gt;alert(1)&lt;/script&gt;"),
        ("`code` and | cell", "\\`code\\` and | cell"),
        ("*x*{: onclick=alert(1) }", "\\*x\\*\\{: onclick=alert(1) \\}"),
        ("pass{@onclick=alert(1)}", "pass\\{@onclick=alert(1)\\}"),
        ("cpe:2.3:a:wordpress:wordpress:*:*", "cpe:2.3:a:wordpress:wordpress:\\*:\\*"),
        ('File "/app/__init__.py"', 'File "/app/\\_\\_init\\_\\_.py"'),
        ("ends with \\", "ends with \\\\"),
        ("&lt;b&gt;", "&amp;lt;b&amp;gt;"),
        ("user_name", "user\\_name"),
        ("username", "username"),
        (42, "42"),
    ]
)
def test_as_text(value, expected):
    assert as_text(value) == expected


@pytest.mark.parametrize(
    "name",
    [
        # The name of a form field is chosen by the scanned website
        '<img src="http://evil/t" onerror="alert(1)">',
        "![x](http://evil/t)",
        "a\n\n<script>alert(1)</script>",
        "*x*{: onclick=alert(1) }",
    ]
)
def test_report_shows_site_data_as_text(tmp_path, name):
    auth = {
        "method": "post", "url": "http://perdu.com/login?<b>", "logged_in": True,
        "form": {"login_field": name, "password_field": name},
    }
    content = generate_report(tmp_path / "report.md", name, f"Password field {name} sent in clear text", auth=auth)

    assert "<img" not in content
    assert "<script" not in content
    assert "<b>" not in content
    assert "![x](" not in content
    assert "{:" not in content.replace("\\{:", "")
    # Each finding and each field of the authentication keeps its own line
    assert content.count(f"**Involved parameter**: {as_text(name)}\n") == 3
    assert content.count(f"**Info**: Password field {as_text(name)} sent in clear text\n") == 3
    assert f"* Login field: {as_text(name)}\n" in content
    assert f"* Password field: {as_text(name)}\n" in content


def test_code_block():
    assert code_block("GET / HTTP/1.1\nhost: perdu.com") == "    GET / HTTP/1.1\n    host: perdu.com\n"
    # No line can leave the block, whatever it starts with. Carriage returns end a line for the viewers.
    assert code_block("a\r\n```\r<script>\n\n \n</pre>") == "    a\n    ```\n    <script>\n\n\n    </pre>\n"


def test_requests_are_indented_code_blocks(tmp_path):
    body = '{"a": "\n```\n<img src=x onerror=alert(1)>\n"}'
    request = Request("http://perdu.com/api", post_params=body, enctype="application/json", method="POST")
    content = generate_report(tmp_path / "report.md", "a", "info", request=request)

    # Fenced blocks are only code for the viewers knowing them
    assert "```http" not in content and "```bash" not in content
    in_block = False
    for line in content.split("\n"):
        if line.startswith("**Evil request**") or line.startswith("**cURL command PoC**"):
            in_block = True
        elif line == "---" or line.startswith("**"):
            in_block = False
        elif in_block:
            assert not line or line.startswith("    "), line
    # The vulnerability and the anomaly each have the HTTP request and the cURL command
    assert content.count("    POST /api HTTP/1.1\n") == 2
    assert content.count("\n    curl ") == 2
    assert "\n<img" not in content


def test_target_is_shown_as_text(tmp_path):
    report = MarkdownReportGenerator()
    report.set_report_info("http://perdu.com/?<b>*x*{: onclick=alert(1) }", "folder", gmtime(), "v", None, [], 0, 0)
    path = tmp_path / "report.md"
    report.generate_report(str(path))
    content = path.read_text(encoding="utf-8")
    assert "## Report for http://perdu.com/?&lt;b&gt;\\*x\\*\\{: onclick=alert(1) \\}\n" in content


def test_additional_finding_is_not_read_as_a_heading(tmp_path):
    content = generate_report(tmp_path / "report.md", "a | b", "info")
    # A line of dashes right under a text makes a heading of that text
    assert "**Involved parameter**: a | b\n\n---\n" in content
    assert "\n---\n" not in content.replace("\n\n---\n", "")
