import csv
from time import gmtime

import pytest

from wapitiCore.net import Request
from wapitiCore.report.csvreportgenerator import CSVReportGenerator, as_text_cell


def generate_report(path, parameter: str, info: str = "XSS vulnerability found", auth=None):
    report = CSVReportGenerator()
    report.set_report_info("http://perdu.com/", "folder", gmtime(), "WAPITI_VERSION", auth, [], 0, 0)
    request = Request(
        "http://perdu.com/search", post_params=[[parameter, "value"]], referer="http://perdu.com/"
    )
    report.add_vulnerability(
        module="xss", category="Reflected Cross Site Scripting", level=1, request=request,
        parameter=parameter, info=info, wstg=["WSTG-INPV-01"]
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

    with open(path, encoding="utf-8", newline="") as csv_fd:
        # Read as a spreadsheet does: a quote is doubled, a backslash is an ordinary character
        return list(csv.reader(csv_fd))


@pytest.mark.parametrize(
    "parameter",
    ["=cmd|' /C calc'!A0", "=5+2", "+5+2", "-5+2", "@SUM(1;2)", "\t=5+2", "\r=5+2"]
)
def test_formula_in_parameter_name_is_written_as_text(tmp_path, parameter):
    # The name of a form field is chosen by the scanned website
    header, *rows = generate_report(tmp_path / "report.csv", parameter, info="=HYPERLINK(\"http://evil/\")")

    assert len(rows) == 3
    for row in rows:
        cells = dict(zip(header, row))
        # A carriage return is also written as \x0d, like other control characters (TXT, CSV and Markdown reports)
        assert cells["parameter"] == "'" + parameter.replace("\r", "\\x0d")
        assert cells["description"] == "'=HYPERLINK(\"http://evil/\")"
        # No cell is left starting with a character opening a formula
        assert not [cell for cell in row if cell.startswith(("=", "+", "-", "@", "\t", "\r"))]


@pytest.mark.parametrize("parameter", ['a",=5+2,"b', 'a"\n=5+2,"b', 'a\\",=5+2,"b'])
def test_quote_does_not_start_a_new_cell(tmp_path, parameter):
    # Written as \" the quote closed the cell for a spreadsheet, and =5+2 became a cell of its own
    auth = {"method": "post", "url": "http://perdu.com/login", "form": {"login_field": parameter}}
    header, *rows = generate_report(tmp_path / "report.csv", parameter, info=f"Found in {parameter}", auth=auth)

    assert len(rows) == 3
    for row in rows:
        assert len(row) == len(header)
        cells = dict(zip(header, row))
        assert cells["parameter"] == parameter
        assert cells["description"] == f"Found in {parameter}"
        assert cells["auth"] == str(auth)


def test_ordinary_cells_are_left_untouched(tmp_path):
    header, *rows = generate_report(tmp_path / "report.csv", "query")

    cells = dict(zip(header, rows[0]))
    assert cells["parameter"] == "query"
    assert cells["description"] == "XSS vulnerability found"
    assert cells["url"] == "http://perdu.com/search"
    assert cells["body"] == "query=value"
    # Numbers are not text: the level stays unquoted
    assert cells["level"] == "1"


def test_as_text_cell():
    assert as_text_cell("=1+1") == "'=1+1"
    assert as_text_cell("a=1+1") == "a=1+1"
    assert as_text_cell("") == ""
    assert as_text_cell(-1) == -1
    assert as_text_cell(None) is None
    assert as_text_cell(["-a"]) == ["-a"]
