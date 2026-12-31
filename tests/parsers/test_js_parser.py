import pytest

from wapitiCore.net.jsparser_angular import JsParserAngular
from wapitiCore.parsers.html_parser import Html, extract_js_redirections


def test_js_parser():
    with open("tests/data/js_links.html", encoding="utf-8") as fd:
        url = "http://perdu.com/"
        page = Html(fd.read(), url)

        assert {
           "http://perdu.com/link.html",
           "http://perdu.com/onload.html",
           "http://perdu.com/popup.html",
           "http://perdu.com/redir.html",
        } == set(page.js_redirections)


def test_js_false_positives():
    scripts = [
        # from https://public-firing-range.appspot.com/remoteinclude/script_hash.html
        """
        var target = location.hash.substr(1);
        var head = document.getElementsByTagName('head')[0];
        var script = document.createElement('script');
        script.type = 'text/javascript';
        script.src = target;
        head.appendChild(script);
        """,
        """
        function yolo() {
          u='http://www.website.com/page.php?uid=1';
          t='Hi there';
          window.open(
              'http://www.facebook.com/sharer.php?u='+encodeURIComponent(u)+'&t='+encodeURIComponent(t),
              'sharer','toolbar=0,status=0,width=626,height=436'
          );
          return false;
        }""",

        """
        function openWindow(url, w, h, sb) {
          var options = "width=" + w + ",height=" + h + ",";
          options += "resizable=no, status=no,";
          options += "menubar=no, toolbar=no, location=no, directories=no,";
          options += "scrollbars=" + sb;
          var newWin = window.open(url, 'newWin', options);
        }

        function openBrWindow(theURL,winName,features) { //v2.0
        window.open(theURL,winName,features);
        }""",
        """window.location.href = this.value;""",
        # Attempt to concat strings was removed
        """window.open("http://perdu.com/" + "abcd.html");""",
        """document.href="http://httpbin.org/" + "test";"""
    ]
    for script in scripts:
        assert not extract_js_redirections(script)


def test_html_comments():
    page = Html(
        """<!-- window.location = "http://perdu.com/secret"; -->""",
        "http://perdu.com/"
    )

    assert page.js_redirections == ["http://perdu.com/secret"]


def test_location_calls_templates_and_window_open_arguments():
    assert extract_js_redirections("window.location.replace('/a');") == ["/a"]
    assert extract_js_redirections('location.assign( "/b" )') == ["/b"]
    assert extract_js_redirections("top.location.href=`/c`;") == ["/c"]
    assert extract_js_redirections("window.open('/d', '_blank', 'width=1');") == ["/d"]


def test_location_calls_false_positives():
    for script in (
        "location.replace(target);",
        "location.assign('/a' + suffix);",
        "location = `/a${suffix}`;",
        "window.open(url, 'name');",
        "window.open('/a' + suffix, 'name');",
    ):
        assert not extract_js_redirections(script)


def test_js_parser_angular_malformed_port():
    # A JS file holding a template URL such as http://localhost:${port}/api must
    # not make the parser raise: the routes of the file are still extracted
    data = 'var api = "http://localhost:${port}/api"; var routes = [{path: "home"}];'
    links = JsParserAngular("http://perdu.com/app.js", data).get_links()
    assert "http://perdu.com/home" in links


@pytest.mark.parametrize("page", ["http://perdu.com/app.js", "http://127.0.0.1/app.js"])
def test_js_parser_angular_malformed_ipv6(page):
    # Same thing for a script that adds the brackets of an IPv6 address
    data = 'var api = "http://[" + address + "]/api"; var routes = [{path: "home"}];'
    assert JsParserAngular(page, data).get_links() == [page.replace("app.js", "home")]


def test_js_escaped_slashes():
    # json_encode writes every slash as \/ in a JS string: unescaping must
    # happen before the URL is resolved, or the first directory is taken
    # for a host
    cases = [
        (r'location="\/dir\/page.php";', "http://base.url/dir/page.php"),
        (r'location="\/\/other.url\/";', "http://other.url/"),
        (r'location="https:\/\/other.url\/";', "https://other.url/"),
        (r'location="/\\other.url/";', "http://other.url/"),
        (r'location.replace("\/dir\/page.php");', "http://base.url/dir/page.php"),
        (r'window.location.assign("https:\/\/other.url\/");', "https://other.url/"),
        (r'location.replace("/\\other.url/");', "http://other.url/"),
    ]
    for script, expected in cases:
        page = Html(f"<script>{script}</script>", "http://base.url/a/b")
        assert page.js_redirections == [expected]


@pytest.mark.parametrize(
    "text",
    [
        """<button onclick="location.href='/next.php'">Go</button>""",
        """<a onclick='window.location="/next.php"'>Go</a>""",
        """<script>location.href = "/next.php"</script>""",
        """location.href = "/next.php"\nvar done = true""",
        """window.location = `/next.php`\r\ninit()""",
    ],
)
def test_redirection_without_semicolon(text):
    assert extract_js_redirections(text) == ["/next.php"]


@pytest.mark.parametrize(
    "text",
    [
        """location.href = "/item/"\n    + item_id;""",
        """<a onclick="location.href='/item?id=' + id">""",
    ],
)
def test_truncated_concatenation_is_not_a_redirection(text):
    assert not extract_js_redirections(text)


@pytest.mark.parametrize(
    "text",
    [
        """<div data-location="Paris"\n     data-id="42">""",
        """<job-card :location="place"\n     class="x">""",
    ],
)
def test_html_attribute_is_not_a_redirection(text):
    assert not extract_js_redirections(text)


@pytest.mark.parametrize(
    "text",
    [
        """switch(a){case 1:location="/next.php";break}""",
        """a?b():location.href="/next.php";""",
        """switch (a) {\n  case 1: location = "/next.php"\n}""",
    ],
)
def test_redirection_after_a_colon(text):
    assert extract_js_redirections(text) == ["/next.php"]
