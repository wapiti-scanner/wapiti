from pathlib import Path

import pytest

from wapitiCore.parsers.html_parser import Html

LOGIN_URL = "http://perdu.com/login"

# Named controls stay in document order whatever the nameless decorations around them.
USER_FIELD = '<input type="text" name="username" value="u1">'
PASSWORD_FIELD = '<input type="password" name="password" value="p1">'
HIDDEN_FIELD = '<input type="hidden" name="csrf" value="tok-42">'
SUBMIT_FIELD = '<input type="submit" name="commit" value="Sign in">'
NAMELESS_CONTROLS = (
    '<input type="hidden">'
    '<input type="checkbox" checked>'
    '<input type="text" value="decorative">'
)

EXPECTED_PARAMS = [
    ["csrf", "tok-42"],
    ["username", "u1"],
    ["password", "p1"],
    ["commit", "Sign in"],
]

LOGIN_FORMS = {
    "clean": HIDDEN_FIELD + USER_FIELD + PASSWORD_FIELD + SUBMIT_FIELD,
    "nameless-before": NAMELESS_CONTROLS + HIDDEN_FIELD + USER_FIELD + PASSWORD_FIELD + SUBMIT_FIELD,
    "nameless-between": HIDDEN_FIELD + USER_FIELD + NAMELESS_CONTROLS + PASSWORD_FIELD + SUBMIT_FIELD,
    "nameless-after": HIDDEN_FIELD + USER_FIELD + PASSWORD_FIELD + SUBMIT_FIELD + NAMELESS_CONTROLS,
}


def _login_form_page(method: str, fields: str) -> Html:
    body = f'<html><body><form action="/login" method="{method}">{fields}</form></body></html>'
    return Html(body, LOGIN_URL)


def test_forms():
    fixture = Path(__file__).parent / "data" / "forms.html"
    with fixture.open() as data_body:
        url = "http://perdu.com/"
        page = Html(data_body.read(), url)
        count = 0
        form_action = False

        for form in page.iter_forms():
            for form_request in form.to_requests():
                count += 1

                if form_request.file_path == "/get_form":
                    assert form_request.method == "GET"
                    assert form_request.url == "http://perdu.com/get_form?name=default"
                    assert form_request.referer == "http://perdu.com/"
                    assert len(form_request.get_params) == 1
                    assert not form_request.post_params
                    assert not form_request.file_params
                    assert not form_request.is_multipart
                elif form_request.file_path == "/post_select.php":
                    assert form_request.method == "POST"
                    assert form_request.get_params == [["id", "3"]]
                    assert form_request.post_params == [["fname", "Smith"], ["csrf", "9877665"], ["carlist", "volvo"]]
                    assert form_request.url == "http://perdu.com/post_select.php?id=3"
                    assert not form_request.is_multipart
                    assert not form_request.file_params
                elif form_request.file_path == "/fields.php":
                    assert form_request.method == "POST"
                    assert not form_request.is_multipart
                    assert len([gender[1] for gender in form_request.post_params if gender[0] == "gender"]) == 1

                    assert dict(form_request.post_params) == {
                        "vehicle1": "car",
                        "vehicle2": "boat",
                        "color": "#bada55",
                        "date": "2023-03-03",
                        "datetime": "2023-03-03T20:35:34.32",
                        "datetime-local": "2023-03-03T22:41",
                        "email": "wapiti2021@mailinator.com",
                        "file": "pix.gif",
                        "gender": "female",  # taking the selected one if any
                        "hidden": "default",
                        "image.x": "1",
                        "image.y": "1",
                        "month": "2023-03",
                        "number": "1337",
                        "password": "Letm3in_",
                        "radio": "on",
                        "range": "37",
                        "search": "default",
                        "submit": "submit",
                        "tel": "0606060606",
                        "text": "default",
                        "textarea": "Hi there!",
                        "time": "13:37",
                        "url": "https://wapiti-scanner.github.io/",
                        "week": "2019-W24"
                    }
                elif form_request.file_path == "/upload.php":
                    assert form_request.is_multipart
                    assert not form_request.post_params
                    assert form_request.file_params == [["file", ("pix.gif", b"GIF89a", "image/gif")]]
                elif form_request.file_path == "/alt.php":
                    form_action = True
                elif form_request.file_path == "/upload_empty_value.php":
                    assert form_request.file_params == [["file", ("pix.gif", b"GIF89a", "image/gif")]]
                elif form_request.file_path == "/select_no_defaults.php":
                    items = dict(form_request.post_params)
                    assert items["choices"] == "3rd_choice"
                else:
                    # Form with no action set
                    assert form_request.file_path == "/"

        assert count == 9
        assert form_action


def test_email_input():
    url = "http://perdu.com/"
    body = """<html>
    <body>
    <form method="POST">
    <input type="text" name="email_address" />
    </form>
    </body>
    </html>
    """
    page = Html(body, url)

    form = next(page.iter_forms())
    request = form.to_requests()[0]
    assert "@" in request.post_params[0][1]


def test_button_without_value():
    url = "https://crazyandthebrains.net/"
    body = """<html>
    <body>
        <form method="POST" action="/post">
            <input type=text name="text" /><br />
            <button name="btn" type=submit>submit</button>
        </form>
    """

    page = Html(body, url)

    request = next(page.iter_forms()).to_requests()[0]
    assert request.post_params == [["text", "default"], ["btn", ""]]


def test_wordpress_comment_form():
    # Given a form with either non-editable (hidden) fields but default values
    # or fields we autofill
    # or fields with a required attribute
    url = "http://wordpress.com/"
    body = """
    <form action="http://wordpress.com/wp-comments-post.php" method="post" id="commentform" novalidate>
      <textarea id="comment" name="comment" required></textarea>
      <input id="author" name="author" type="text" value="" autocomplete="name" required />
      <input id="email" name="email" type="email" value="" autocomplete="email" required />
      <input id="url" name="url" type="url" value="" autocomplete="url" />
      <input id="wp-comment-cookies-consent" name="wp-comment-cookies-consent" type="checkbox" value="yes" />
      <input name="submit" type="submit" id="submit"  value="Post Comment" />
      <input type='hidden' name='comment_post_ID' value='4' id='comment_post_ID' />
      <input type='hidden' name='comment_parent' id='comment_parent' value='0' />
    </form>
    """

    # When we extract forms
    page = Html(body, url)
    form = next(page.iter_forms())
    request = form.to_requests()[0]
    # We expect all fields to have values (no empty string)
    assert all(value for _, value in request.post_params)


@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("case", sorted(LOGIN_FORMS))
def test_login_form_indexes_match_request_params(method: str, case: str):
    """Returned indexes must address the same named inputs used to build Request parameters."""
    login_form, username_idx, password_idx = _login_form_page(method, LOGIN_FORMS[case]).find_login_form()

    assert login_form is not None
    assert login_form.method == method
    assert login_form.file_path == "/login"

    params = login_form.get_params if method == "GET" else login_form.post_params
    unused_params = login_form.post_params if method == "GET" else login_form.get_params
    assert params == EXPECTED_PARAMS
    assert unused_params == []

    assert (username_idx, password_idx) == (1, 2)
    assert 0 <= username_idx < len(params)
    assert 0 <= password_idx < len(params)
    assert params[username_idx] == ["username", "u1"]
    assert params[password_idx] == ["password", "p1"]


def test_nameless_identity_and_password_inputs_are_not_indexed():
    """A nameless email/password pair must not hide a properly named login pair."""
    fields = (
        '<input type="email">'
        '<input type="password">'
        '<input type="text" name="username" value="u1">'
        '<input type="password" name="password" value="p1">'
    )
    login_form, username_idx, password_idx = _login_form_page("POST", fields).find_login_form()

    assert login_form is not None
    assert login_form.post_params == [["username", "u1"], ["password", "p1"]]
    assert (username_idx, password_idx) == (0, 1)
    assert 0 <= username_idx < len(login_form.post_params)
    assert 0 <= password_idx < len(login_form.post_params)


def test_form_with_only_nameless_identity_fields_is_not_a_login_form():
    """Nameless identity/password controls alone must not make a form a login form."""
    fields = (
        '<input type="email">'
        '<input type="password">'
        '<input type="text" name="search" value="q">'
    )
    assert _login_form_page("POST", fields).find_login_form() == (None, 0, 0)


@pytest.mark.parametrize(
    "enctype, expected",
    [
        (None, "application/x-www-form-urlencoded"),
        ("application/json", "application/x-www-form-urlencoded"),
        ("text/xml", "application/x-www-form-urlencoded"),
        ("", "application/x-www-form-urlencoded"),
        (" Multipart/Form-Data ", "multipart/form-data"),
        ("text/plain", "text/plain"),
    ],
)
def test_form_enctype_is_the_one_a_browser_uses(enctype, expected):
    attribute = "" if enctype is None else f' enctype="{enctype}"'
    body = (
        f'<html><body><form action="/api" method="POST"{attribute}>'
        f'{USER_FIELD}{PASSWORD_FIELD}</form></body></html>'
    )
    page = Html(body, LOGIN_URL)

    request = next(page.iter_forms()).to_requests()[0]
    assert request.enctype == expected
    login_request, _, _ = page.find_login_form()
    assert login_request.enctype == expected


def test_json_enctype_form_is_sent_urlencoded():
    body = (
        '<html><body><form action="/api" method="post" enctype="application/json">'
        '<input name="user" value="bob"></form></body></html>'
    )
    request = next(Html(body, LOGIN_URL).iter_forms()).to_requests()[0]

    assert not request.is_json
    assert request.body == "user=bob"


def test_get_form_has_no_enctype():
    body = '<html><body><form action="/search" enctype="multipart/form-data"><input name="q"></form></body></html>'
    request = next(Html(body, LOGIN_URL).iter_forms()).to_requests()[0]

    assert request.method == "GET"
    assert not request.is_multipart


@pytest.mark.parametrize(
    "action",
    ["javascript:void(0)", "mailto:contact@perdu.com", "ftp://perdu.com/", "http://perdu.com:abc/login"],
)
def test_form_whose_action_cannot_be_requested_gives_no_request(action):
    body = (
        f'<html><body><form action="{action}" method="POST">{USER_FIELD}{PASSWORD_FIELD}'
        '<button formaction="/other">Go</button></form></body></html>'
    )
    page = Html(body, LOGIN_URL)

    form = next(page.iter_forms())
    # The form is still listed (a passive module checks the page it is on), it just cannot be submitted to its action
    assert form.action == ""
    assert [request.url for request in form.to_requests()] == ["http://perdu.com/other"]
    assert page.find_login_form() == (None, 0, 0)


def test_login_form_with_an_unusable_action_does_not_hide_the_next_one():
    body = (
        f'<html><body><form action="javascript:login()">{USER_FIELD}{PASSWORD_FIELD}</form>'
        f'<form action="/login" method="POST">{USER_FIELD}{PASSWORD_FIELD}</form></body></html>'
    )
    login_form, _, _ = Html(body, LOGIN_URL).find_login_form()

    assert login_form.url == "http://perdu.com/login"
    assert login_form.method == "POST"


def test_select_options_without_value_attribute_use_their_text():
    """<option>Red</option> submits "Red": the parameter must not be left out of the request."""
    body = (
        '<form method="POST" action="/search">'
        '<select name="color"><option selected>\n  Dark   red </option><option>Blue</option></select>'
        '<select name="size"><option>S<option>M</select>'
        '</form>'
    )
    request = next(Html(body, LOGIN_URL).iter_forms()).to_requests()[0]

    assert request.post_params == [["color", "Dark red"], ["size", "M"]]


def test_disabled_select_options_without_value_attribute_are_not_submitted():
    """Browsers never submit a disabled option, such as a "Choose..." placeholder."""
    body = (
        '<form method="POST" action="/search">'
        '<select name="p"><option selected disabled>Choose...</option><option value="1">One</option></select>'
        '<select name="q"><option value="1">One</option><option disabled>Sold out</option></select>'
        '</form>'
    )
    request = next(Html(body, LOGIN_URL).iter_forms()).to_requests()[0]

    assert request.post_params == [["p", "1"], ["q", "1"]]


def test_multiple_select_sends_every_selected_option():
    """A browser sends each selected option of a multiple select, as one parameter each."""
    body = (
        '<form method="POST" action="/search">'
        '<select name="tags" multiple>'
        '<option value="a" selected>A</option><option value="b">B</option>'
        '<option selected>C</option><option value="d" selected>D</option>'
        '</select>'
        '<select name="empty" multiple><option value="x">X</option><option value="y">Y</option></select>'
        '</form>'
    )
    request = next(Html(body, LOGIN_URL).iter_forms()).to_requests()[0]

    # The multiple select without a selected option keeps a value, so it stays attacked
    assert request.post_params == [["tags", "a"], ["tags", "C"], ["tags", "d"], ["empty", "y"]]


def _params_by_action(body: str) -> dict:
    page = Html(f"<html><body>{body}</body></html>", LOGIN_URL)
    return {request.path: request.post_params for form in page.iter_forms() for request in form.to_requests()}


def test_controls_elsewhere_in_the_page_belong_to_the_form_they_name():
    """As in browsers: https://html.spec.whatwg.org/multipage/form-control-infrastructure.html#form-owner"""
    params = _params_by_action(
        '<input name="before" value="1" form="f">'
        '<form action="/f" method="post" id="f"><input name="inside" value="2"></form>'
        '<select name="choice" form="f"><option value="3"></select>'
        '<textarea name="text" form="f">4</textarea>'
        '<input type="radio" name="radio" value="5" form="f">'
        '<button name="go" value="6" form="f" formaction="/other">Go</button>'
        '<input name="nowhere" value="7">'
    )
    expected = [
        ["inside", "2"], ["before", "1"], ["radio", "5"], ["go", "6"], ["choice", "3"], ["text", "4"]
    ]
    assert params == {"http://perdu.com/f": expected, "http://perdu.com/other": expected}


def test_control_in_a_form_naming_another_one_only_belongs_to_that_one():
    params = _params_by_action(
        '<form action="/a" method="post" id="a"><input name="x" value="1"><input name="y" value="2" form="b">'
        '<input name="z" value="3" form="a"><input name="last" value="4"></form>'
        '<form action="/b" method="post" id="b"><input name="w" value="5"></form>'
        '<form action="/c" method="post" id="b"><input name="v" value="6"></form>'
    )
    assert params == {
        "http://perdu.com/a": [["x", "1"], ["z", "3"], ["last", "4"]],
        "http://perdu.com/b": [["w", "5"], ["y", "2"]],
        "http://perdu.com/c": [["v", "6"]],
    }


@pytest.mark.parametrize(
    "body",
    [
        # Nothing but the hidden field is inside the form
        f'<form action="/login" method="post" id="f">{HIDDEN_FIELD}</form>'
        '<input name="username" value="u1" form="f"><input type="password" name="password" value="p1" form="f">'
        '<button name="commit" value="Sign in" form="f">Sign in</button>',
        # The fields of another form in the middle of the login form
        '<form id="search"></form>'
        f'<form action="/login" method="post">{HIDDEN_FIELD}<input name="username" form="search">'
        f'<button name="q" form="search">Search</button>{USER_FIELD}{PASSWORD_FIELD}{SUBMIT_FIELD}</form>',
    ],
)
def test_login_form_has_the_controls_naming_it(body):
    login_form, username_idx, password_idx = Html(body, LOGIN_URL).find_login_form()

    assert login_form.url == "http://perdu.com/login"
    assert login_form.post_params == EXPECTED_PARAMS
    assert (username_idx, password_idx) == (1, 2)


@pytest.mark.parametrize("form_attribute", ["missing", "", "div"])
def test_control_naming_no_form_stays_in_the_form_around_it(form_attribute):
    """Browsers don't submit it, but the parameter may exist."""
    params = _params_by_action(
        '<div id="div"></div><form action="/a" method="post" id="">'
        f'<input name="x" value="1" form="{form_attribute}"></form>'
        f'<input name="y" value="2" form="{form_attribute}">'
    )
    assert params == {"http://perdu.com/a": [["x", "1"]]}


def test_fields_sharing_a_name_keep_their_own_value():
    """A hidden field doubling a checkbox, or an array of fields: each one sends its own value."""
    body = (
        '<form method="POST" action="/save">'
        '<input type="hidden" name="remember" value="0"><input type="checkbox" name="remember" value="1">'
        '<input type="hidden" name="id[]" value="10"><input type="hidden" name="id[]" value="20">'
        '</form>'
    )
    request = next(Html(body, LOGIN_URL).iter_forms()).to_requests()[0]

    assert request.post_params == [["remember", "0"], ["remember", "1"], ["id[]", "10"], ["id[]", "20"]]


@pytest.mark.parametrize(
    "buttons, expected",
    [
        ('<button name="login">Sign in</button>', [["login", ""]]),
        ('<button type="submit" name="do" value="login">Sign in</button><button name="do" value="reset">R</button>',
         [["do", "login"]]),
        ('<button type="button" name="show">Show</button><button name="login" value="1">Sign in</button>',
         [["login", "1"]]),
        # The form is submitted by its first submit button: the next one is not sent
        ('<input type="submit" value="Sign in"><button name="register">Register</button>', []),
    ],
)
def test_login_form_sends_its_submit_button(buttons, expected):
    """Servers often check which button was used, as with PHP isset($_POST['login'])."""
    body = f'<form action="/login" method="POST">{USER_FIELD}{PASSWORD_FIELD}{buttons}</form>'
    login_form, _, _ = Html(body, LOGIN_URL).find_login_form()

    assert login_form.post_params == [["username", "u1"], ["password", "p1"]] + expected


@pytest.mark.parametrize(
    "field, expected",
    [
        ('<select name="domain"><option value="1">One</option><option value="2" selected>Two</option></select>', ["2"]),
        ('<select name="domain"><option disabled>Choose...</option><option>One</option><option>Two</option></select>',
         ["One"]),
        ('<select name="domain" multiple><option selected>A</option><option selected>B</option><option>C</option>'
         '</select>', ["A", "B"]),
        ('<select name="domain"><optgroup disabled><option value="x">X</option></optgroup>'
         '<optgroup><option value="a">A</option></optgroup></select>', ["a"]),
        # A browser sends nothing here, but the application probably needs a value
        ('<select name="domain"><option disabled selected>Choose</option><option>One</option></select>', ["One"]),
        ('<select name="domain"></select>', []),
        ('<input type="radio" name="domain" value="1"><input type="radio" name="domain" value="2" checked>'
         '<input type="radio" name="domain" value="3">', ["2"]),
        # An unchecked group or an unchecked checkbox is sent: the application may ask for it
        ('<input type="radio" name="domain" value="1"><input type="radio" name="domain" value="2">', ["1", "2"]),
        ('<input type="checkbox" name="domain" value="yes">', ["yes"]),
        ('<input type="checkbox" name="domain">', ["on"]),
    ],
)
def test_login_form_sends_the_other_fields(field, expected):
    """A login form often has more to choose, such as a domain or a language."""
    body = f'<form action="/login" method="POST">{field}{USER_FIELD}{PASSWORD_FIELD}{SUBMIT_FIELD}</form>'
    login_form, username_idx, password_idx = Html(body, LOGIN_URL).find_login_form()

    assert login_form.post_params == [["domain", value] for value in expected] + EXPECTED_PARAMS[1:]
    assert login_form.post_params[username_idx] == ["username", "u1"]
    assert login_form.post_params[password_idx] == ["password", "p1"]


def test_login_form_sends_the_other_fields_naming_it():
    """The select fields and the radio buttons may be elsewhere in the page than their form."""
    body = (
        f'<form action="/login" method="POST" id="f">{USER_FIELD}{PASSWORD_FIELD}'
        '<input type="radio" name="lang" value="en"></form>'
        '<select name="domain" form="f"><option>One</option><option selected>Two</option></select>'
        '<input type="radio" name="lang" value="fr" form="f" checked>'
    )
    login_form, username_idx, password_idx = Html(body, LOGIN_URL).find_login_form()

    assert login_form.post_params == [["username", "u1"], ["password", "p1"], ["domain", "Two"], ["lang", "fr"]]
    assert (username_idx, password_idx) == (0, 1)
