import pytest

from wapitiCore.attack.attack import Mutator, XXEUploadMutator
from wapitiCore.attack.mod_upload import UploadMutator
from wapitiCore.net import Request
from wapitiCore.model import PayloadInfo, str_to_payloadinfo


def test_mutations():
    req = Request(
        "http://perdu.com/page.php",
        method="POST",
        get_params=[["p", "login.php"]],
        post_params=[["user", "admin"], ["password", "letmein"]],
        file_params=[["file", ("pix.gif", b"GIF89a", "image/gif")]]
    )
    mutator = Mutator()

    count = 0
    for __ in mutator.mutate(req, str_to_payloadinfo(["INJECT"])):
        count += 1
    assert count == 4

    mutator = Mutator()
    count = 0
    for __ in mutator.mutate(req, str_to_payloadinfo(["PAYLOAD_1", "PAYLOAD_2", "PAYLOAD_3"])):
        count += 1
    assert count == 12

    mutator = Mutator(methods="G")
    count = 0
    for __ in mutator.mutate(req, str_to_payloadinfo(["PAYLOAD_1", "PAYLOAD_2", "PAYLOAD_3"])):
        count += 1
    assert count == 3

    mutator = Mutator(methods="P")
    count = 0
    for __ in mutator.mutate(req, str_to_payloadinfo(["PAYLOAD_1", "PAYLOAD_2", "PAYLOAD_3"])):
        count += 1
    assert count == 6

    mutator = Mutator(methods="PF")
    count = 0
    for __ in mutator.mutate(req, str_to_payloadinfo(["PAYLOAD_1", "PAYLOAD_2", "PAYLOAD_3"])):
        count += 1
    assert count == 9

    mutator = Mutator(parameters=["user", "file"])
    count = 0
    for __ in mutator.mutate(req, str_to_payloadinfo(["PAYLOAD_1", "PAYLOAD_2", "PAYLOAD_3"])):
        count += 1
    assert count == 6

    mutator = Mutator(skip={"p"})
    count = 0
    for __ in mutator.mutate(req, str_to_payloadinfo(["PAYLOAD_1", "PAYLOAD_2", "PAYLOAD_3"])):
        count += 1
    assert count == 9

    # JSESSIONID is marked as annoying parameter
    req2 = Request(
        "http://perdu.com/page.php",
        method="POST",
        get_params=[["JSESSIONID", "deadbeef"]],
        post_params=[["user", "admin"], ["password", "letmein"]],
        file_params=[["file", ("pix.gif", b"GIF89a", "image/gif")]]
    )
    mutator = Mutator()
    count = 0
    for __ in mutator.mutate(req2, str_to_payloadinfo(["INJECT"])):
        count += 1
    assert count == 3

    # Inject into query string. Will only work if method is GET without any parameter
    req3 = Request("http://perdu.com/page.php")
    mutator = Mutator(qs_inject=True)
    count = 0
    for __ in mutator.mutate(req3, str_to_payloadinfo(["PAYLOAD_1", "PAYLOAD_2"])):
        count += 1
    assert count == 2


def test_missing_value():
    req2 = Request(
        "http://perdu.com/directory/?high=tone",
    )
    # Filename of the target URL should be injected, but it is missing here, we should not raise a mutation
    mutator = Mutator()
    count = 0
    for __ in mutator.mutate(req2, str_to_payloadinfo(["[FILE_NAME]::$DATA"])):
        count += 1
    assert count == 0


def test_body_given_as_a_string_is_not_encoded_twice():
    # --data, the raw login form and the Nikto database give the body already encoded
    request = Request("http://perdu.com/login", method="POST", post_params="user=a%26b&comment=a+b")
    assert request.post_params == [["user", "a&b"], ["comment", "a b"]]
    assert request.body == request.encoded_data == "user=a%26b&comment=a+b"

    mutator = Mutator()
    bodies = [mutated.body for mutated, *__ in mutator.mutate(request, str_to_payloadinfo(["x y"]))]
    assert bodies == ["user=x+y&comment=a+b", "user=a%26b&comment=x+y"]


def test_only_the_attacked_parameter_changes_on_the_wire():
    # Broken on purpose or unusual encoding: the parameters that are not attacked must be sent as they were given
    request = Request(
        "http://perdu.com/a/../page.php?x=%E9&y=a+b&&z=%ZZ;w=1&flag",
        method="POST",
        post_params="u=a%20b&&v=%C0%AE&t=1",
    )
    mutator = Mutator()
    mutated = [evil for evil, *__ in mutator.mutate(request, str_to_payloadinfo(["' or/1 #"]))]

    assert [(evil.target, evil.body) for evil in mutated] == [
        (b"/a/../page.php?x=%27%20or%2F1%20%23&y=a+b&&z=%ZZ;w=1&flag", "u=a%20b&&v=%C0%AE&t=1"),
        (b"/a/../page.php?x=%E9&y=%27%20or%2F1%20%23&&z=%ZZ;w=1&flag", "u=a%20b&&v=%C0%AE&t=1"),
        (b"/a/../page.php?x=%E9&y=a+b&&z=%27%20or%2F1%20%23;w=1&flag", "u=a%20b&&v=%C0%AE&t=1"),
        (b"/a/../page.php?x=%E9&y=a+b&&z=%ZZ;w=%27%20or%2F1%20%23&flag", "u=a%20b&&v=%C0%AE&t=1"),
        (b"/a/../page.php?x=%E9&y=a+b&&z=%ZZ;w=1&flag=%27%20or%2F1%20%23", "u=a%20b&&v=%C0%AE&t=1"),
        (b"/a/../page.php?x=%E9&y=a+b&&z=%ZZ;w=1&flag", "u=%27+or%2F1+%23&&v=%C0%AE&t=1"),
        (b"/a/../page.php?x=%E9&y=a+b&&z=%ZZ;w=1&flag", "u=a%20b&&v=%27+or%2F1+%23&t=1"),
        (b"/a/../page.php?x=%E9&y=a+b&&z=%ZZ;w=1&flag", "u=a%20b&&v=%C0%AE&t=%27+or%2F1+%23"),
    ]
    # The attack modules read the payload back in the decoded view
    assert mutated[1].get_params[1] == ["y", "' or/1 #"]
    assert mutated[6].post_params[1] == ["v", "' or/1 #"]
    assert all(evil.method == "POST" and evil.enctype == request.enctype for evil in mutated)


def test_query_string_is_kept_when_the_body_is_attacked():
    json_request = Request(
        "http://perdu.com/api?x=a+b&y=%ZZ", method="POST", post_params='{"k": "v"}', enctype="application/json"
    )
    mutated = [evil for evil, *__ in Mutator(methods="P").mutate(json_request, str_to_payloadinfo(["zz"]))]
    assert [(evil.target, evil.body) for evil in mutated] == [(b"/api?x=a+b&y=%ZZ", '{"k": "zz"}')]
    assert mutated[0].is_json

    upload = Request(
        "http://perdu.com/up?x=a+b&y=%ZZ",
        method="POST",
        post_params=[["a", "b c"]],
        file_params=[["file", ("pix.gif", b"GIF89a", "image/gif")]],
    )
    mutated = [evil for evil, *__ in Mutator(methods="F").mutate(upload, str_to_payloadinfo(["zz"]))]
    assert len(mutated) == 1
    assert mutated[0].target == b"/up?x=a+b&y=%ZZ"
    assert mutated[0].post_params == [["a", "b c"]]
    assert mutated[0].file_params == [["file", ("zz", b"GIF89a", "image/gif")]]


def test_file_without_mime_type():
    # The persister gives back a file without MIME type as (filename, content)
    upload = Request(
        "http://perdu.com/up",
        method="POST",
        enctype="multipart/form-data",
        post_params=[["a", "b"]],
        file_params=[["file", ("pix.gif", b"GIF89a")]],
    )
    mutated = [evil for evil, *__ in Mutator(methods="F").mutate(upload, str_to_payloadinfo(["[VALUE].bak"]))]
    assert len(mutated) == 1
    assert mutated[0].file_params == [["file", ("pix.gif.bak", b"GIF89a")]]


def test_requests_built_from_lists_are_mutated_as_before():
    request = Request(
        "http://perdu.com/page.php",
        method="POST",
        get_params=[["a", "b c"], ["flag", None]],
        post_params=[["u", "a b"]],
        referer="http://perdu.com/",
        link_depth=3,
    )
    mutated = [evil for evil, *__ in Mutator().mutate(request, str_to_payloadinfo(["x y"]))]
    assert [(evil.target, evil.body) for evil in mutated] == [
        (b"/page.php?a=x%20y&flag", "u=a+b"),
        (b"/page.php?a=b%20c&flag=x%20y", "u=a+b"),
        (b"/page.php?a=b%20c&flag", "u=x+y"),
    ]
    assert all(evil.referer == "http://perdu.com/" and evil.link_depth == 3 for evil in mutated)


def test_payload_encoding_policy():
    payloads = [
        PayloadInfo(payload="a b'%2e"),
        PayloadInfo(payload="..%c0%af&dbg=1", encoding="raw"),
        PayloadInfo(payload="a b'", encoding="double"),
    ]

    # Query string and body given as such
    request = Request("http://perdu.com/p?x=%E9&y=1", method="POST", post_params="u=a+b&v=1")
    mutated = [evil for evil, *__ in Mutator(parameters=["y", "v"]).mutate(request, payloads)]
    assert [(evil.target, evil.body) for evil in mutated] == [
        (b"/p?x=%E9&y=a%20b%27%252e", "u=a+b&v=1"),
        (b"/p?x=%E9&y=..%c0%af&dbg=1", "u=a+b&v=1"),
        (b"/p?x=%E9&y=a%2520b%2527", "u=a+b&v=1"),
        (b"/p?x=%E9&y=1", "u=a+b&v=a+b%27%252e"),
        (b"/p?x=%E9&y=1", "u=a+b&v=..%c0%af&dbg=1"),
        (b"/p?x=%E9&y=1", "u=a+b&v=a%2520b%2527"),
    ]

    # Parameters given as lists: same bytes for the payload
    request = Request(
        "http://perdu.com/p", method="POST", get_params=[["y", "1"]], post_params=[["u", "a b"], ["v", "1"]]
    )
    mutated = [evil for evil, *__ in Mutator(parameters=["y", "v"]).mutate(request, payloads)]
    assert [(evil.target, evil.body) for evil in mutated] == [
        (b"/p?y=a%20b%27%252e", "u=a+b&v=1"),
        (b"/p?y=..%c0%af&dbg=1", "u=a+b&v=1"),
        (b"/p?y=a%2520b%2527", "u=a+b&v=1"),
        (b"/p?y=1", "u=a+b&v=a+b%27%252e"),
        (b"/p?y=1", "u=a+b&v=..%c0%af&dbg=1"),
        (b"/p?y=1", "u=a+b&v=a%2520b%2527"),
    ]

    # Whole query string injection
    request = Request("http://perdu.com/p")
    mutated = [evil for evil, *__ in Mutator(qs_inject=True).mutate(request, payloads)]
    assert [evil.target for evil in mutated] == [b"/p?a%20b%27%252e", b"/p?..%c0%af&dbg=1", b"/p?a%2520b%2527"]

    # A multipart field is not percent-encoded: the payload is sent as it is, whatever it asks
    request = Request(
        "http://perdu.com/p",
        method="POST",
        post_params=[["v", "1"]],
        file_params=[["f", ("a.txt", b"x", "text/plain")]],
    )
    mutated = [evil for evil, *__ in Mutator(methods="P").mutate(request, payloads)]
    assert [evil.post_params for evil in mutated] == [[["v", "a b'%2e"]], [["v", "..%c0%af&dbg=1"]], [["v", "a b'"]]]


def test_unknown_payload_encoding_is_refused():
    request = Request("http://perdu.com/p?y=1")
    with pytest.raises(ValueError):
        list(Mutator().mutate(request, [PayloadInfo(payload="x", encoding="base64")]))


def test_upload_mutators_keep_the_rest_of_the_request():
    request = Request(
        "http://perdu.com/a/../up.php?x=a+b&y=%ZZ",
        method="POST",
        post_params=[["tag", "a b"]],
        file_params=[["doc", ("cv.pdf", b"%PDF", "application/pdf")], ["pix", ("a.gif", b"GIF89a", "image/gif")]],
        referer="http://perdu.com/",
        link_depth=2,
    )

    mutated = list(XXEUploadMutator(parameters=["pix"]).mutate(request, str_to_payloadinfo(["<a/>"])))
    assert mutated
    for evil, parameter, __ in mutated:
        assert parameter.name == "pix"
        assert evil.target == b"/a/../up.php?x=a+b&y=%ZZ"
        assert evil.is_multipart and evil.method == "POST"
        assert evil.post_params == [["tag", "a b"]]
        assert evil.file_params[0] == ["doc", ("cv.pdf", b"%PDF", "application/pdf")]
        assert evil.file_params[1][1][1:] == (b"<a/>", "text/xml")
        assert evil.referer == "http://perdu.com/" and evil.link_depth == 2

    mutated = list(UploadMutator(skip={"pix"}).mutate(request))
    assert mutated
    for evil, parameter, __ in mutated:
        assert parameter.name == "doc"
        assert evil.target == b"/a/../up.php?x=a+b&y=%ZZ"
        assert evil.post_params == [["tag", "a b"]]
        assert evil.file_params[1] == ["pix", ("a.gif", b"GIF89a", "image/gif")]
        assert evil.file_params[0][1][2] == "image/png"
    # The original request is left untouched
    assert request.file_params[0] == ["doc", ("cv.pdf", b"%PDF", "application/pdf")]


@pytest.mark.parametrize(
    "request_to_mutate",
    [
        Request("http://perdu.com/?a=one&b=two&c=three"),
        Request("http://perdu.com/", post_params=[["a", "one"], ["b", "two"], ["c", "three"]]),
        Request(
            "http://perdu.com/", post_params='{"a": "one", "b": "two", "c": "three"}',
            enctype="application/json", method="POST"
        ),
        Request(
            "http://perdu.com/", post_params="<r><a>one</a><b>two</b><c>three</c></r>",
            enctype="text/xml", method="POST"
        ),
    ],
    ids=["query string", "form", "json", "xml"]
)
def test_each_parameter_gets_its_own_value(request_to_mutate):
    # The payloads are given as a list, like mod_sql does: the placeholder was filled once for all,
    # in the list itself, and every parameter got the value of the first one
    payloads = [PayloadInfo(payload="[VALUE]'"), PayloadInfo(payload="x[VALUE]")]
    found = [info.payload for __, __, info in Mutator().mutate(request_to_mutate, payloads)]

    assert found == ["one'", "xone", "two'", "xtwo", "three'", "xthree"]
    assert [info.payload for info in payloads] == ["[VALUE]'", "x[VALUE]"]
