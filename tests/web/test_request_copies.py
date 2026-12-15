from copy import deepcopy

import pytest

from wapitiCore.net import Request
from wapitiCore.attack.attack import Mutator, PayloadInfo
from wapitiCore.net.web import _replace_pair_value, copy_params, parse_qsl, parse_urlencoded_body


@pytest.mark.parametrize(
    "params",
    [
        [],
        [["a", "b"], ["c", None], ["d", ""]],
        [["a", 1], ["b", 1.5], ["c", True], ["d", b"bytes"]],
        # Files: the value is a tuple or a list (name, content, MIME type)
        [["file", ("a.txt", b"data")], ["other", ["b.txt", b"data", "text/plain"]]],
        [["a", [["nested"], {"key": ["value"]}]], ("tuple", ["list"])],
        ["a", ["b", "c"]],
        "a raw body",
        None,
    ],
    ids=["empty", "form", "scalars", "files", "nested", "mixed", "string", "none"]
)
def test_copy_params_gives_what_deepcopy_gives(params):
    copied = copy_params(params)
    assert copied == deepcopy(params)
    assert isinstance(copied, type(params))


def test_copy_params_shares_no_list():
    params = [["a", "b"], ["file", ["a.txt", b"data"]], ["deep", [["x"]]]]
    copied = copy_params(params)
    copied[0][1] = "changed"
    copied[1][1][0] = "changed"
    copied[2][1][0][0] = "changed"
    copied.append(["new", "one"])
    assert params == [["a", "b"], ["file", ["a.txt", b"data"]], ["deep", [["x"]]]]


def test_request_does_not_share_its_parameters():
    get_params, post_params = [["a", "b"]], [["c", "d"]]
    file_params = [["file", ["a.txt", b"data"]]]
    request = Request("http://perdu.com/", get_params=get_params, post_params=post_params, file_params=file_params)

    get_params[0][1] = post_params[0][1] = file_params[0][1][0] = "changed"
    request.get_params[0][1] = request.post_params[0][1] = request.file_params[0][1][0] = "changed"
    assert request.get_params == [["a", "b"]]
    assert request.post_params == [["c", "d"]]
    assert request.file_params == [["file", ["a.txt", b"data"]]]


@pytest.mark.parametrize(
    "request_to_hash",
    [
        Request("http://perdu.com/dir/page.php?a=b&c=d", post_params=[["e", "f"], ["g", None]]),
        Request("http://perdu.com/up.php?x=1", post_params=[["a", "b"]], file_params=[["file", ("a.txt", b"data")]]),
        Request("http://perdu.com/api?a=b", post_params='{"a": 1}', enctype="application/json", method="POST"),
        Request("http://perdu.com/", get_params=[["a", "b"]], method="PUT"),
    ],
    ids=["form", "files", "json", "put"]
)
def test_hash_with_params(request_to_hash):
    # The mutators ask for the hash of the request holding a marker in the place of a value: it has to be
    # the hash of the request they used to build
    get_params, post_params = request_to_hash.get_params, request_to_hash.post_params
    file_params = request_to_hash.file_params
    assert request_to_hash.hash_with_params(get_params, post_params, file_params) == hash(request_to_hash)

    get_params[0][1] = "__PAYLOAD__"
    built = Request(
        request_to_hash.path, method=request_to_hash.method, get_params=get_params, post_params=post_params,
        file_params=file_params, enctype=request_to_hash.enctype
    )
    assert request_to_hash.hash_with_params(get_params, post_params, file_params) == hash(built)
    assert hash(built) != hash(request_to_hash)


@pytest.mark.parametrize("situation", ["GET", "POST", "FILE"])
def test_with_param_leaves_the_request_as_it_is(situation):
    request = Request(
        "http://perdu.com/", get_params=[["a", "b"], ["c", "d"]], post_params=[["e", "f"], ["g", "h"]],
        file_params=[["file", ("a.txt", b"data")], ["other", ("b.txt", b"data")]]
    )
    value = ("evil.php", b"data") if situation == "FILE" else "evil"
    mutated = request.with_param(situation, 1, value)

    assert request.get_params == [["a", "b"], ["c", "d"]]
    assert request.post_params == [["e", "f"], ["g", "h"]]
    assert request.file_params == [["file", ("a.txt", b"data")], ["other", ("b.txt", b"data")]]
    changed = {"GET": mutated.get_params, "POST": mutated.post_params, "FILE": mutated.file_params}[situation]
    assert changed[1][1] == value
    # The new request has its own lists
    changed[0][1] = "changed"
    assert request.with_param(situation, 1, value) == mutated


def test_parsers_only_decode_what_needs_it():
    assert parse_qsl("a=b&c;d=&=e&&f=g+h&i%20j=%41%zz&k=l=m") == [
        ("a", "b"), ("c", None), ("d", ""), ("", "e"), ("f", "g h"), ("i j", "A%zz"), ("k", "l=m")
    ]
    assert parse_urlencoded_body("a=b&c;d=&=e&&f=g+h&i%20j=%41%zz&k") == [
        ["a", "b"], ["c;d", ""], ["", "e"], ["f", "g h"], ["i j", "A%zz"], ["k", None]
    ]


def test_copy_params_shares_nothing_through_other_containers():
    params = [["a", ("tuple", ["list"])], ["b", {"key": ["value"]}], ["c", bytearray(b"data")]]
    copied = copy_params(params)
    copied[0][1][1].append("changed")
    copied[1][1]["key"].append("changed")
    copied[2][1].extend(b"changed")
    assert params == [["a", ("tuple", ["list"])], ["b", {"key": ["value"]}], ["c", bytearray(b"data")]]

    as_tuple = (["a", ["b"]],)
    copied = copy_params(as_tuple)
    copied[0][1].append("changed")
    assert as_tuple == (["a", ["b"]],)


def test_copy_params_copies_a_repeated_list_each_time():
    # The one difference with deepcopy(), which would keep both rows as the same list
    row = ["a", "1"]
    copied = copy_params([row, row])
    copied[0][1] = "changed"
    assert copied == [["a", "changed"], ["a", "1"]]


def test_hash_tells_methods_apart_and_ignores_file_content():
    file_params = [["file", ("a.txt", b"data")]]
    request = Request("http://perdu.com/", post_params=[["a", "b"]], file_params=file_params, method="POST")
    as_put = Request("http://perdu.com/", post_params=[["a", "b"]], file_params=file_params, method="PUT")
    assert hash(request) != hash(as_put)
    assert request.hash_with_params([], [["a", "b"]], file_params) != as_put.hash_with_params(
        [], [["a", "b"]], file_params
    )

    other_content = [["file", ("a.txt", b"something else")]]
    other_name = [["file", ("b.txt", b"data")]]
    assert request.hash_with_params([], [["a", "b"]], other_content) == hash(request)
    assert request.hash_with_params([], [["a", "b"]], other_name) != hash(request)


def test_with_param_when_files_are_not_given_as_a_list():
    request = Request("http://perdu.com/", post_params=[["x", "y"]], file_params=(["f", ("a.txt", b"d")],))
    mutated = request.with_param("FILE", 0, ("e.php", b"x"))
    assert mutated.file_params == [["f", ("e.php", b"x")]]

    mutated = request.with_param("POST", 0, "evil")
    mutated.file_params_ref[0][1] = "changed"
    assert request.file_params == (["f", ("a.txt", b"d")],)


def test_request_copies_parameters_that_are_not_a_list():
    get_params, file_params = (["a", "b"],), (["f", ("a.txt", b"d")],)
    request = Request("http://perdu.com/", get_params=get_params, post_params=[["x", "y"]], file_params=file_params)
    get_params[0][1] = file_params[0][1] = "changed"
    assert request.get_params == (["a", "b"],)
    assert request.file_params == (["f", ("a.txt", b"d")],)


def test_mutator_attacks_each_file_field():
    request = Request(
        "http://perdu.com/", post_params=[["a", "b"]],
        file_params=[["first", ("a.txt", b"data")], ["second", ("b.txt", b"data")]]
    )

    def payloads(_, __):
        yield PayloadInfo(payload="evil")

    mutated_requests = [(parameter.name, mutated) for mutated, parameter, __ in Mutator().mutate(request, payloads)]
    assert [name for name, __ in mutated_requests] == ["a", "first", "second"]
    assert mutated_requests[1][1].file_params[0][1][0] == "evil"
    assert mutated_requests[2][1].file_params[1][1][0] == "evil"
    assert mutated_requests[2][1].file_params[0][1][0] == "a.txt"


def test_parse_qsl_decodes_names_and_follows_encoding_and_errors():
    assert parse_qsl("a+b=1&c%20d=2") == [("a b", "1"), ("c d", "2")]
    assert parse_qsl("a=%e9&%e9=b", encoding="latin-1") == [("a", "é"), ("é", "b")]
    assert parse_qsl("a=%e9") == [("a", "\ufffd")]
    with pytest.raises(UnicodeDecodeError):
        parse_qsl("a=%e9", errors="strict")
    with pytest.raises(UnicodeDecodeError):
        parse_qsl("%e9=a", errors="strict")


def test_replace_pair_value_only_splits_on_the_given_separators():
    assert _replace_pair_value("a=1;b=2&c=3", "&", 1, "x") == "a=1;b=2&c=x"
    assert _replace_pair_value("a=1;b=2&c=3", "&;", 1, "x") == "a=1;b=x&c=3"
    assert _replace_pair_value("a=1|b=2&c=3", "|", 1, "x") == "a=1|b=x"
