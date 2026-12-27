import httpx2

from wapitiCore.net.response import Response


def make_response(body: bytes) -> Response:
    return Response(
        httpx2.Response(
            200,
            headers={"content-type": "application/json"},
            content=body,
            request=httpx2.Request("GET", "http://perdu.com/"),
        )
    )


def test_json_nested_thousands_of_times_is_none():
    # The target chooses the body: the RecursionError of the JSON decoder must not escape
    assert make_response(b"[" * 200_000 + b"]" * 200_000).json is None


def test_json_falls_back_to_python_literals():
    assert make_response(b"{'a': 1}").json == {"a": 1}
    assert make_response(b"not json").json is None


def test_invalid_python_literals_are_none():
    # Thousands of unary operators: RecursionError, then MemoryError (parser stack overflow) in literal_eval
    assert make_response(b"-" * 3000 + b"1").json is None
    assert make_response(b"-" * 200_000 + b"1").json is None
    assert make_response(b"1" + b"+1" * 3000).json is None
    # A list as a dictionary key or a set item: TypeError
    assert make_response(b"{[1]: 2}").json is None
    assert make_response(b"{[1]}").json is None
