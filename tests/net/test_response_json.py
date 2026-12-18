import httpx

from wapitiCore.net.response import Response


def make_response(body: bytes) -> Response:
    return Response(
        httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=body,
            request=httpx.Request("GET", "http://perdu.com/"),
        )
    )


def test_json_nested_thousands_of_times_is_none():
    # The target chooses the body: the RecursionError of the JSON decoder must not escape
    assert make_response(b"[" * 200_000 + b"]" * 200_000).json is None


def test_json_falls_back_to_python_literals():
    assert make_response(b"{'a': 1}").json == {"a": 1}
    assert make_response(b"not json").json is None
