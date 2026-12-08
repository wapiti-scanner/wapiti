import respx2
import httpx2

from wapitiCore.net.crawler import Response


@respx2.mock
def test_json():
    url = "http://perdu.com/"
    respx2.get(url).mock(
        return_value=httpx2.Response(200, json={"key": "v4lu3"}, headers={"Content-Type": "application/json"})
    )

    resp = httpx2.get(url)
    page = Response(resp)

    assert page.json["key"] == "v4lu3"
