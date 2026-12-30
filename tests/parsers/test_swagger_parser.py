import json
from pathlib import Path

import pytest

import httpx
import respx

from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.parsers.swagger import Swagger
from wapitiCore.net import Request


@pytest.mark.asyncio
@respx.mock
async def test_swagger_parser_as_url_json():
    url = "http://petstore.swagger.io/v2/swagger.json"
    crawler_configuration = CrawlerConfiguration(Request("https://petstore.swagger.io/"), timeout=1)
    swagger = Swagger(
        swagger_url=url,
        base_url="https://petstore.swagger.io/",
        crawler_configuration=crawler_configuration
    )

    test_path = Path(__file__).parent / "data" / "petstore_20250320.json"
    with test_path.open(encoding="utf-8") as file_obj:
        respx.get(url).mock(return_value=httpx.Response(200, text=file_obj.read()))

    assert {
               "https://petstore.swagger.io/v2/pet",
               "https://petstore.swagger.io/v2/pet/findByStatus?status=available",
               "https://petstore.swagger.io/v2/pet/findByTags?tags=default",
               "https://petstore.swagger.io/v2/pet/1",
               "https://petstore.swagger.io/v2/pet/1/uploadImage",
               "https://petstore.swagger.io/v2/store/inventory",
               "https://petstore.swagger.io/v2/store/order",
               "https://petstore.swagger.io/v2/store/order/1",
               "https://petstore.swagger.io/v2/user",
               "https://petstore.swagger.io/v2/user/createWithArray",
               "https://petstore.swagger.io/v2/user/createWithList",
               "https://petstore.swagger.io/v2/user/logout",
               "https://petstore.swagger.io/v2/user/alice",
               "https://petstore.swagger.io/v2/user/login?username=alice&password=Letm3in_"
           } == {x.url for x in await swagger.get_requests()}


@pytest.mark.asyncio
@respx.mock
async def test_swagger_parser_as_url_yaml():
    url = "http://petstore.swagger.io/v2/swagger.yaml"
    crawler_configuration = CrawlerConfiguration(Request("https://petstore.swagger.io/"), timeout=1)
    swagger = Swagger(
        swagger_url=url,
        base_url="https://petstore.swagger.io/",
        crawler_configuration=crawler_configuration
    )

    test_path = Path(__file__).parent / "data" / "petstore_20250320.yaml"
    with test_path.open(encoding="utf-8") as file_obj:
        respx.get(url).mock(return_value=httpx.Response(200, text=file_obj.read()))

    assert {
               "https://petstore.swagger.io/v2/pet",
               "https://petstore.swagger.io/v2/pet/findByStatus?status=available",
               "https://petstore.swagger.io/v2/pet/findByTags?tags=default",
               "https://petstore.swagger.io/v2/pet/1",
               "https://petstore.swagger.io/v2/pet/1/uploadImage",
               "https://petstore.swagger.io/v2/store/inventory",
               "https://petstore.swagger.io/v2/store/order",
               "https://petstore.swagger.io/v2/store/order/1",
               "https://petstore.swagger.io/v2/user",
               "https://petstore.swagger.io/v2/user/createWithArray",
               "https://petstore.swagger.io/v2/user/createWithList",
               "https://petstore.swagger.io/v2/user/logout",
               "https://petstore.swagger.io/v2/user/alice",
               "https://petstore.swagger.io/v2/user/login?username=alice&password=Letm3in_"
           } == {x.url for x in await swagger.get_requests()}


@pytest.mark.asyncio
async def test_swagger_parser_as_file():
    swagger_path = Path(__file__).parent / "data" / "swagger.json"
    crawler_configuration = CrawlerConfiguration(Request("https://petstore.swagger.io/"), timeout=1)
    swagger = Swagger(
        swagger_url=str(swagger_path),
        base_url="https://petstore.swagger.io/",
        crawler_configuration=crawler_configuration
    )

    assert {
               "https://petstore.swagger.io/v2/pet",
               "https://petstore.swagger.io/v2/pet/findByStatus?status=available",
               "https://petstore.swagger.io/v2/pet/findByTags?tags=default",
               "https://petstore.swagger.io/v2/pet/1",
               "https://petstore.swagger.io/v2/pet/1/uploadImage",
               "https://petstore.swagger.io/v2/store/inventory",
               "https://petstore.swagger.io/v2/store/order",
               "https://petstore.swagger.io/v2/store/order/1",
               "https://petstore.swagger.io/v2/user",
               "https://petstore.swagger.io/v2/user/createWithArray",
               "https://petstore.swagger.io/v2/user/createWithList",
               "https://petstore.swagger.io/v2/user/logout",
               "https://petstore.swagger.io/v2/user/alice",
               "https://petstore.swagger.io/v2/user/login?username=alice&password=Letm3in_",
               'https://petstore.swagger.io/v2/v1.0/1/flavors?belongsTo=default'
           } == {x.url for x in await swagger.get_requests()}

    for request in await swagger.get_requests():
        if request.path == "https://petstore.swagger.io/v2/pet/1/uploadImage":
            assert request.post_params == [['additionalMetadata', 'default']]
            assert request.file_params == [['file', ('pix.gif', b'GIF89a', 'image/gif')]]


@pytest.mark.asyncio
async def test_swagger_file_yaml():
    swagger_path = Path(__file__).parent / "data" / "swagger.yaml"
    crawler_configuration = CrawlerConfiguration(Request("https://petstore.swagger.io/"), timeout=1)
    swagger = Swagger(
        swagger_url=str(swagger_path),
        base_url="https://petstore.swagger.io/",
        crawler_configuration=crawler_configuration,
    )

    assert {
               "https://petstore.swagger.io/v2/pet",
               "https://petstore.swagger.io/v2/pet/findByStatus?status=available",
               "https://petstore.swagger.io/v2/pet/findByTags?tags=default",
               "https://petstore.swagger.io/v2/pet/1",
               "https://petstore.swagger.io/v2/pet/1/uploadImage",
               "https://petstore.swagger.io/v2/store/inventory",
               "https://petstore.swagger.io/v2/store/order",
               "https://petstore.swagger.io/v2/store/order/1",
               "https://petstore.swagger.io/v2/user",
               "https://petstore.swagger.io/v2/user/createWithArray",
               "https://petstore.swagger.io/v2/user/createWithList",
               "https://petstore.swagger.io/v2/user/logout",
               "https://petstore.swagger.io/v2/user/alice",
               "https://petstore.swagger.io/v2/user/login?username=alice&password=Letm3in_"
           } == {x.url for x in await swagger.get_requests()}


@pytest.mark.asyncio
async def test_openapi_file():
    swagger_path = Path(__file__).parent / "data" / "openapi.json"
    crawler_configuration = CrawlerConfiguration(Request("https://petstore.swagger.io/"), timeout=1)
    swagger = Swagger(
        base_url="https://fake.openapi.fr",
        swagger_url=str(swagger_path),
        crawler_configuration=crawler_configuration,
    )

    request_delete = Request(
        "https://fake.openapi.fr/v1/AdministrationSettings/MailAccount?id=1",
        "DELETE",
        post_params="",
        file_params=[]
    )

    request_get = Request(
        "https://fake.openapi.fr/v1/AdministrationSettings/GroupUsers",
        "GET",
        post_params="",
        file_params=[]
    )

    params = '{"active": true, "userName": "default", "emailAddress": "default", "role": 0, "networksVisibility": {}}'
    request_patch = Request(
        "https://fake.openapi.fr/v1/AdministrationSettings/GroupUsers",
        "PATCH",
        post_params=params,
        file_params=[],
        enctype="application/json")

    request_post = Request(
        "https://fake.openapi.fr/v1/AdministrationSettings/GroupUsers?userId=1",
        "POST",
        post_params="",
        file_params=[]
    )

    params = '[{"active": true, "userName": "default", "emailAddress": "default", "role": 0, "networksVisibility": {}}]'
    request_put1 = Request(
        "https://fake.openapi.fr/v1/AdministrationSettings/GroupUsers",
        "PUT",
        post_params=params,
        file_params=[],
        enctype="application/json"
    )

    params = (
        '{"alarmState": "default", "confirmingUserName": "default", '
        '"confirmingDateTime": "2023-03-03T20:35:34.32", "confirmingNote": "default"}'
    )
    request_put2 = Request(
        "https://fake.openapi.fr/v1/Alarms/1",
        "PUT",
        post_params=params,
        file_params=[],
        enctype="application/json"
    )

    expected_requests = [request_delete, request_get, request_patch, request_post, request_put1, request_put2]
    obtained_requests = sorted(
        await swagger.get_requests(),
        key=lambda req: req.method + req.path + req.encoded_get_keys
    )

    assert expected_requests == obtained_requests


@pytest.mark.asyncio
async def test_openapi_yaml_file():
    swagger_path = Path(__file__).parent / "data" / "openapi.yaml"
    crawler_configuration = CrawlerConfiguration(Request("https://fake.openapi.fr"), timeout=1)
    swagger = Swagger(
        base_url="https://fake.openapi.fr",
        swagger_url=str(swagger_path),
        crawler_configuration=crawler_configuration
    )

    requests = await swagger.get_requests()
    assert {
               "https://fake.openapi.fr/",
               "https://fake.openapi.fr/eval?s=default",
               "https://fake.openapi.fr/help"
           } == {x.url for x in requests}

    assert dict(requests[1].headers) == {"x-auth-token": "default"}


@pytest.mark.asyncio
async def test_openapi3():
    swagger_path = Path(__file__).parent / "data" / "openapi3.yaml"
    crawler_configuration = CrawlerConfiguration(Request("https://fake.openapi.fr"), timeout=1)
    swagger = Swagger(
        base_url="https://fake.openapi.fr",
        swagger_url=str(swagger_path),
        crawler_configuration=crawler_configuration
    )

    assert {
               "https://fake.openapi.fr:8080/v1/pets?limit=1",
               "https://fake.openapi.fr:8080/v1/pets",
               "https://fake.openapi.fr:8080/v1/pets/1"
           } == {x.url for x in await swagger.get_requests()}


@pytest.mark.asyncio
@respx.mock
async def test_swagger_url_larger_than_the_limit(monkeypatch):
    # The URL may be served by the scanned target: its body is not read past MAX_SWAGGER_SIZE
    monkeypatch.setattr("wapitiCore.parsers.swagger.MAX_SWAGGER_SIZE", 1024)
    url = "http://petstore.swagger.io/v2/swagger.json"
    crawler_configuration = CrawlerConfiguration(Request("https://petstore.swagger.io/"), timeout=1)
    swagger = Swagger(
        swagger_url=url,
        base_url="https://petstore.swagger.io/",
        crawler_configuration=crawler_configuration
    )

    test_path = Path(__file__).parent / "data" / "petstore_20250320.json"
    with test_path.open(encoding="utf-8") as file_obj:
        content = file_obj.read()
    assert len(content) > 1024
    respx.get(url).mock(return_value=httpx.Response(200, text=content))

    with pytest.raises(RuntimeError, match="swagger file is larger than"):
        await swagger.get_requests()



@pytest.mark.parametrize(
    "url, data_file",
    [
        ("http://petstore.swagger.io/openapi", "petstore_20250320.json"),
        ("http://petstore.swagger.io/", "petstore_20250320.json"),
        ("http://petstore.swagger.io/api/spec", "petstore_20250320.yaml"),
    ],
)
@pytest.mark.asyncio
@respx.mock
async def test_swagger_url_without_extension(url, data_file):
    # The format is guessed from the content: the parser needs a file extension
    crawler_configuration = CrawlerConfiguration(Request("https://petstore.swagger.io/"), timeout=1)
    swagger = Swagger(swagger_url=url, base_url="https://petstore.swagger.io/", crawler_configuration=crawler_configuration)

    test_path = Path(__file__).parent / "data" / data_file
    respx.get(url).mock(return_value=httpx.Response(200, text=test_path.read_text(encoding="utf-8")))

    requests = await swagger.get_requests()
    assert "https://petstore.swagger.io/v2/store/inventory" in {request.url for request in requests}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "item_type, expected",
    [("integer", "1"), ("number", "1.0"), ("boolean", "true"), ("string", "default")]
)
@pytest.mark.parametrize("location", ["header", "query", "path"])
async def test_array_parameter(tmp_path, location, item_type, expected):
    swagger_path = tmp_path / "openapi.json"
    swagger_path.write_text(json.dumps({
        "openapi": "3.0.0",
        "info": {"title": "test", "version": "1"},
        "paths": {
            "/items/{x-ids}": {
                "get": {
                    "parameters": [{
                        "name": "x-ids",
                        "in": location,
                        "required": True,
                        "schema": {"type": "array", "items": {"type": item_type}}
                    }],
                    "responses": {"200": {"description": "OK"}}
                }
            }
        }
    }), encoding="utf-8")
    base_url = "https://fake.openapi.fr/"

    request, = await Swagger(str(swagger_path), base_url, CrawlerConfiguration(Request(base_url))).get_requests()

    if location == "header":
        assert request.headers["x-ids"] == expected
    elif location == "query":
        assert request.get_params == [["x-ids", expected]]
    else:
        assert request.path == f"https://fake.openapi.fr/items/{expected}"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "schema, expected",
    [
        # YAML reads an unquoted date as a date object
        ("{type: array, items: {type: string, format: date, default: 2024-01-01}}", "2024-01-01"),
        ("{type: array, items: {type: array, items: {type: string, default: 2024-01-01}}}", '["2024-01-01"]'),
        ("{type: array, items: {type: array, items: {type: integer}}}", "[1]"),
        # Nothing is known about the items
        ("{type: array}", "default"),
        ("{type: array, items: {}}", "default"),
    ]
)
@pytest.mark.parametrize("location", ["header", "query"])
async def test_array_parameter_in_yaml(tmp_path, location, schema, expected):
    swagger_path = tmp_path / "openapi.yaml"
    swagger_path.write_text(f"""
openapi: 3.0.0
info: {{title: test, version: "1"}}
paths:
  /items:
    get:
      parameters:
        - {{name: x-ids, in: {location}, schema: {schema}}}
      responses: {{"200": {{description: OK}}}}
""", encoding="utf-8")
    base_url = "https://fake.openapi.fr/"

    request, = await Swagger(str(swagger_path), base_url, CrawlerConfiguration(Request(base_url))).get_requests()

    if location == "header":
        assert request.headers["x-ids"] == expected
    else:
        assert request.get_params == [["x-ids", expected]]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "schema, expected",
    [
        ({"type": "string", "enum": ["available", "pending"]}, "available"),
        ({"type": "integer", "enum": [10, 20]}, "10"),
        ({"type": "boolean", "enum": [False, True]}, "false"),
        ({"type": "string", "const": "only"}, "only"),
        # What FastAPI generates for an Enum parameter, and for an optional one
        ({"$ref": "#/components/schemas/Status"}, "available"),
        ({"anyOf": [{"$ref": "#/components/schemas/Status"}, {"type": "null"}]}, "available"),
        # A nullable enum still has to send one of its real values
        ({"type": ["string", "null"], "enum": [None, "available"]}, "available"),
    ]
)
async def test_parameter_with_accepted_values(tmp_path, schema, expected):
    swagger_path = tmp_path / "openapi.json"
    swagger_path.write_text(json.dumps({
        "openapi": "3.0.0",
        "info": {"title": "test", "version": "1"},
        "paths": {
            "/items": {
                "get": {
                    "parameters": [{"name": "status", "in": "query", "schema": schema}],
                    "responses": {"200": {"description": "OK"}}
                }
            }
        },
        "components": {
            "schemas": {
                "Status": {"type": "string", "enum": ["available", "pending"]}
            }
        }
    }), encoding="utf-8")
    base_url = "https://fake.openapi.fr/"

    request, = await Swagger(str(swagger_path), base_url, CrawlerConfiguration(Request(base_url))).get_requests()

    assert request.get_params == [["status", expected]]


@pytest.mark.asyncio
async def test_optional_text_parameter_keeps_name_based_value(tmp_path):
    # FastAPI's Optional[str]: no accepted values to pick from, so the parameter
    # name should still give a fitting example instead of plain "default"
    swagger_path = tmp_path / "openapi.json"
    swagger_path.write_text(json.dumps({
        "openapi": "3.0.0",
        "info": {"title": "test", "version": "1"},
        "paths": {
            "/items": {
                "get": {
                    "parameters": [{
                        "name": "email",
                        "in": "query",
                        "schema": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                    }],
                    "responses": {"200": {"description": "OK"}}
                }
            }
        },
    }), encoding="utf-8")
    base_url = "https://fake.openapi.fr/"

    request, = await Swagger(str(swagger_path), base_url, CrawlerConfiguration(Request(base_url))).get_requests()

    assert request.get_params == [["email", "wapiti2021@mailinator.com"]]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name, schema, expected",
    [
        ("X-City", {"type": "string", "default": "Orl\u00e9ans"}, (b"X-City", b"Orl\xc3\xa9ans")),
        ("X-City", {"type": "string", "default": "\u6771\u4eac"}, (b"X-City", b"\xe6\x9d\xb1\xe4\xba\xac")),
        (
            "X-City",
            {"type": "array", "items": {"type": "string", "enum": ["Orl\u00e9ans"]}},
            (b"X-City", b"Orl\xc3\xa9ans"),
        ),
        ("X-City", {"type": "string", "enum": ["Orl\u00e9ans", "Paris"]}, (b"X-City", b"Orl\xc3\xa9ans")),
        # Lone surrogate: valid in JSON, but not in UTF-8
        ("X-City", {"type": "string", "default": "a\ud800"}, (b"X-City", b"a\xed\xa0\x80")),
        # Such a name can't be sent, but the other requests can
        ("X-Cit\u00e9", {"type": "string", "default": "Paris"}, (b"X-Cit\xc3\xa9", b"Paris")),
        ("X-City", {"type": "string", "default": "Paris"}, (b"X-City", b"Paris")),
    ]
)
async def test_non_ascii_header_parameter(tmp_path, name, schema, expected):
    """A header which is not ASCII must not prevent the import of the other requests"""
    swagger_path = tmp_path / "openapi.json"
    swagger_path.write_text(json.dumps({
        "openapi": "3.0.0",
        "info": {"title": "test", "version": "1"},
        "paths": {
            "/items": {"get": {"parameters": [{"name": name, "in": "header", "schema": schema}]}},
            "/other": {"get": {}},
        }
    }), encoding="utf-8")
    base_url = "https://fake.openapi.fr/"

    requests = await Swagger(str(swagger_path), base_url, CrawlerConfiguration(Request(base_url))).get_requests()

    assert [request.path for request in requests] == [base_url + "items", base_url + "other"]
    assert requests[0].headers.raw == [expected]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "base_url, servers, expected",
    [
        # The server being scanned is taken, not the last one in alphabetical order
        (
            "http://127.0.0.1:8000/",
            ["http://127.0.0.1:8000/v1", "https://api.example.com/v1"],
            "http://127.0.0.1:8000/v1/items",
        ),
        ("https://fake.openapi.fr/", ["https://api.example.com", "/v2"], "https://fake.openapi.fr/v2/items"),
        ("http://fake.openapi.fr/", ["http://fake.openapi.fr", "https://fake.openapi.fr"], "http://fake.openapi.fr/items"),
        (
            "http://fake.openapi.fr/v1/",
            ["http://fake.openapi.fr/v1", "http://fake.openapi.fr/v2"],
            "http://fake.openapi.fr/v1/items",
        ),
        # The target URL may lack the final slash: /v10 is not under /v1
        (
            "http://fake.openapi.fr/v1",
            ["http://fake.openapi.fr/v1", "http://fake.openapi.fr/v10"],
            "http://fake.openapi.fr/v1/items",
        ),
        ("https://fake.openapi.fr/", ["//fake.openapi.fr/v3"], "https://fake.openapi.fr/v3/items"),
        # Several relative servers: the first in alphabetical order, as before
        ("http://127.0.0.1/", ["/v2", "/v1"], "http://127.0.0.1/v1/items"),
        # A server which can't be parsed doesn't prevent the use of the others
        ("http://127.0.0.1/", ["http://127.0.0.1/v1", "https://[{ipv6}]/"], "http://127.0.0.1/v1/items"),
        ("http://127.0.0.1/", ["http://127.0.0.1/v1", "//[{ipv6}]/"], "http://127.0.0.1/v1/items"),
        # None of the servers is the target
        ("http://127.0.0.1/", ["https://a.example.com", "https://b.example.com"], "https://b.example.com/items"),
        # The default port is the same server, in the file as in the target URL
        ("http://h.test/", ["http://h.test:80/v1", "https://prod.test/v1"], "http://h.test/v1/items"),
        ("https://h.test/", ["http://h.test/v1", "https://h.test:443/v1"], "https://h.test/v1/items"),
        ("http://h.test:80/", ["http://h.test/v1", "https://prod.test/v1"], "http://h.test/v1/items"),
        # A server which can't be parsed is never the one used, even listed first
        ("http://127.0.0.1/", ["https://10.0.0.1", "https://[{ipv6}]/"], "https://10.0.0.1/items"),
    ]
)
async def test_server_matching_the_target(tmp_path, base_url, servers, expected):
    swagger_path = tmp_path / "openapi.json"
    swagger_path.write_text(json.dumps({
        "openapi": "3.0.0",
        "info": {"title": "test", "version": "1"},
        "servers": [{"url": server} for server in servers],
        "paths": {"/items": {"get": {}}},
    }), encoding="utf-8")

    request, = await Swagger(str(swagger_path), base_url, CrawlerConfiguration(Request(base_url))).get_requests()

    assert request.url == expected
