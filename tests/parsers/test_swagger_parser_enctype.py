import json
from pathlib import Path

import pytest

from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.parsers.swagger import Swagger
from wapitiCore.net import Request


@pytest.mark.asyncio
async def test_swagger_urlencoded():
    swagger_path = Path(__file__).parent / "data" / "urlencoded.yaml"
    crawler_configuration = CrawlerConfiguration(Request("https://petstore.swagger.io/"), timeout=1)
    swagger = Swagger(
        swagger_url=str(swagger_path),
        base_url="https://petstore.swagger.io/",
        crawler_configuration=crawler_configuration
    )

    requests = await swagger.get_requests()
    assert len(requests) == 1
    login_request = requests[0]

    assert login_request.post_params == [['username', 'default'], ['password', 'Letm3in_']]
    assert login_request.enctype == "application/x-www-form-urlencoded"


@pytest.mark.asyncio
async def test_swagger_multipart_file_upload():
    swagger_path = Path(__file__).parent / "data" / "swagger.json"
    crawler_configuration = CrawlerConfiguration(Request("https://petstore.swagger.io/"), timeout=1)
    swagger = Swagger(
        swagger_url=str(swagger_path),
        base_url="https://petstore.swagger.io/",
        crawler_configuration=crawler_configuration
    )

    requests = await swagger.get_requests()
    upload_request = requests[0]

    assert upload_request.url == "https://petstore.swagger.io/v2/pet/1/uploadImage"
    assert upload_request.file_params == [['file', ('pix.gif', b'GIF89a', 'image/gif')]]
    assert upload_request.post_params == [['additionalMetadata', 'default']]
    assert upload_request.enctype == "multipart/form-data"


@pytest.mark.asyncio
async def test_swagger_json_enctype():
    swagger_path = Path(__file__).parent / "data" / "openapi.json"
    crawler_configuration = CrawlerConfiguration(Request("https://petstore.swagger.io/"), timeout=1)
    swagger = Swagger(
        swagger_url=str(swagger_path),
        base_url="https://fake.openapi.fr/",
        crawler_configuration=crawler_configuration
    )

    requests = await swagger.get_requests()
    put_alarm = requests[0]

    assert put_alarm.method == "PUT"
    assert put_alarm.url == "https://fake.openapi.fr/v1/Alarms/1"
    assert put_alarm.enctype == "application/json"


async def get_request_with_body(tmp_path, content, schemas=None):
    swagger_path = tmp_path / "openapi.json"
    swagger_path.write_text(json.dumps({
        "openapi": "3.0.0",
        "info": {"title": "test", "version": "1"},
        "paths": {
            "/upload": {
                "post": {"requestBody": {"content": content}, "responses": {"200": {"description": "OK"}}}
            }
        },
        "components": {"schemas": schemas or {}}
    }), encoding="utf-8")
    base_url = "https://fake.openapi.fr/"
    request, = await Swagger(str(swagger_path), base_url, CrawlerConfiguration(Request(base_url))).get_requests()
    return request


UPLOAD_SCHEMA = {
    "type": "object",
    "properties": {
        "title": {"type": "string"},
        "size": {"type": "integer"},
        "tags": {"type": "array", "items": {"type": "string"}},
        "avatar": {"type": "string", "format": "binary"},
        "photos": {"type": "array", "items": {"type": "string", "format": "binary"}},
    }
}
GIF = ("pix.gif", b"GIF89a", "image/gif")


@pytest.mark.asyncio
@pytest.mark.parametrize("schema", [UPLOAD_SCHEMA, {"$ref": "#/components/schemas/Upload"}])
async def test_openapi3_multipart(tmp_path, schema):
    request = await get_request_with_body(
        tmp_path, {"multipart/form-data": {"schema": schema}}, {"Upload": UPLOAD_SCHEMA}
    )

    assert request.method == "POST"
    assert request.enctype == "multipart/form-data"
    assert request.post_params == [["title", "default"], ["size", "1"], ["tags", "default"]]
    assert request.file_params == [["avatar", GIF], ["photos", GIF]]


@pytest.mark.asyncio
async def test_openapi3_multipart_without_file(tmp_path):
    schema = {"type": "object", "properties": {"title": {"type": "string"}}}
    request = await get_request_with_body(tmp_path, {"multipart/form-data": {"schema": schema}})

    assert request.enctype == "multipart/form-data"
    assert request.post_params == [["title", "default"]]
    assert request.file_params == []


@pytest.mark.asyncio
@pytest.mark.parametrize("other", ["multipart/form-data", "application/x-www-form-urlencoded"])
async def test_openapi3_last_media_type_is_used(tmp_path, other):
    schema = {"type": "object", "properties": {"title": {"type": "string"}}}
    json_type = "application/json"

    request = await get_request_with_body(tmp_path, {other: {"schema": schema}, json_type: {"schema": schema}})
    assert request.enctype == json_type
    assert request.post_params == '{"title": "default"}'

    request = await get_request_with_body(tmp_path, {json_type: {"schema": schema}, other: {"schema": schema}})
    assert request.enctype == other
    assert request.post_params == [["title", "default"]]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "schema",
    [
        {"$ref": "#/components/schemas/File"},
        {"$ref": "#/components/schemas/Files"},
        {"type": "array", "items": {"$ref": "#/components/schemas/File"}},
        # FastAPI 0.140: UploadFile, then Optional[UploadFile]
        {"type": "string", "contentMediaType": "application/octet-stream"},
        {"anyOf": [{"type": "string", "contentMediaType": "application/octet-stream"}, {"type": "null"}]},
    ]
)
async def test_openapi3_file_schemas(tmp_path, schema):
    schemas = {
        "File": {"type": "string", "format": "binary"},
        "Files": {"type": "array", "items": {"$ref": "#/components/schemas/File"}},
    }
    body_schema = {"type": "object", "properties": {"file": schema}}
    request = await get_request_with_body(tmp_path, {"multipart/form-data": {"schema": body_schema}}, schemas)

    assert request.enctype == "multipart/form-data"
    assert request.post_params == []
    assert request.file_params == [["file", GIF]]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "schema, expected",
    [
        # Text for the server
        ({"type": "string", "format": "byte"}, "d2FwaXRp"),
        ({"type": "boolean"}, "true"),
        ({"type": "object", "properties": {"a": {"type": "integer"}}}, '{"a": 1}'),
        # Nothing is known about the value. YAML reads an empty entry as null.
        (None, "default"),
        ({}, "default"),
        ({"type": "array"}, "default"),
        ({"type": "array", "items": None}, "default"),
        ({"$ref": "#/components/schemas/Missing"}, "default"),
    ]
)
async def test_openapi3_multipart_text_fields(tmp_path, schema, expected):
    body_schema = {"type": "object", "properties": {"field": schema}}
    request = await get_request_with_body(tmp_path, {"multipart/form-data": {"schema": body_schema}})

    assert request.post_params == [["field", expected]]
    assert request.file_params == []


@pytest.mark.asyncio
@pytest.mark.parametrize("schema", [{"type": "object"}, {"type": "string"}, {}])
async def test_openapi3_multipart_fields_are_not_sent_with_another_type(tmp_path, schema):
    request = await get_request_with_body(
        tmp_path,
        {"multipart/form-data": {"schema": UPLOAD_SCHEMA}, "application/x-www-form-urlencoded": {"schema": schema}}
    )

    assert request.enctype == "application/x-www-form-urlencoded"
    assert not request.post_params
    assert not request.file_params
