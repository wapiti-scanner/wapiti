import xml.etree.ElementTree as ET

import httpx2
import pytest
import respx2

from wapitiCore.attack.attack import Mutator, Parameter, ParameterSituation
from wapitiCore.model import PayloadInfo, str_to_payloadinfo
from wapitiCore.mutation.xml_mutator import (
    MAX_DEPTH, InjectionKind, escape, find_injectable, is_valid_xml_text, set_item
)
from wapitiCore.net import Request
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net.crawler import AsyncCrawler

NASTY_VALUE = "a<b>&\"'\r\n\t]]>é\U0001f600 --"

SOAP_BODY = (
    '<?xml version="1.0" encoding="ISO-8859-1"?>\n'
    '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" '
    'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:m="urn:shop">\n'
    "  <soap:Body>\n"
    '    <m:order id="12" xsi:type="m:Order" xml:lang="en">\n'
    "      <m:user>bob &amp; alice</m:user>\n"
    "      <m:note/>\n"
    '      <m:coupon xsi:nil="true"/>\n'
    "      <m:item sku='A1'>first</m:item>\n"
    "      <m:item sku='B2'>second</m:item>\n"
    "    </m:order>\n"
    "  </soap:Body>\n"
    "</soap:Envelope>"
)


def paths(body):
    return [point.path for point in find_injectable(body)]


@pytest.mark.parametrize(
    "body, expected",
    [
        ["<a>hello</a>", [("a", InjectionKind.TEXT, "hello")]],
        ["<a/>", [("a", InjectionKind.EMPTY_TAG, "")]],
        ["<a />", [("a", InjectionKind.EMPTY_TAG, "")]],
        ["<a></a>", [("a", InjectionKind.TEXT, "")]],
        ["<a><b>1</b><c>2</c></a>", [("a/b", InjectionKind.TEXT, "1"), ("a/c", InjectionKind.TEXT, "2")]],
        # an element that has child elements is not a value, even with text around them
        ["<a>text<b>1</b>tail</a>", [("a/b", InjectionKind.TEXT, "1")]],
        # attributes come before the content of their element, whatever the quote
        [
            """<a x="1" y = '2'><b z="3"/></a>""",
            [
                ("a@x", InjectionKind.ATTRIBUTE, "1"),
                ("a@y", InjectionKind.ATTRIBUTE, "2"),
                ("a/b@z", InjectionKind.ATTRIBUTE, "3"),
                ("a/b", InjectionKind.EMPTY_TAG, ""),
            ],
        ],
        # entities, character references and CDATA sections are resolved in the value
        ["<a>1 &lt; 2 &#65;<![CDATA[<x>]]></a>", [("a", InjectionKind.TEXT, "1 < 2 A<x>")]],
        ['<a x="&quot;&amp;"/>', [("a@x", InjectionKind.ATTRIBUTE, '"&'), ("a", InjectionKind.EMPTY_TAG, "")]],
        # a comment is not a child element
        ["<a><!-- nothing --></a>", [("a", InjectionKind.TEXT, "")]],
        # only the first of the siblings that share a name, with everything below it
        [
            '<l><i n="1"><v>a</v></i><o>x</o><i n="2"><v>b</v></i></l>',
            [("l/i@n", InjectionKind.ATTRIBUTE, "1"), ("l/i/v", InjectionKind.TEXT, "a"), ("l/o", InjectionKind.TEXT, "x")],
        ],
        # the same name under another parent is another value
        [
            "<l><a><v>1</v></a><b><v>2</v></b></l>",
            [("l/a/v", InjectionKind.TEXT, "1"), ("l/b/v", InjectionKind.TEXT, "2")],
        ],
        ["<a>é</a>", [("a", InjectionKind.TEXT, "é")]],
    ],
)
def test_find_injectable(body, expected):
    assert [(point.path, point.kind, point.value) for point in find_injectable(body)] == expected


@pytest.mark.parametrize(
    "body",
    [
        "",
        "hello",
        '{"a": 1}',
        "<a><b></a>",
        "<a>1</a><b>2</b>",
        "<a>\x00</a>",
        "<a>\udc80</a>",
    ],
)
def test_not_xml(body):
    assert find_injectable(body) == []


def test_soap_document():
    assert paths(SOAP_BODY) == [
        "soap:Envelope/soap:Body/m:order@id",
        "soap:Envelope/soap:Body/m:order/m:user",
        "soap:Envelope/soap:Body/m:order/m:note",
        "soap:Envelope/soap:Body/m:order/m:item@sku",
        "soap:Envelope/soap:Body/m:order/m:item",
    ]


def test_xsi_prefix_is_resolved():
    # The attributes of XML Schema instance are found whatever the prefix, and "xsi" alone means nothing
    body = (
        '<a xmlns:i="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsi="urn:mine">'
        '<b i:nil="true"/><c i:nil="false" i:type="t"/><d xsi:nil="true"/><e nil="true"/>'
        "</a>"
    )
    assert paths(body) == ["a/c", "a/d@xsi:nil", "a/d", "a/e@nil", "a/e"]


def test_xsi_prefix_ends_with_its_element():
    # t means XML Schema instance in b only: in c it is a namespace of the application
    body = (
        '<a><b xmlns:t="http://www.w3.org/2001/XMLSchema-instance" t:nil="true"/>'
        '<c xmlns:t="urn:shop" t:nil="true" t:code="X1">v</c><d t:nil="true"/></a>'
    )
    assert paths(body) == ["a/c@t:nil", "a/c@t:code", "a/c", "a/d@t:nil", "a/d"]

    # a prefix taken away from XML Schema instance gets it back after the element
    body = (
        '<a xmlns:t="http://www.w3.org/2001/XMLSchema-instance">'
        '<b xmlns:t="urn:shop" t:nil="true"><e t:nil="true"/></b><c t:nil="true"/><d t:type="x"/></a>'
    )
    assert paths(body) == ["a/b@t:nil", "a/b/e@t:nil", "a/b/e", "a/d"]


def test_xsi_namespace_is_compared_once_decoded():
    body = '<a xmlns:xsi="http://www.w3.org/2001/XMLSchema-inst&#97;nce"><b xsi:nil="true"/><c/></a>'
    assert paths(body) == ["a/c"]


def test_nested_elements():
    def nested(depth):
        return "".join(f"<e{i}>" for i in range(depth)) + "x" + "".join(f"</e{i}>" for i in reversed(range(depth)))

    points = find_injectable(nested(MAX_DEPTH))
    assert [point.path for point in points] == ["/".join(f"e{i}" for i in range(MAX_DEPTH))]
    # Deeper than that the document is left alone, whatever the depth (memory must not blow up)
    assert find_injectable(nested(MAX_DEPTH + 1)) == []
    assert find_injectable("<a>" * 200000 + "</a>" * 200000) == []


def test_attributes_given_by_a_dtd():
    # Default attributes do not stand in the tag: they must not shift the values of the ones that do
    body = (
        '<!DOCTYPE a [<!ATTLIST a first CDATA "default" x CDATA #IMPLIED last CDATA #FIXED "fixed">]>'
        '<a x="1" y="2">t</a>'
    )
    points = find_injectable(body)
    assert [(point.path, point.value) for point in points] == [("a@x", "1"), ("a@y", "2"), ("a", "t")]
    assert set_item(body, points[1], "new").endswith('<a x="1" y="new">t</a>')


@pytest.mark.parametrize(
    "body, path, expected",
    [
        # a byte order mark, line breaks inside a tag
        ["\ufeff<a\r\n  x = '1'\r\n>t</a>", "a@x", "\ufeff<a\r\n  x = 'INJECT'\r\n>t</a>"],
        ["\ufeff<a\r\n  x = '1'\r\n>t</a>", "a", "\ufeff<a\r\n  x = '1'\r\n>INJECT</a>"],
        # what looks like the end of the tag inside a value
        ["""<a x="1>" y='/>' z="'">t</a>""", "a@z", """<a x="1>" y='/>' z="INJECT">t</a>"""],
        ["""<a x="1>" y='/>' z="'">t</a>""", "a", """<a x="1>" y='/>' z="'">INJECT</a>"""],
        # what looks like tags in a comment or a processing instruction
        ["<a><!-- <b>1</b> --><?php <c>2</c> ?><d>3</d></a>", "a/d", "<a><!-- <b>1</b> --><?php <c>2</c> ?><d>INJECT</d></a>"],
        # characters outside the basic plane count for one in the string, four in what expat reads
        ["<a>\U0001f600<b x='é' y='1'/></a>", "a/b@y", "<a>\U0001f600<b x='é' y='INJECT'/></a>"],
        ["<a>\U0001f600<b x='é' y='1'/></a>", "a/b", "<a>\U0001f600<b x='é' y='1'>INJECT</b></a>"],
        # names that start like another one
        ["<a><ab>1</ab><a>2</a><abc>3</abc></a>", "a/a", "<a><ab>1</ab><a>INJECT</a><abc>3</abc></a>"],
    ],
)
def test_positions(body, path, expected):
    point = next(point for point in find_injectable(body) if point.path == path)
    assert set_item(body, point, "INJECT") == expected


def test_internal_entities():
    # Elements brought by an entity do not stand in the body: there is nothing to replace
    body = '<!DOCTYPE a [<!ENTITY e "<b>1</b>"><!ENTITY t "text">]><a><c>&t;</c><d>&e;</d><f>2</f></a>'
    points = find_injectable(body)
    assert [(point.path, point.value) for point in points] == [("a/c", "text"), ("a/f", "2")]
    assert set_item(body, points[0], "x").endswith("<a><c>x</c><d>&e;</d><f>2</f></a>")


def test_billion_laughs():
    entities = '<!ENTITY a0 "aaaaaaaaaa">' + "".join(
        f'<!ENTITY a{i} "{f"&a{i - 1};" * 10}">' for i in range(1, 10)
    )
    assert find_injectable(f"<!DOCTYPE a [{entities}]><a>&a9;</a>") == []


def test_external_entity_is_not_fetched(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("secret")
    body = f'<!DOCTYPE a [<!ENTITY e SYSTEM "file://{secret}">]><a>&e;</a>'
    assert [point.value for point in find_injectable(body)] == [""]


@pytest.mark.parametrize(
    "body, path, value, expected",
    [
        ["<a>hello</a>", "a", "x", "<a>x</a>"],
        ["<a></a>", "a", "x", "<a>x</a>"],
        ["<a/>", "a", "x", "<a>x</a>"],
        ['<n:a  b="1" />', "n:a", "x", '<n:a  b="1" >x</n:a>'],
        ["<a>1<![CDATA[2]]><!-- 3 --></a>", "a", "x", "<a>x</a>"],
        ["<a>hello</a>", "a", "<script>&'\"", "<a>&lt;script&gt;&amp;'\"</a>"],
        ["<a>hello</a>", "a", "]]>\r\n\t", "<a>]]&gt;&#13;\n\t</a>"],
        ["""<a b="1" c='2'/>""", "a@b", "x'\"<\n", """<a b="x'&quot;&lt;&#10;" c='2'/>"""],
        ["""<a b="1" c='2'/>""", "a@c", "x'\"\t", """<a b="1" c='x&apos;"&#9;'/>"""],
        ["<é à='ù'>ç</é>", "é@à", "ô", "<é à='ô'>ç</é>"],
        ["<é à='ù'>ç</é>", "é", "ô", "<é à='ù'>ô</é>"],
        ["<a>\U0001f600</a><!-- é -->", "a", "x", "<a>x</a><!-- é -->"],
    ],
)
def test_set_item(body, path, value, expected):
    point = next(point for point in find_injectable(body) if point.path == path)
    assert set_item(body, point, value) == expected


def test_value_is_read_back_and_document_is_kept():
    points = find_injectable(SOAP_BODY)
    assert len(points) == 5
    for point in points:
        mutated = set_item(SOAP_BODY, point, NASTY_VALUE)
        # what is around the injection point is left untouched, byte for byte
        assert mutated.startswith(SOAP_BODY[:point.start])
        tail = SOAP_BODY[point.end:]
        assert mutated.endswith(tail)

        # a parser reads back the exact value, and the other values did not move
        tree = ET.fromstring(mutated.split("?>", 1)[1])
        values = [value for element in tree.iter() for value in [*element.attrib.values(), element.text]]
        assert values.count(NASTY_VALUE) == 1
        new_points = {new_point.path: new_point.value for new_point in find_injectable(mutated)}
        assert new_points == {other.path: NASTY_VALUE if other is point else other.value for other in points}


@pytest.mark.parametrize("value", ["a\x00b", "\x1b", "￾", "\udc80"])
def test_forbidden_characters(value):
    assert not is_valid_xml_text(value)
    with pytest.raises(ValueError):
        set_item("<a>hello</a>", find_injectable("<a>hello</a>")[0], value)


def test_escape():
    assert is_valid_xml_text(NASTY_VALUE)
    assert escape("<a href='x'>&</a>") == "&lt;a href='x'&gt;&amp;&lt;/a&gt;"
    assert escape("it's \"it\"", "'") == 'it&apos;s "it"'


@pytest.mark.parametrize(
    "enctype, expected",
    [
        ("text/xml", True),
        ("application/xml", True),
        ("Application/XML ; charset=UTF-8", True),
        ("application/soap+xml; charset=utf-8; action=\"urn:login\"", True),
        ("application/json", False),
        ("text/plain", False),
        ("application/x-www-form-urlencoded", False),
        ("application/xml-dtd", False),
    ],
)
def test_is_xml(enctype, expected):
    request = Request("http://perdu.com/api", method="POST", post_params="<a>b</a>", enctype=enctype)
    assert request.is_xml is expected
    # A body that looks like XML is attacked only if the request says it is XML
    situations = [parameter.situation for __, parameter, __ in Mutator().mutate(request, [PayloadInfo(payload="INJECT")])]
    assert (ParameterSituation.XML_BODY in situations) is expected


def test_mutator_replaces_values():
    body = """<order id="12"><user>bob</user><note/><item>a</item><item>b</item></order>"""
    request = Request("http://perdu.com/api/", post_params=body, enctype="text/xml")

    mutations = [
        (mutated_request.post_params, parameter, payload_info.payload)
        for mutated_request, parameter, payload_info in Mutator().mutate(
            request, lambda _, __: str_to_payloadinfo(["[VALUE]<yolo>"])
        )
    ]
    assert mutations == [
        (
            """<order id="12&lt;yolo&gt;"><user>bob</user><note/><item>a</item><item>b</item></order>""",
            Parameter(name="order@id", situation=ParameterSituation.XML_BODY),
            "12<yolo>",
        ),
        (
            """<order id="12"><user>bob&lt;yolo&gt;</user><note/><item>a</item><item>b</item></order>""",
            Parameter(name="order/user", situation=ParameterSituation.XML_BODY),
            "bob<yolo>",
        ),
        (
            """<order id="12"><user>bob</user><note>&lt;yolo&gt;</note><item>a</item><item>b</item></order>""",
            Parameter(name="order/note", situation=ParameterSituation.XML_BODY),
            "<yolo>",
        ),
        (
            """<order id="12"><user>bob</user><note/><item>a&lt;yolo&gt;</item><item>b</item></order>""",
            Parameter(name="order/item", situation=ParameterSituation.XML_BODY),
            "a<yolo>",
        ),
    ]


def test_mutated_request_is_like_the_original():
    request = Request(
        "http://perdu.com/api/?lang=en", method="PUT", post_params="<a>b</a>", enctype="application/soap+xml"
    )
    mutations = list(Mutator().mutate(request, [PayloadInfo(payload="INJECT")]))

    # the query string then the body
    assert [(parameter.name, parameter.situation) for __, parameter, __ in mutations] == [
        ("lang", ParameterSituation.QUERY_STRING),
        ("a", ParameterSituation.XML_BODY),
    ]
    assert mutations[0][0].post_params == "<a>b</a>"

    mutated_request = mutations[1][0]
    assert mutated_request.url == "http://perdu.com/api/?lang=en"
    assert mutated_request.method == "PUT"
    assert mutated_request.enctype == "application/soap+xml"
    assert mutated_request.is_xml
    assert mutated_request.post_params == "<a>INJECT</a>"
    assert mutated_request.body_bytes == b"<a>INJECT</a>"


def test_mutator_skips_payloads_that_do_not_fit():
    request = Request("http://perdu.com/api/", post_params="<a><b>img.png</b><c/></a>", enctype="text/xml")
    payloads = ["nul\x00byte", "x.[EXTVALUE]", "[FILE_NAME]", "é\r\n"]

    mutations = [
        (parameter.name, mutated_request.post_params, payload_info.payload)
        for mutated_request, parameter, payload_info in Mutator().mutate(
            request, lambda _, __: str_to_payloadinfo(payloads)
        )
    ]
    # XML cannot hold a NUL byte, the request has no file name and the value of c has no extension
    assert mutations == [
        ("a/b", "<a><b>x.png</b><c/></a>", "x.png"),
        ("a/b", "<a><b>é&#13;\n</b><c/></a>", "é\r\n"),
        ("a/c", "<a><b>img.png</b><c>é&#13;\n</c></a>", "é\r\n"),
    ]


def test_mutator_attacks_a_body_once():
    mutator = Mutator()
    request = Request("http://perdu.com/api/", post_params="<a>b</a>", enctype="text/xml")
    # the same value in another document is the same attack
    other_request = Request("http://perdu.com/api/", post_params="<a>c</a>", enctype="text/xml")

    assert len(list(mutator.mutate(request, [PayloadInfo(payload="INJECT")]))) == 1
    assert not list(mutator.mutate(request, [PayloadInfo(payload="INJECT")]))
    assert not list(mutator.mutate(other_request, [PayloadInfo(payload="INJECT")]))


def test_mutator_honors_methods():
    request = Request("http://perdu.com/api/", post_params="<a>b</a>", enctype="text/xml")
    assert not list(Mutator(methods="G").mutate(request, [PayloadInfo(payload="INJECT")]))


@pytest.mark.parametrize("body", [b"<a>\xe9</a>", "<a><b></a>", "", None])
def test_mutator_leaves_other_bodies(body):
    # A body that is not UTF-8 is sent from its bytes and cannot be rebuilt from its string view
    request = Request("http://perdu.com/api/", method="POST", post_params=body, enctype="text/xml")
    assert not list(Mutator().mutate(request, [PayloadInfo(payload="INJECT")]))


def test_mutator_honors_parameter_lists():
    request = Request("http://perdu.com/api/", post_params='<a id="1"><b>2</b><c>3</c></a>', enctype="text/xml")

    def attacked(**kwargs):
        return [parameter.name for __, parameter, __ in Mutator(**kwargs).mutate(request, [PayloadInfo(payload="X")])]

    assert attacked() == ["a@id", "a/b", "a/c"]
    assert attacked(parameters=["a/c"]) == ["a/c"]
    assert attacked(skip={"a@id", "a/c"}) == ["a/b"]
    assert attacked(parameters=["a/c"], skip={"a/c"}) == []


def test_mutator_gives_the_parameter_name_as_hex():
    request = Request("http://perdu.com/api/", post_params="<a><b>1</b></a>", enctype="text/xml")
    request.path_id = 3
    mutated_request, __, payload_info = next(
        Mutator().mutate(request, lambda _, __: str_to_payloadinfo(["http://e/[PATH_ID]/[PARAM_AS_HEX]/"]))
    )
    # 612f62 is a/b
    assert payload_info.payload == "http://e/3/612f62/"
    assert mutated_request.post_params == "<a><b>http://e/3/612f62/</b></a>"


@pytest.mark.asyncio
@respx2.mock
async def test_soap_request_is_sent_like_the_original():
    route = respx2.post("http://perdu.com/ws").mock(return_value=httpx2.Response(200, text="ok"))
    content_type = 'application/soap+xml; charset=UTF-8; action="urn:Shop/GetUser"'
    request = Request(
        "http://perdu.com/ws",
        post_params="\ufeff<s:Envelope xmlns:s='urn:s'><s:Body><user>é</user></s:Body></s:Envelope>",
        enctype=content_type,
        headers={"SOAPAction": '"urn:Shop/GetUser"', "Content-Type": content_type},
    )
    assert request.is_xml
    mutated_request, __, __ = next(Mutator().mutate(request, [PayloadInfo(payload="<ô>")]))

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        await crawler.async_send(mutated_request)

    sent = route.calls.last.request
    # The case of the action matters, and a SOAP 1.1 service needs the SOAPAction header
    assert sent.headers["Content-Type"] == content_type
    assert sent.headers["SOAPAction"] == '"urn:Shop/GetUser"'
    expected = "\ufeff<s:Envelope xmlns:s='urn:s'><s:Body><user>&lt;ô&gt;</user></s:Body></s:Envelope>"
    assert sent.content == expected.encode("utf-8")
