"""Find the places of an XML body where a payload can go and put one there.

The body is never serialized again: a value is replaced where it stands in the text, so that prefixes,
namespaces, the XML declaration and the layout of the document reach the server as they were captured.

How it works: expat (standard library) reads the document from start to end and calls our handlers for each
opening tag, closing tag and piece of text. It builds no tree: what we need to remember between two calls is
kept in a stack by the _Finder class. expat tells where each tag starts, and we work out from there where the
values are in the text. Example with `<a x="1">hi</a>`:

    call          CurrentByteIndex      what we get from it
    _start("a")   0, the < of <a        value of x from 6 to 7, content starts at 9
    _end("a")     11, the < of </a>     text of a from 9 to 11
"""
import re
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Dict, List, Optional
from xml.parsers import expat

XSI_NAMESPACE = "http://www.w3.org/2001/XMLSchema-instance"
# Elements nested deeper than this are not something a real service expects: the document is left alone.
# expat itself sets no limit.
MAX_DEPTH = 256

# One attribute inside an opening tag: group 1 is the name, group 2 the value between double quotes or
# group 3 the value between single quotes. expat already checked the tag, no need to cope with broken ones.
_ATTRIBUTE_REGEX = re.compile(rb"""\s+([^\s=/>]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
# The end of an opening tag, once its attributes are read. Group 1 holds the slash of an empty tag (<name/>).
_TAG_END_REGEX = re.compile(rb"\s*(/?)>")
# Characters that an XML 1.0 document cannot hold, not even as a character reference
_FORBIDDEN_CHARACTERS_REGEX = re.compile("[^\x09\x0a\x0d\x20-퟿-�\U00010000-\U0010ffff]")


class InjectionKind(Enum):
    TEXT = 1  # what stands between the tags of an element without child element
    ATTRIBUTE = 2  # the value of an attribute
    EMPTY_TAG = 3  # an element written <name/>


@dataclass(frozen=True)
class InjectionPoint:
    """A place of the body where a payload can go.

    The part of the body to replace goes from start to end (end excluded), counted in characters:
    - TEXT: all that stands between the opening and the closing tag;
    - ATTRIBUTE: the value, without its quotes;
    - EMPTY_TAG: the two characters "/>" that end the tag, replaced by ">value</name>".
    """
    path: str  # names from the root, "order/item" for an element and "order/item@id" for an attribute
    kind: InjectionKind
    start: int
    end: int
    value: str  # the current value, entities and CDATA sections resolved
    quote: str = ""  # ATTRIBUTE: the quote around the value
    tag: str = ""  # EMPTY_TAG: the name to close the element with


class _UnsupportedDocument(Exception):
    """Raised from a handler to give up on a document that we had better not attack."""


@dataclass
class _Element:
    """What we remember of an element between its opening tag (_start) and its closing tag (_end)."""
    name: str  # name as written in the body, prefix included
    # Prefixes that this element binds to or takes away from the XML Schema instance namespace, with
    # True if the prefix was bound to it before: the declaration ends with the element
    xsi_changes: Dict[bytes, bool] = field(default_factory=dict)
    content_start: int = 0  # position right after the opening tag
    empty_tag: bool = False  # written <name/>
    is_nil: bool = False  # carries xsi:nil="true"
    has_child: bool = False  # set by the first child element: the element is then not a value


class _Finder:
    """Collect the injection points of a document while expat reads it.

    Positions are byte offsets in `data` (the body encoded as UTF-8), as expat counts in bytes.
    """
    # pylint: disable=too-many-instance-attributes
    def __init__(self, data: bytes):
        self.data = data
        self.points: List[InjectionPoint] = []
        # The elements that are currently open, the outermost first: _stack[-1] is the one we are in
        self._stack: List[_Element] = []
        # For each open element, the names of the children seen so far. It has one more set than _stack:
        # the first one is for the root of the document.
        self._seen_children: List[set] = [set()]
        # Pieces of text met since the last opening tag: the value of the current element if it is a leaf
        self._text: List[str] = []
        # Above zero while we are inside an element to ignore: it counts the tags opened in it,
        # the element itself included, so that we know when we are out of it.
        self._skip_depth = 0
        # Prefixes bound to the XML Schema instance namespace where we are ("xsi" most of the time)
        self._xsi_prefixes = set()

        # The body is a string that we encoded ourselves: the encoding of the XML declaration must not apply
        self._parser = expat.ParserCreate("utf-8")
        # Attributes are then given as a flat list [name, value, name, value...] in the order of the tag
        self._parser.ordered_attributes = True
        # Leave out the attributes that a DTD adds by default: they do not stand in the tag
        self._parser.specified_attributes = True
        self._parser.StartElementHandler = self._start
        self._parser.EndElementHandler = self._end
        self._parser.CharacterDataHandler = self._text.append

    def run(self):
        """Read the whole document. expat.ExpatError is raised if it is not well-formed."""
        self._parser.Parse(self.data, True)

    def _path(self) -> str:
        """Names of the open elements from the root, built only when a point is found."""
        return "/".join(element.name for element in self._stack)

    def _is_special(self, name: bytes) -> bool:
        """Tell if an attribute belongs to XML itself (namespaces, xml:lang, xsi:type...), not to the data."""
        prefix, colon, _ = name.partition(b":")
        return name == b"xmlns" or (bool(colon) and prefix in self._xsi_prefixes | {b"xmlns", b"xml"})

    def _start(self, name: str, attributes: List[str]):
        """Called by expat for each opening tag, empty tags (<name/>) included.

        name is written as in the body ("m:item"), attributes is the flat list of names and decoded values
        (["sku", "A1", "n", "2"]). expat does not say where the values are in the text: we read the tag
        again from its first character to find them.
        """
        if self._skip_depth:
            self._skip_depth += 1
            return

        # Tell the parent that it is not a leaf. This is done before the checks below:
        # a child that we ignore is still a child.
        if self._stack:
            self._stack[-1].has_child = True

        # Position of the < of the tag
        offset = self._parser.CurrentByteIndex
        raw_name = name.encode("utf-8")
        siblings = self._seen_children[-1]
        # Only the first element of each name is attacked among siblings, as for the items of a JSON list.
        # An element that does not stand in the body comes from an entity: there is nothing to replace.
        if raw_name in siblings or not self.data.startswith(b"<" + raw_name, offset):
            self._skip_depth = 1
            return

        if len(self._stack) >= MAX_DEPTH:
            raise _UnsupportedDocument("Too many nested elements")

        siblings.add(raw_name)
        element = _Element(name=name)
        # Pushed now so that _path() includes the element
        self._stack.append(element)
        self._seen_children.append(set())

        # Read the attributes one after the other, starting right after the name of the element
        position = offset + 1 + len(raw_name)
        matches = []
        while match := _ATTRIBUTE_REGEX.match(self.data, position):
            matches.append(match)
            position = match.end()

        # The regex gives the positions, expat the decoded values, both in the order of the tag
        values = attributes[1::2]
        tag_end = _TAG_END_REGEX.match(self.data, position)
        if len(matches) != len(values) or not tag_end:
            # Should not happen: we do not read the tag the way expat does
            raise _UnsupportedDocument("Unexpected opening tag")

        # Namespace declarations are looked at first: xmlns:xsi may come after xsi:nil in the same tag
        for match, value in zip(matches, values):
            if match.group(1).startswith(b"xmlns:"):
                prefix = match.group(1)[6:]
                was_xsi = prefix in self._xsi_prefixes
                if (value == XSI_NAMESPACE) != was_xsi:
                    element.xsi_changes[prefix] = was_xsi
                    self._xsi_prefixes.symmetric_difference_update({prefix})

        path = None
        for match, value in zip(matches, values):
            attribute_name = match.group(1)
            prefix, _, local_name = attribute_name.rpartition(b":")
            if self._is_special(attribute_name):
                if prefix in self._xsi_prefixes and local_name == b"nil" and value.strip() in ("true", "1"):
                    element.is_nil = True
                continue

            # Group 2 for a value between double quotes, group 3 between single quotes
            group = 2 if match.group(2) is not None else 3
            path = path or self._path()
            self.points.append(
                InjectionPoint(
                    path=f"{path}@{attribute_name.decode('utf-8')}",
                    kind=InjectionKind.ATTRIBUTE,
                    start=match.start(group),
                    end=match.end(group),
                    value=value,
                    quote='"' if group == 2 else "'",
                )
            )

        # After the last attribute, what is left of the tag is ">" or "/>"
        element.empty_tag = bool(tag_end.group(1))
        element.content_start = tag_end.end()
        # The text read so far belongs to the parent, which is not a leaf: forget it
        self._text.clear()

    def _end(self, name: str):
        """Called by expat for each closing tag, and right after _start for an empty tag (<name/>).

        This is where we know if the element is a leaf, thus a value to replace.
        """
        if self._skip_depth:
            self._skip_depth -= 1
            return

        element = self._stack[-1]
        path = "" if element.has_child or element.is_nil else self._path()
        self._stack.pop()
        self._seen_children.pop()
        # The namespace declarations of the element end with it
        for prefix, was_xsi in element.xsi_changes.items():
            if was_xsi:
                self._xsi_prefixes.add(prefix)
            else:
                self._xsi_prefixes.discard(prefix)

        if not path:
            return

        if element.empty_tag:
            # There is no content to replace: the "/>" that ends the tag will be turned into ">value</name>"
            self.points.append(
                InjectionPoint(
                    path=path,
                    kind=InjectionKind.EMPTY_TAG,
                    start=element.content_start - 2,
                    end=element.content_start,
                    value="",
                    tag=name,
                )
            )
        else:
            # From the end of the opening tag to the < of the closing tag, where expat stands now.
            # Comments and CDATA sections found in between are replaced along with the text.
            self.points.append(
                InjectionPoint(
                    path=path,
                    kind=InjectionKind.TEXT,
                    start=element.content_start,
                    end=self._parser.CurrentByteIndex,
                    value="".join(self._text),
                )
            )


def find_injectable(body: str) -> List[InjectionPoint]:
    """List the places of an XML document where a payload can go, in the order of the document.

    Those are the attribute values and the content of the elements that have no child element, empty ones
    included. Nothing is returned for a body that is not well-formed XML.

    Left out: namespace declarations and other attributes of XML itself (xml:lang, xsi:type...), elements
    marked xsi:nil="true", and among siblings of the same name all but the first one. A document whose
    elements are nested deeper than MAX_DEPTH gives nothing either.
    """
    try:
        data = body.encode("utf-8")
        finder = _Finder(data)
        finder.run()
    except (expat.ExpatError, UnicodeError, _UnsupportedDocument):
        return []

    # Only ASCII characters: a position in bytes is also a position in the string
    if len(data) == len(body):
        return finder.points

    # expat counts in bytes while the body is a string. The body is walked once, from a position to the next:
    # the number of characters before a position in bytes is the position in the string.
    characters = {}
    previous = count = 0
    for position in sorted({position for point in finder.points for position in (point.start, point.end)}):
        count += len(data[previous:position].decode("utf-8"))
        characters[position] = count
        previous = position

    return [replace(point, start=characters[point.start], end=characters[point.end]) for point in finder.points]


def is_valid_xml_text(value: str) -> bool:
    """Tell if a value can be put in an XML document: some characters (NUL byte...) cannot, even escaped."""
    return _FORBIDDEN_CHARACTERS_REGEX.search(value) is None


def escape(value: str, quote: Optional[str] = None) -> str:
    """Escape a value so that an XML parser gives back exactly that value.

    Give the quote that surrounds the value for an attribute, nothing for the content of an element.
    Line breaks and tabs are escaped too where a parser would otherwise normalize them: a carriage return
    becomes a line feed in text, and all three become a space in an attribute.
    """
    value = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#13;")
    if quote:
        value = value.replace("\n", "&#10;").replace("\t", "&#9;")
        value = value.replace(quote, "&quot;" if quote == '"' else "&apos;")
    return value


def set_item(body: str, point: InjectionPoint, value: str) -> str:
    """Return the body with the value put at the injection point, the rest of the document left untouched.

    The point must come from find_injectable called on that same body: its positions mean nothing in
    another one, the result of a previous set_item included.

    The value is escaped: the document stays well-formed and the server reads the exact value (one exception:
    a parser trims and merges the spaces of an attribute that a DTD declares as a list of tokens).
    ValueError is raised for a value that XML cannot hold.
    """
    if not is_valid_xml_text(value):
        raise ValueError("The value holds characters that are forbidden in XML")

    if point.kind == InjectionKind.ATTRIBUTE:
        replacement = escape(value, point.quote)
    elif point.kind == InjectionKind.EMPTY_TAG:
        # <name/> becomes <name>value</name>: the point covers "/>"
        replacement = f">{escape(value)}</{point.tag}>"
    else:
        replacement = escape(value)

    return body[:point.start] + replacement + body[point.end:]
