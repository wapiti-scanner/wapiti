from typing import List, Callable, Iterable, Union


# Modules using an INI file with payloads have their own PayloadInfo class generated dynamically
# This one is for other modules and to help annotation
# How a payload is encoded when it is put in a query string or in a urlencoded body (attribute "encoding" of a
# payload, any payload class or INI file can have it):
# - standard: percent-encoded like any parameter value, the target decodes it and receives the payload
# - raw: sent as it is written, to choose the exact bytes (invalid escape, overlong UTF-8, extra parameter...)
# - double: percent-encoded twice, for the targets or the filters that decode a value twice
ENCODING_STANDARD = "standard"
ENCODING_RAW = "raw"
ENCODING_DOUBLE = "double"


class PayloadInfo:
    payload: str
    rules: List[str]
    injection_type: str
    encoding: str

    def __init__(self, payload: str, encoding: str = ENCODING_STANDARD, **kwargs):  # pylint: disable=unused-argument
        self.payload = payload
        self.encoding = encoding


PayloadCallback = Callable[[], Iterable[PayloadInfo]]
PayloadSource = Union[List[PayloadInfo], PayloadCallback]


def str_to_payloadinfo(payloads: List[str]) -> List[PayloadInfo]:
    return [PayloadInfo(payload=string) for string in payloads]
