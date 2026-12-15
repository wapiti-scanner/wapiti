from typing import Generator, List, Union

# Values nested deeper than this are not something a real service expects, and Python can't walk
# through (or serialize) a document nested about a thousand times: such a body is left alone.
MAX_DEPTH = 256

# What get_item() gives for the first item of an empty list: there is nothing at that place yet
MISSING = object()


def is_too_deep(obj) -> bool:
    """Tell if lists and objects are nested more than MAX_DEPTH times in a decoded JSON document.

    The document is walked through with one iterator per level being visited: nothing is copied,
    and the memory used depends on the depth reached, not on the size of the document."""
    # The first iterator only gives the document: the stack is then as long as the depth of the
    # list or object found by its last iterator.
    stack = [iter((obj,))]
    while stack:
        for child in stack[-1]:
            if isinstance(child, dict):
                children = child.values()
            elif isinstance(child, list):
                children = child
            else:
                continue

            if len(stack) > MAX_DEPTH:
                return True
            stack.append(iter(children))
            break
        else:
            stack.pop()
    return False


def find_injectable(parents: List[str], obj) -> Generator[List[Union[str, int]], None, None]:
    # A JSON scalar of any type is a place a payload can go. Floats and nulls are
    # just as injectable as strings and ints once the value reaches the backend.
    if obj is None or isinstance(obj, (str, int, float)):
        yield parents
    elif isinstance(obj, list):
        # Only consider the first item in the list if not empty
        # We assume all objects in the list will be of identical type
        if len(obj):
            yield from find_injectable(parents + [0], obj[0])
        else:
            yield parents + [0]
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from find_injectable(parents + [k], v)


def set_item(json_object, injection_point, value):
    """Put `value` at the given place. An empty list gets it as its first item.

    Giving back the MISSING that get_item() returned for an empty list empties that list again."""
    ptr = json_object
    for key in injection_point[:-1]:
        ptr = ptr[key]

    if value is MISSING:
        ptr.clear()
    elif isinstance(ptr, list) and not ptr:
        ptr.append(value)
    else:
        ptr[injection_point[-1]] = value


def get_item(json_object, path):
    """Return the value at the given place, MISSING for the first item of an empty list."""
    if not path:
        return json_object

    ptr = json_object
    for key in path[:-1]:
        ptr = ptr[key]

    if isinstance(ptr, list) and not ptr and path[-1] == 0:
        return MISSING
    return ptr[path[-1]]
