"""Checks a FedRAMP vulnerability file against FedRAMP's published schema.

The schemas in ``core/schemas/`` are unmodified copies of the files at
https://www.fedramp.gov/schemas/. This is an offline convenience, not a general
JSON Schema library: it knows only the keywords those files use, and refuses a
schema that uses any other, so a newer schema can't be half-checked by accident.

It follows FedRAMP's own browser validator, including the one place where that
is stricter than the schema text: a text field that becomes required through
``then`` (the explanation of an overdue vulnerability) can't be empty.
"""
import json
import re
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_DIR = Path(__file__).resolve().parent / "schemas"
SCHEMA_DATE = "2026-06-24"

ANNOTATIONS = {"$schema", "$id", "$schemaVersion", "$defs", "title", "description"}
CHECKED = {"$ref", "type", "required", "properties", "items", "enum", "const", "pattern", "format",
           "if", "then"}

_DATE_TIME = re.compile(
    r"(\d{4})-(\d\d)-(\d\d)[Tt\s](\d\d):(\d\d):(\d\d)(?:\.(\d+))?(?:[Zz]|([+-])(\d\d)(?::?(\d\d))?)",
    re.ASCII)
_URI = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-])+")


def parse_date_time(value: str) -> Optional[datetime]:
    """Read a date-time as the schema defines it (timezone required); None if it isn't one"""
    match = _DATE_TIME.fullmatch(value)
    if not match:
        return None
    year, month, day, hour, minute, second = (int(part) for part in match.groups()[:6])
    fraction, sign, off_hours, off_minutes = match.groups()[6:]
    offset = timedelta(hours=int(off_hours or 0), minutes=int(off_minutes or 0))
    try:
        zone = timezone(-offset if sign == "-" else offset)
        return datetime(year, month, day, hour, minute, second,
                        int((fraction or "0")[:6].ljust(6, "0")), tzinfo=zone)
    except ValueError:
        return None


FORMATS = {
    "date-time": (lambda value: parse_date_time(value) is not None,
                  "must be a date and time with a timezone, such as 2026-11-30T00:00:00Z"),
    "uri": (lambda value: _URI.fullmatch(value) is not None, "must be a full URI"),
}
TYPES = {
    "object": lambda value: isinstance(value, dict),
    "array": lambda value: isinstance(value, list),
    "string": lambda value: isinstance(value, str),
    "boolean": lambda value: isinstance(value, bool),
    "integer": lambda value: (isinstance(value, int) and not isinstance(value, bool))
    or (isinstance(value, float) and value.is_integer()),
}


@lru_cache(maxsize=None)
def load_schema(file_name: str) -> Dict[str, Any]:
    return json.loads((SCHEMA_DIR / file_name).read_text(encoding="utf-8"))


def _resolve(ref: str, file_name: str) -> Tuple[Dict[str, Any], str]:
    """Follow a $ref to its definition, always in the bundled copies and never online"""
    location, _, pointer = ref.partition("#")
    target_file = location.rsplit("/", 1)[-1] or file_name
    target = load_schema(target_file)
    for part in pointer.strip("/").split("/"):
        target = target[part]
    return target, target_file


def _same(left: Any, right: Any) -> bool:
    """JSON equality, where true is not 1"""
    return isinstance(left, bool) == isinstance(right, bool) and left == right


def _check(value: Any, schema: Dict[str, Any], file_name: str, path: str) -> List[Tuple[str, str]]:
    unknown = set(schema) - ANNOTATIONS - CHECKED
    if unknown:
        raise ValueError(f"{file_name} uses schema keywords this tool can't check: {', '.join(sorted(unknown))}")

    errors: List[Tuple[str, str]] = []
    if "$ref" in schema:
        target, target_file = _resolve(schema["$ref"], file_name)
        errors += _check(value, target, target_file, path)
    if "type" in schema and not TYPES[schema["type"]](value):
        return errors + [(path, f"must be {schema['type']}")]
    if "const" in schema and not _same(value, schema["const"]):
        errors.append((path, f"must be {json.dumps(schema['const'])}"))
    if "enum" in schema and not any(_same(value, allowed) for allowed in schema["enum"]):
        errors.append((path, f"must be one of: {', '.join(str(allowed) for allowed in schema['enum'])}"))
    if isinstance(value, str):
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append((path, f"must match {schema['pattern']}"))
        if "format" in schema:
            matches, message = FORMATS[schema["format"]]
            if not matches(value):
                errors.append((path, message))
    if isinstance(value, dict):
        errors += [(f"{path}/{name}", "is required but missing")
                   for name in schema.get("required", []) if name not in value]
        for name, child in schema.get("properties", {}).items():
            if name in value:
                errors += _check(value[name], child, file_name, f"{path}/{name}")
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            errors += _check(item, schema["items"], file_name, f"{path}/{index}")
    if "if" in schema and "then" in schema and not _check(value, schema["if"], file_name, path):
        errors += _check(value, schema["then"], file_name, path)
        errors += [(f"{path}/{name}", "must not be empty")
                   for name in schema["then"].get("required", [])
                   if isinstance(value, dict) and value.get(name) == ""]
    return errors


def validate(data: Any, file_name: str) -> List[Tuple[str, str]]:
    """Return (path, problem) for everything in the file that breaks the schema"""
    return _check(data, load_schema(file_name), file_name, "")


def extra_fields(data: Dict[str, Any], file_name: str) -> List[str]:
    """Top-level fields the schema doesn't define. FedRAMP allows them."""
    return [name for name in data if name not in load_schema(file_name)["properties"]]
