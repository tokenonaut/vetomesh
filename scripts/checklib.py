"""Read-only specification tooling, not a runtime or authorization parser.

The 1 MiB / 64-level / interoperable-number limits protect these local checks.
Runtime parser limits and semantic authorization remain implementation work.
"""

import argparse
import json
import math
import re
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from jsonschema import Draft202012Validator, FormatChecker
from yaml.events import (
    AliasEvent, CollectionEndEvent, CollectionStartEvent, DocumentStartEvent,
    ScalarEvent,
)

ROOT = Path(__file__).resolve().parents[1]
MAX_INPUT_BYTES = 1024 * 1024
MAX_DEPTH = 64
MAX_SAFE_INTEGER = 9007199254740991
JSON_INTEGER = re.compile(r"-?(?:0|[1-9][0-9]*)\Z")
JSON_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?\Z")


class CheckFailure(ValueError):
    """An invalid input or failed repository invariant."""


def require(condition, message):
    if not condition:
        raise CheckFailure(message)


def _check_size(raw):
    require(len(raw.encode("utf-8")) <= MAX_INPUT_BYTES, "input exceeds 1 MiB")


def _integer(value):
    result = int(value, 10)
    require(abs(result) <= MAX_SAFE_INTEGER, "integer exceeds interoperable range")
    return result


def _number(value):
    result = float(value)
    require(math.isfinite(result), "non-finite number")
    require(abs(result) <= MAX_SAFE_INTEGER, "number exceeds interoperable range")
    return result


def _reject_constant(value):
    raise CheckFailure(f"non-JSON constant: {value}")


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate key: {key}")
        result[key] = value
    return result


def strict_json(raw):
    """Decode bounded JSON without duplicate keys or non-finite numbers."""
    _check_size(raw)
    depth = 0
    quoted = escaped = False
    for char in raw:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            require(depth <= MAX_DEPTH, "JSON nesting exceeds 64 levels")
        elif char in "]}":
            depth -= 1
    return json.loads(raw, object_pairs_hook=_unique_pairs,
                      parse_int=_integer, parse_float=_number,
                      parse_constant=_reject_constant)


class _JSONLoader(yaml.SafeLoader):
    """A restricted YAML presentation format for the JSON data model."""


# Do not alter PyYAML's global resolvers. Keep booleans and numbers compatible
# with JSON; dates and yes/on/off remain strings, as in YAML 1.2.
_removed_tags = {f"tag:yaml.org,2002:{name}" for name in ("bool", "int", "float", "timestamp")}
_JSONLoader.yaml_implicit_resolvers = {
    key: [(tag, pattern) for tag, pattern in resolvers if tag not in _removed_tags]
    for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_JSONLoader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"), "tf")
_JSONLoader.add_implicit_resolver("tag:yaml.org,2002:int", JSON_INTEGER, "-0123456789")
_JSONLoader.add_implicit_resolver("tag:yaml.org,2002:float", JSON_NUMBER, "-0123456789")
_JSONLoader.add_constructor("tag:yaml.org,2002:int", lambda loader, node: _integer(node.value))
_JSONLoader.add_constructor("tag:yaml.org,2002:float", lambda loader, node: _number(node.value))


def _yaml_mapping(loader, node):
    pairs = []
    for key_node, value_node in node.value:
        require(key_node.tag == "tag:yaml.org,2002:str", "non-string YAML key")
        key = loader.construct_object(key_node)
        require(key != "<<", "YAML merge key")
        pairs.append((key, loader.construct_object(value_node)))
    return _unique_pairs(pairs)


_JSONLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _yaml_mapping)


def strict_yaml(raw):
    """Decode one bounded YAML document; reject aliases, tags and ambiguity."""
    _check_size(raw)
    depth = documents = 0
    try:
        for event in yaml.parse(raw, Loader=yaml.SafeLoader):
            require(not isinstance(event, AliasEvent) and getattr(event, "anchor", None) is None,
                    "YAML anchor or alias")
            require(getattr(event, "tag", None) is None, "explicit YAML tag")
            if isinstance(event, DocumentStartEvent):
                documents += 1
            if isinstance(event, CollectionStartEvent):
                depth += 1
                require(depth <= MAX_DEPTH, "YAML nesting exceeds 64 levels")
            elif isinstance(event, CollectionEndEvent):
                depth -= 1
            if isinstance(event, ScalarEvent) and event.style is None:
                # YAML 1.1 numeric forms must not silently change meaning.
                value = event.value
                legacy_numeric = re.fullmatch(
                    r"[+-]?(?:[0-9][0-9_:]*|0[xX][0-9a-fA-F]+|0[bB][01]+|\.[0-9]+|\.(?:inf|nan))",
                    value, re.IGNORECASE,
                )
                require(not legacy_numeric or JSON_NUMBER.fullmatch(value),
                        f"ambiguous YAML number: {value}")
                require(value not in ("True", "TRUE", "False", "FALSE"),
                        "use lowercase true/false or quote the YAML value")
        require(documents == 1, "expected exactly one YAML document")
        return yaml.load(raw, Loader=_JSONLoader)
    except yaml.YAMLError as error:
        raise CheckFailure(f"invalid YAML: {error}") from error


def read_json(path):
    return strict_json(path.read_text(encoding="utf-8"))


def scenario_validator(spec_dir):
    schema = read_json(spec_dir / "contracts/scenario.schema.json")
    Draft202012Validator.check_schema(schema)
    checker = FormatChecker()

    @checker.checks("date-time", raises=(ValueError, TypeError))
    def valid_datetime(value):
        if isinstance(value, str):
            datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True

    @checker.checks("uri", raises=(ValueError, TypeError))
    def valid_uri(value):
        if not isinstance(value, str):
            return True
        parsed = urlsplit(value)
        return (parsed.scheme == "https" and bool(parsed.hostname)
                and not parsed.username and not parsed.password and parsed.port is None
                and re.search(r"%(?![0-9A-Fa-f]{2})", value) is None)

    return schema, Draft202012Validator(schema, format_checker=checker)


def cli(check, description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root (default: script location)")
    args = parser.parse_args()
    try:
        result = check(args.root.resolve())
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"status": "PASS", **result}, ensure_ascii=False, sort_keys=True))
    return 0
