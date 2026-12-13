"""Check emitted standard fields using the unpacked pinned upstream schema sources."""

import argparse
from datetime import datetime
import json
from pathlib import Path

import yaml


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_ecs(root, record):
    require(root.joinpath("version").read_text(encoding="utf-8").strip() == "9.5.0", "ECS version mismatch")
    flat = yaml.safe_load(root.joinpath("generated/ecs/ecs_flat.yml").read_text(encoding="utf-8"))

    def fields(document, prefix=""):
        for key, value in document.items():
            path = prefix + key
            if path == "vetomesh":
                continue
            if isinstance(value, dict):
                yield from fields(value, path + ".")
            else:
                yield path, value

    for path, value in fields(record):
        require(path in flat, f"unknown ECS field: {path}")
        rule = flat[path]
        kind = rule["type"]
        if kind == "keyword":
            require(isinstance(value, str), f"{path} requires a string")
        elif kind == "long":
            require(type(value) is int and -(2**63) <= value < 2**63, f"{path} requires a long")
        elif kind == "date":
            require(isinstance(value, str), f"{path} requires a timestamp string")
            require(datetime.fromisoformat(value).utcoffset() is not None, f"{path} requires a timezone")
        else:
            raise ValueError(f"unhandled ECS data type: {kind}")
        if allowed := rule.get("allowed_values"):
            require(value in [entry["name"] for entry in allowed], f"{path} has an invalid value")
    require(record["ecs"]["version"] == "9.5.0", "record ECS version mismatch")


def validate_ocsf(root, record):
    require(load_json(root / "version.json")["version"] == "1.10.0", "OCSF version mismatch")
    dictionary = load_json(root / "dictionary.json")["attributes"]
    categories = load_json(root / "categories.json")["attributes"]
    findings = root / "events" / "findings"
    definitions = {
        "base_event": load_json(root / "events" / "base_event.json"),
        "finding": load_json(findings / "finding.json"),
        "detection_finding": load_json(findings / "detection_finding.json"),
    }

    def attributes(name):
        if name == "object":
            return {}
        definition = definitions.get(name)
        if definition is None:
            definition = load_json(root / "objects" / f"{name}.json")
        result = attributes(definition["extends"]) if "extends" in definition else {}
        for field, overlay in definition["attributes"].items():
            if field == "$include":
                continue
            if overlay is None:
                result.pop(field, None)
            else:
                result[field] = {**result.get(field, dictionary.get(field, {})), **overlay}
        return result

    def structure(document, name):
        require(isinstance(document, dict), f"{name} requires an object")
        rules = attributes(name)
        required = {field for field, rule in rules.items() if rule.get("requirement") == "required"}
        require(required <= document.keys(), f"{name} missing required fields {required - document.keys()}")
        for field, value in document.items():
            require(field in rules, f"unknown {name}.{field}")
            kind = rules[field]["type"]
            if kind in {"integer_t", "long_t", "timestamp_t"}:
                require(type(value) is int, f"{field} requires an integer")
                if field not in {"class_uid", "category_uid", "type_uid"} and "enum" in rules[field]:
                    require(str(value) in rules[field]["enum"], f"{field} has an invalid enum value")
            elif kind in {"string_t", "uuid_t"}:
                require(isinstance(value, str), f"{field} requires a string")
            elif kind == "object":
                require(isinstance(value, dict), f"{field} requires an object")
            else:
                structure(value, kind)

    structure(record, "detection_finding")
    category = categories["findings"]["uid"]
    class_id = 1000 * category + definitions["detection_finding"]["uid"]
    require(record["category_uid"] == category and record["class_uid"] == class_id, "OCSF class/category mismatch")
    require(record["type_uid"] == 100 * class_id + record["activity_id"], "OCSF type mismatch")
    require(record["metadata"]["version"] == "1.10.0", "record OCSF version mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("standard", choices=["ecs", "ocsf"])
    parser.add_argument("upstream", type=Path)
    parser.add_argument("record", type=Path)
    args = parser.parse_args()
    validate = {"ecs": validate_ecs, "ocsf": validate_ocsf}[args.standard]
    try:
        validate(args.upstream, load_json(args.record))
    except (ValueError, KeyError) as error:
        parser.exit(1, f"Record rejected: {error}\n")
    print(f"{args.standard} standard fields accepted")


if __name__ == "__main__":
    main()
