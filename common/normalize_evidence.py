"""Convert Strato's selected-field JSON array to the report JSON-lines format."""

import json
import sys


def records(events, fields):
    for event in events:
        layers = event["_source"]["layers"]
        yield {
            field: value[0] if isinstance(value, list) and value else value
            for field in fields
            if (value := layers.get(field)) is not None
        }


if __name__ == "__main__":
    fields = [field.removeprefix("%") for field in sys.argv[1].split(",")]
    for record in records(json.load(sys.stdin), fields):
        print(json.dumps(record, ensure_ascii=True))
