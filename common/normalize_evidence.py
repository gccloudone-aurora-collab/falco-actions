"""Convert Strato's selected-field JSON array to the report JSON-lines format."""

import json
import sys


def selected_records(events, fields):
    for event in events:
        layers = event["_source"]["layers"]
        selected = {
            field: value[0] if isinstance(value, list) and value else value
            for field in fields
            if (value := layers.get(field)) is not None
        }
        if selected:
            yield selected


def records(events, fields):
    rows = selected_records(events, fields)
    if "container.id" not in fields or not all(field.startswith("container.") for field in fields):
        yield from rows
        return

    # Container metadata may be missing on early events or throughout a capture.
    containers = {}
    for row in rows:
        container_id = row.get("container.id")
        if not container_id or container_id in ("host", "<NA>", "N/A"):
            continue
        if container_id not in containers:
            containers[container_id] = dict.fromkeys(fields)
        for key, value in row.items():
            if value and value not in ("<NA>", "N/A"):
                containers[container_id][key] = value

    yield from containers.values()


if __name__ == "__main__":
    fields = [field.removeprefix("%") for field in sys.argv[1].split(",")]
    for record in records(json.load(sys.stdin), fields):
        print(json.dumps(record, ensure_ascii=True))
