import json
import sys
import click


def format_value(value):
    if value is None:
        return "N/A"

    return (
        str(value)
        .replace("|", r"\|")
        .replace("\r", "")
        .replace("\n", " ")
    )


@click.command()
@click.argument("file_input", type=click.Path(exists=True))
def main(file_input):
    try:
        with open(file_input, "r", encoding="utf-8") as f:
            records = [
                json.loads(line)
                for line in f
                if line.strip()
            ]

        if not records:
            return

        # Collect all fields across all records.
        headers = list(
            dict.fromkeys(
                key
                for record in records
                for key in record
            )
        )

        print("| " + " | ".join(headers) + " |")
        print("| " + " | ".join(["---"] * len(headers)) + " |")

        for record in records:
            values = [
                format_value(record.get(key))
                for key in headers
            ]

            print("| " + " | ".join(values) + " |")

    except (OSError, ValueError, TypeError) as e:
        print(f"Error generating Markdown report: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()