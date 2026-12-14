from pathlib import Path

import click
from openai import OpenAIError
from openairequests import OpenAIRequest


@click.command()
@click.argument("report_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--model", default="gpt-3.5-turbo")
@click.option("--user_input")
def main(report_file: Path, model: str, user_input: str | None):
    try:
        report = report_file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise click.ClickException(f"Error reading {report_file}: {exc}") from exc

    if not report.strip():
        raise click.ClickException("The report file is empty.")

    try:
        summary = OpenAIRequest(report, model, user_input).generate_description()
    except (OpenAIError, RuntimeError) as exc:
        raise click.ClickException("Could not generate the report summary.") from exc
    click.echo(summary)


if __name__ == "__main__":
    main()
