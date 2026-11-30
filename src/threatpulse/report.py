import json
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

Cell = str | bool | float | int | None


class Format(StrEnum):
    md = "md"
    json = "json"


@dataclass
class Report:
    command: str
    fields: dict[str, Cell] = field(default_factory=dict)
    tables: dict[str, list[dict[str, Cell]]] = field(default_factory=dict)


def display(value: Cell) -> str:
    if value is None:
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    collapsed = " ".join(str(value).split())
    return "".join(
        char if char.isprintable() else "\N{REPLACEMENT CHARACTER}" for char in collapsed
    )


def escape(value: Cell) -> str:
    return "".join(
        f"&#{ord(char)};" if char in "&<>\\`*_[]|~{}!:" else char for char in display(value)
    )


def markdown(report: Report) -> str:
    lines = [f"# ThreatPulse: {report.command}", ""]
    for key, value in report.fields.items():
        lines.append(f"- **{key.replace('_', ' ').capitalize()}:** {escape(value)}")
    for title, rows in report.tables.items():
        lines.extend(("", f"## {title.capitalize()}", ""))
        if not rows:
            lines.append("No entries.")
            continue
        lines.append("| " + " | ".join(escape(key) for key in rows[0]) + " |")
        lines.append("| " + " | ".join("---" for _ in rows[0]) + " |")
        lines.extend(
            "| " + " | ".join(escape(value) for value in row.values()) + " |" for row in rows
        )
    return "\n".join(lines) + "\n"


def emit(report: Report, format_: Format | None, output: Path | None, console: Console) -> None:
    if format_ is None and output is not None:
        format_ = Format.json if output.suffix.lower() == ".json" else Format.md
    if format_ is not None:
        if format_ == Format.json:
            body = (
                json.dumps(
                    {"command": report.command, **report.fields, **report.tables},
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n"
            )
        else:
            body = markdown(report)
        if output:
            output.write_text(body, encoding="utf-8")
        else:
            console.file.write(body)
        return
    console.print(Text(f"ThreatPulse: {report.command}", style="bold"))
    for key, value in report.fields.items():
        console.print(Text(f"{key.replace('_', ' ').capitalize()}: {display(value)}"))
    for title, rows in report.tables.items():
        if not rows:
            console.print(Text(f"{title.capitalize()}: no entries"))
            continue
        table = Table(title=title.capitalize())
        for key in rows[0]:
            table.add_column(key.replace("_", " ").capitalize())
        for row in rows:
            table.add_row(*(Text(display(value)) for value in row.values()))
        console.print(table)
