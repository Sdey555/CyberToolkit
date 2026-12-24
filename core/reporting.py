"""Opt-in structured export of the last completed operation."""
import json
from dataclasses import asdict
from pathlib import Path

from core.exceptions import CoreException
from core.version import VERSION


class ReportError(CoreException):
    pass


def export_result(module: str, result: object, filename: str) -> Path:
    if not isinstance(filename, str) or not filename.strip():
        raise ReportError("Report path cannot be empty.")
    try:
        path = Path(filename.strip()).expanduser()
        payload = {
            "toolkit_version": VERSION,
            "module": module,
            "result": asdict(result),
        }
        # Serialize before opening so serialization failures cannot create a file.
        content = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False)
        with path.open("x", encoding="utf-8") as report:
            report.write(content + "\n")
        return path
    except FileExistsError as exc:
        raise ReportError("Report already exists; choose a new filename.") from exc
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        raise ReportError(f"Could not export report: {exc}") from exc
