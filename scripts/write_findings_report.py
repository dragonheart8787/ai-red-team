"""Write the findings report of one engagement (D69-REPORT, plan items 317, 319 and 320).

    .venv/bin/python scripts/write_findings_report.py ENGAGEMENT --out NEW_DIRECTORY [--lang zh|en]

Started by hand. It makes NEW_DIRECTORY, outside the repository, with two files: ``findings.json``,
which is the report in both languages, and ``findings.zh.md`` or ``findings.en.md``, made from it.
It only reads the database, asks no model and sends nothing to any target.

It ends with 0 when both files are there; with 2 when it refuses (a shadow's engagement, one that
is not there, a directory that exists or is inside the repository); with 1 when reading or writing
failed. Unless it ends with 0 there is no NEW_DIRECTORY: the files are written beside it, in a
directory whose name ends with ``.partial``, which gets its name when both are whole.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from control_plane.config import load_dotenv  # noqa: E402
from control_plane.reporting import gate, render, rules  # noqa: E402

OUT_EXISTS = "output_exists"
OUT_IN_REPOSITORY = "output_in_repository"
OUT_NO_PARENT = "output_parent_not_found"
SAYS = {
    gate.SHADOW_REFUSED: "影子的 engagement 不能產生報告 / no report of a shadow's engagement",
    gate.NOT_FOUND: "找不到這個 engagement / there is no such engagement",
    OUT_EXISTS: "輸出目錄已存在，請換一個新的名稱 / the output directory exists; give a new one",
    OUT_IN_REPOSITORY: "輸出目錄不能在 repo 裡面 / the output may not be inside the repository",
    OUT_NO_PARENT: "輸出目錄的上一層不存在 / the directory above the output is not there",
}


class Refused(RuntimeError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def destination(out: Path) -> Path:
    """Where the report goes, with every symbolic link above it followed."""
    if os.path.lexists(out):
        raise Refused(OUT_EXISTS)
    try:
        parent = out.parent.resolve(strict=True)
    except OSError:
        raise Refused(OUT_NO_PARENT) from None
    if not parent.is_dir() or out.name in ("", ".", ".."):
        raise Refused(OUT_NO_PARENT)
    if parent.is_relative_to(ROOT):
        raise Refused(OUT_IN_REPOSITORY)
    return parent / out.name


def write(files: dict[str, str], where: Path) -> None:
    """All of ``files`` in the new directory ``where``, or nothing with that name."""
    partial = Path(tempfile.mkdtemp(prefix=f".{where.name}.", suffix=".partial", dir=where.parent))
    try:
        for name, content in files.items():
            with open(partial / name, "x", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
        if os.path.lexists(where):
            raise Refused(OUT_EXISTS)
        os.rename(partial, where)
    except BaseException:
        shutil.rmtree(partial, ignore_errors=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write the findings report of one engagement.")
    parser.add_argument("engagement")
    parser.add_argument("--out", type=Path, required=True, help="a directory that is not there yet")
    parser.add_argument("--lang", choices=rules.LANGUAGES, default="zh")
    args = parser.parse_args(argv)
    try:
        where = destination(args.out)
        load_dotenv()
        report = render.build(gate.load(args.engagement), datetime.now(UTC))
        content = render.as_json(report)
        write({"findings.json": content,
               f"findings.{args.lang}.md": render.markdown(json.loads(content), args.lang)}, where)
    except (Refused, gate.ReportRefused) as refused:
        print(f"refused: {refused.code}: {SAYS[refused.code]}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - whatever it was, there is no report
        print(f"failed: {type(exc).__name__}: 沒有產生報告 / no report was written",
              file=sys.stderr)
        return 1
    print(f"written: {where}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
