"""Role-separated receipt reader helper executed under sovworks-author."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def read_receipt_file(receipt_path: str) -> dict[str, Any]:
    """Read a JSON receipt file strictly without creating or mutating state."""
    path = Path(receipt_path)
    if not path.is_file():
        return {"exists": False}
    # AuthorCallbackAgent numbers successive rounds initial.json, initial_r2.json, ...
    latest = path
    number = 2
    while (candidate := path.with_name(f"{path.stem}_r{number}{path.suffix}")).is_file():
        latest = candidate
        number += 1
    return {"exists": True, "receipt": json.loads(latest.read_text(encoding="utf-8"))}


def main() -> int:
    req = json.loads(sys.stdin.read())
    print(json.dumps(read_receipt_file(str(req["receipt_path"]))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
