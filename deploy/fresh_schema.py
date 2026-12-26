"""Print only the new SS14 tables for an existing CM API database. Never execute SQL."""

import re
from pathlib import Path

schema = (Path(__file__).resolve().parents[1] / "backend/schema/cmapi.sql").read_text(
    encoding="utf-8"
)
tables = re.findall(r"^CREATE TABLE (ss14_\w+) \(([^;]+);", schema, re.MULTILINE)
expected = {"ss14_identities", "ss14_launch_tickets", "ss14_sessions", "ss14_name_history"}
if len(tables) != 4 or {name for name, _ in tables} != expected:
    raise SystemExit("Unexpected CM API schema. Review before upgrading.")
for name, definition in tables:
    print(f"CREATE TABLE {name} ({definition};\n")
