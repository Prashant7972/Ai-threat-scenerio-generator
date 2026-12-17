"""SQL and JSON database dump export & import utilities (supports client DB dump interchange)."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .database import DEFAULT_DB_PATH, SUPPORTED_TABLES, ThreatScenarioDB


def export_sql_dump(output_path: Path, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Export the database to a portable SQLite/SQL dump file with SHA-256 verification."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with ThreatScenarioDB(db_path) as db:
        sql_lines = list(db.conn.iterdump())
        counts = db.get_summary_counts()
    content = "\n".join(sql_lines) + "\n"
    raw = content.encode("utf-8")
    output_path.write_bytes(raw)
    return {
        "format": "sql",
        "path": str(output_path),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "tables": counts,
    }


def export_json_dump(output_path: Path, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Export all relational tables into a deterministic JSON DB dump."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tables_data: dict[str, list[dict[str, Any]]] = {}
    with ThreatScenarioDB(db_path) as db:
        for table in SUPPORTED_TABLES:
            rows = db.conn.execute(f"SELECT * FROM {table}").fetchall()
            tables_data[table] = [dict(r) for r in rows]
        counts = db.get_summary_counts()
    dump_obj = {
        "schema_version": "1.0.0",
        "exported_at": datetime.now(UTC).isoformat(),
        "tables": tables_data,
    }
    raw = (json.dumps(dump_obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    output_path.write_bytes(raw)
    return {
        "format": "json",
        "path": str(output_path),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "tables": counts,
    }


def import_json_dump(json_path: Path, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Import a JSON DB dump into the SQLite database using parameterized upserts."""
    payload = json.loads(Path(json_path).read_text(encoding="utf-8"))
    tables = payload.get("tables")
    if not isinstance(tables, dict):
        raise ValueError("JSON DB dump must contain a 'tables' mapping")
    imported_counts: dict[str, int] = {}
    with ThreatScenarioDB(db_path) as db:
        with db.conn:
            for table in SUPPORTED_TABLES:
                rows = tables.get(table) or []
                if not rows:
                    continue
                cols = [r["name"] for r in db.conn.execute(f"PRAGMA table_info({table})").fetchall()]
                valid_cols = set(cols)
                count = 0
                for row in rows:
                    filtered = {k: v for k, v in row.items() if k in valid_cols}
                    if not filtered:
                        continue
                    col_list = ", ".join(filtered.keys())
                    placeholders = ", ".join("?" for _ in filtered)
                    db.conn.execute(
                        f"INSERT OR REPLACE INTO {table} ({col_list}) VALUES ({placeholders})",
                        list(filtered.values()),
                    )
                    count += 1
                imported_counts[table] = count
    return {"format": "json", "imported_tables": imported_counts}


def _strip_postgres_preamble(sql_text: str) -> str:
    """Translate PostgreSQL pg_dump DDL/preamble directives into SQLite-compatible SQL without touching string literals."""
    cleaned_lines: list[str] = []
    for line in sql_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("SET ", "SELECT pg_catalog.", "\\connect", "\\restrict", "\\unrestrict", "CREATE EXTENSION", "COMMENT ON", "ALTER TABLE ")):
            if stripped.startswith("ALTER TABLE ") and "OWNER TO" not in stripped and "ENABLE ROW LEVEL" not in stripped:
                cleaned_lines.append(line)
            continue
        if stripped.upper().startswith(("CREATE ", "ALTER ")):
            line = re.sub(r"\bpublic\.", "", line)
            line = re.sub(r"::\s*[a-zA-Z_][a-zA-Z0-9_ \[\]]*", "", line)
        elif stripped.upper().startswith("INSERT INTO "):
            line = re.sub(r"^INSERT INTO\s+public\.", "INSERT INTO ", line, flags=re.IGNORECASE)
        cleaned_lines.append(line)
    return "\n".join(cleaned_lines)


def _import_postgres_copy_blocks(sql_text: str, conn: sqlite3.Connection) -> int:
    """Import PostgreSQL `COPY table (cols) FROM stdin; ... \\.` blocks via parameterized inserts."""
    lines = sql_text.splitlines()
    imported_rows = 0
    idx = 0
    copy_re = re.compile(r"^COPY\s+(?:public\.)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]+)\)\s+FROM\s+stdin;\s*$", re.IGNORECASE)
    while idx < len(lines):
        match = copy_re.match(lines[idx].strip())
        if not match:
            idx += 1
            continue
        table_name = match.group(1)
        if table_name == "prompts":
            table_name = "prompts_sample"
        cols = [c.strip().strip('"') for c in match.group(2).split(",")]
        idx += 1
        if table_name not in SUPPORTED_TABLES:
            while idx < len(lines) and lines[idx].strip() != r"\.":
                idx += 1
            idx += 1
            continue
        valid_cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}
        col_indices = [
            (i, f"{c}_json" if c not in valid_cols and f"{c}_json" in valid_cols else c)
            for i, c in enumerate(cols)
            if c in valid_cols or f"{c}_json" in valid_cols
        ]
        insert_cols = ", ".join(c for _, c in col_indices)
        placeholders = ", ".join("?" for _ in col_indices)
        while idx < len(lines) and lines[idx].strip() != r"\.":
            raw_row = lines[idx]
            idx += 1
            if not raw_row:
                continue
            fields = raw_row.split("\t")
            values = [None if (i >= len(fields) or fields[i] == r"\N") else fields[i] for i, _ in col_indices]
            conn.execute(f"INSERT OR REPLACE INTO {table_name} ({insert_cols}) VALUES ({placeholders})", values)
            imported_rows += 1
        idx += 1
    return imported_rows


def import_sql_dump(sql_path: Path, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Import a SQL dump (.sql) into a fresh or target SQLite database."""
    sql_text = Path(sql_path).read_text(encoding="utf-8")
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    # Handle SQLite iterdump() output directly without modifying string contents
    if sql_text.lstrip().startswith(("PRAGMA foreign_keys=OFF;", "BEGIN TRANSACTION;")):
        if db_path.exists():
            db_path.unlink()
        conn = sqlite3.connect(str(db_path))
        try:
            conn.executescript(sql_text)
            conn.commit()
        finally:
            conn.close()
        with ThreatScenarioDB(db_path) as db:
            return {"format": "sql", "tables": db.get_summary_counts()}

    # Otherwise initialize schema and import PostgreSQL COPY blocks + DDL/DML statements
    with ThreatScenarioDB(db_path) as db:
        copy_rows = _import_postgres_copy_blocks(sql_text, db.conn)
        # Strip COPY ... \. blocks before executescript
        stripped_sql = re.sub(
            r"COPY\s+(?:public\.)?[a-zA-Z_][a-zA-Z0-9_]*\s*\([^)]+\)\s+FROM\s+stdin;.*?\\\.",
            "",
            _strip_postgres_preamble(sql_text),
            flags=re.DOTALL | re.IGNORECASE,
        )
        if stripped_sql.strip():
            db.conn.executescript(stripped_sql)
        db.conn.commit()
        return {"format": "sql", "copy_rows_imported": copy_rows, "tables": db.get_summary_counts()}


def import_db_dump(dump_path: Path, db_path: Path = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Import an external DB dump (.json, .sql, .db, .sqlite) into the local ThreatScenarioDB."""
    dump_path = Path(dump_path)
    if not dump_path.is_file():
        raise FileNotFoundError(f"DB dump not found: {dump_path}")
    suffix = dump_path.suffix.lower()
    if suffix == ".json":
        return import_json_dump(dump_path, db_path)
    if suffix == ".sql":
        return import_sql_dump(dump_path, db_path)
    if suffix in (".db", ".sqlite", ".sqlite3"):
        db_path = Path(db_path)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(dump_path, db_path)
        with ThreatScenarioDB(db_path) as db:
            return {"format": "sqlite", "tables": db.get_summary_counts()}
    raise ValueError(f"Unsupported DB dump format '{dump_path.suffix}'. Expected .sql, .json, .db, or .sqlite")
