"""Verify PostgreSQL SIEM backups by loading a pg_dump script into a scratch database."""
from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

import psycopg2
from psycopg2 import sql

from .config import DashboardConfig

_VERIFY_TABLES = (
    "decisions",
    "xai_bundles",
    "enforced_rules",
    "analyst_feedback",
    "event_logs",
    "auth_sessions",
)


def _find_pg_tool(name: str) -> str:
    """Locate a PostgreSQL client tool (psql / pg_dump) on this machine."""
    found = shutil.which(name)
    if found:
        return found
    patterns = [
        rf"C:\Program Files\PostgreSQL\*\bin\{name}.exe",
        rf"/c/Program Files/PostgreSQL/*/bin/{name}.exe",
        f"/usr/bin/{name}",
        f"/usr/local/bin/{name}",
    ]
    for pattern in patterns:
        matches = sorted(glob.glob(pattern), reverse=True)
        if matches:
            return matches[0]
    raise RuntimeError(f"PostgreSQL client tool '{name}' was not found on this machine.")


def _select_backup_file(
    backup_dir: Optional[Path] = None,
    backup_path: Optional[Path] = None,
) -> Path:
    if backup_path is not None:
        target = Path(backup_path)
        if not target.is_file() or target.stat().st_size == 0:
            raise FileNotFoundError(f"Backup file is missing or empty: {target}")
        return target

    resolved_dir = Path(backup_dir) if backup_dir is not None else DashboardConfig().backup_dir
    if resolved_dir is None or not resolved_dir.is_dir():
        raise FileNotFoundError("Backup directory is not configured or does not exist.")

    candidates = [
        path
        for path in resolved_dir.glob("siem-*.sql")
        if path.is_file() and path.stat().st_size > 0
    ]
    newest = max(candidates, key=lambda path: path.stat().st_mtime, default=None)
    if newest is None:
        raise FileNotFoundError(f"No non-empty siem-*.sql backup found in {resolved_dir}.")
    return newest


def _connect(cfg: DashboardConfig, dbname: str) -> psycopg2.extensions.connection:
    return psycopg2.connect(
        host=cfg.db_host,
        port=int(cfg.db_port),
        dbname=dbname,
        user=cfg.db_user,
        password=cfg.db_password,
        connect_timeout=10,
    )


def verify_latest_backup_restore(
    backup_dir: Optional[Path] = None,
    backup_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Load a pg_dump script into a scratch PostgreSQL database and count table rows."""
    target = _select_backup_file(backup_dir=backup_dir, backup_path=backup_path)
    cfg = DashboardConfig()

    sql_text = target.read_text(encoding="utf-8")
    scratch = f"nidps_restore_verify_{os.getpid()}"

    admin = _connect(cfg, "postgres")
    try:
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(
                sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(scratch))
            )
            cur.execute(
                sql.SQL("CREATE DATABASE {}").format(sql.Identifier(scratch))
            )
    finally:
        admin.close()

    counts: Dict[str, int] = {}
    conn = _connect(cfg, scratch)
    try:
        conn.autocommit = True
        try:
            if "PostgreSQL database dump" not in sql_text[:2048]:
                raise RuntimeError("Backup is not a pg_dump plain-format script.")
            # pg_dump plain-format output contains psql metacommands (e.g.
            # \restrict) and COPY ... FROM stdin blocks that psycopg2's execute()
            # cannot process. Restore through the psql binary, which natively
            # handles both. PGPASSWORD lets psql authenticate without prompting.
            psql = _find_pg_tool("psql")
            cmd = [
                psql,
                "--host", str(cfg.db_host),
                "--port", str(int(cfg.db_port)),
                "--username", str(cfg.db_user),
                "--dbname", scratch,
                "--set", "ON_ERROR_STOP=1",
                "--quiet",
                "--file", str(target),
            ]
            env = dict(os.environ)
            if cfg.db_password is not None:
                env["PGPASSWORD"] = str(cfg.db_password)
            else:
                env.pop("PGPASSWORD", None)
            result = subprocess.run(
                cmd, env=env, capture_output=True, text=True, timeout=600, check=False
            )
            if result.returncode != 0:
                raise RuntimeError(
                    f"psql restore failed: {result.stderr.strip()[:500]}"
                )
            for table in _VERIFY_TABLES:
                with conn.cursor() as cur:
                    cur.execute(sql.SQL("SELECT COUNT(*) FROM {}").format(sql.Identifier(table)))
                    row = cur.fetchone()
                counts[table] = int(row[0]) if row else 0
        finally:
            conn.close()
    except Exception:
        cleanup = _connect(cfg, "postgres")
        try:
            cleanup.autocommit = True
            with cleanup.cursor() as cur:
                cur.execute(
                    sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(scratch))
                )
        finally:
            cleanup.close()
        raise

    return {
        "backup_file": str(target.resolve()),
        "integrity_check": "ok",
        "verified_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "table_counts": counts,
    }


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify a Defense Guard PostgreSQL backup by loading it into a scratch database."
    )
    parser.add_argument(
        "--backup-dir",
        type=Path,
        default=None,
        help="Directory containing siem-*.sql backups (defaults to NIDPS_BACKUP_DIR).",
    )
    parser.add_argument(
        "--backup-file",
        type=Path,
        default=None,
        help="Explicit backup file to restore and verify.",
    )
    args = parser.parse_args(argv)

    try:
        result = verify_latest_backup_restore(
            backup_dir=args.backup_dir,
            backup_path=args.backup_file,
        )
    except Exception as exc:
        print(
            json.dumps(
                {
                    "status": "FAIL",
                    "error_type": type(exc).__name__,
                    "detail": str(exc),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
