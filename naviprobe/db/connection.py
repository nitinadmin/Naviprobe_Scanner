"""Database connection layer — SQLite backend for local, single-container use.

NaviProbe originally targeted AWS RDS Postgres. For the developer-workstation
container it runs entirely on **SQLite** (plus the `sqlite-vec` extension for the
vector memory store), so there is nothing to provision: the whole database is a
single file on a mounted volume.

This module keeps the *same* ``DatabasePool`` surface the rest of the codebase
already uses (``initialize`` / ``acquire`` / ``close`` / ``health_check`` and an
asyncpg-flavoured connection with ``execute`` / ``fetch`` / ``fetchrow`` /
``fetchval`` / ``transaction``) so repositories, the job queue and the workers
did not need to change how they talk to the database.

Design notes:
  - SQLite is a single-writer database. We keep one shared aiosqlite connection
    and serialise access with an ``asyncio.Lock`` acquired for the duration of
    each ``acquire()`` block. Every DB operation in the codebase is short, so
    this is simple and safe for a single node.
  - Postgres ``$1, $2`` placeholders are translated to SQLite ``?`` on the fly,
    and ``dict``/``list`` bind parameters are JSON-encoded, so existing SQL and
    repository code keep working unchanged.
  - A handful of JSON columns are auto-decoded on read (see ``_JSON_COLUMNS``)
    to mirror asyncpg's JSON codec.
  - Timestamp columns are declared ``TIMESTAMP`` and parsed back into
    ``datetime`` objects, so callers that do ``row["created_at"].isoformat()``
    keep working.

Usage (unchanged):
    db = DatabasePool(settings.database_url)
    await db.initialize()
    async with db.acquire() as conn:
        rows = await conn.fetch("SELECT * FROM findings")
    await db.close()
"""

from __future__ import annotations

import asyncio
import datetime as _dt
import json
import logging
import os
import re
import sqlite3
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator

import aiosqlite

logger = logging.getLogger(__name__)

# Columns that hold JSON and should be decoded to Python objects on read,
# mirroring asyncpg's json/jsonb codec. Everything the repositories and the
# vector store store as JSON lives here.
_JSON_COLUMNS = frozenset({
    "agent_log", "agent_usage", "sink_info", "scanned_files",
    "tested_endpoints", "shard_state", "payload", "metadata",
})

_TS_FORMATS = (
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
)

_PLACEHOLDER_RE = re.compile(r"\$(\d+)")


def _convert_timestamp(raw: bytes) -> Any:
    """Parse a stored TIMESTAMP back into a naive datetime (UTC)."""
    text = raw.decode()
    # Drop any timezone suffix — we store UTC and callers only .isoformat().
    core = text.replace("T", " ").split("+")[0].strip()
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return _dt.datetime.strptime(core, fmt)
        except ValueError:
            continue
    return text  # leave as-is if it's an unexpected shape


def _adapt_datetime(value: _dt.datetime) -> str:
    """Store datetimes as UTC 'YYYY-MM-DD HH:MM:SS' text."""
    if value.tzinfo is not None:
        value = value.astimezone(_dt.timezone.utc).replace(tzinfo=None)
    return value.strftime("%Y-%m-%d %H:%M:%S")


# Registered once at import time (module-global, matches sqlite3's model).
sqlite3.register_converter("TIMESTAMP", _convert_timestamp)
sqlite3.register_adapter(_dt.datetime, _adapt_datetime)


def _now_utc() -> str:
    """SQL NOW() — UTC, second precision, parseable by the TIMESTAMP converter."""
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _prepare(sql: str, args: tuple[Any, ...]) -> tuple[str, tuple[Any, ...]]:
    """Rewrite Postgres ``$N`` placeholders to SQLite positional ``?``.

    asyncpg's ``$N`` are *numbered* references: they can appear out of order and
    be reused (e.g. ``SET x = $3 ... WHERE a = $1 AND a = $1``). SQLite ``?`` are
    strictly positional, so we walk the placeholders left-to-right and build a
    new argument tuple where the k-th ``?`` gets ``args[N-1]`` — preserving both
    reordering and reuse. dict/list values are JSON-encoded here too.
    """
    out: list[Any] = []

    def _repl(match: "re.Match[str]") -> str:
        idx = int(match.group(1)) - 1
        out.append(_encode_arg(args[idx]))
        return "?"

    new_sql = _PLACEHOLDER_RE.sub(_repl, sql)
    return new_sql, tuple(out)


def _encode_arg(value: Any) -> Any:
    """JSON-encode dict/list params; pass everything else through."""
    if isinstance(value, (dict, list)):
        return json.dumps(value)
    return value


class _Row(dict):
    """Dict-like row that mirrors what callers expect from asyncpg Records.

    Supports ``row["col"]``, ``.get()`` and ``dict(row)``. JSON columns are
    decoded to Python objects when the row is built.
    """

    @classmethod
    def from_sqlite(cls, row: sqlite3.Row) -> "_Row":
        obj = cls()
        for key in row.keys():
            val = row[key]
            if key in _JSON_COLUMNS and isinstance(val, str):
                try:
                    val = json.loads(val)
                except (ValueError, TypeError):
                    pass
            obj[key] = val
        return obj


class _SqliteConn:
    """asyncpg-flavoured wrapper around a shared aiosqlite connection."""

    def __init__(self, conn: aiosqlite.Connection) -> None:
        self._c = conn
        self._in_tx = False

    async def execute(self, sql: str, *args: Any) -> None:
        sql2, params = _prepare(sql, args)
        await self._c.execute(sql2, params)
        if not self._in_tx:
            await self._c.commit()

    async def executescript(self, script: str) -> None:
        await self._c.executescript(script)

    async def fetch(self, sql: str, *args: Any) -> list[_Row]:
        sql2, params = _prepare(sql, args)
        cur = await self._c.execute(sql2, params)
        rows = await cur.fetchall()
        await cur.close()
        return [_Row.from_sqlite(r) for r in rows]

    async def fetchrow(self, sql: str, *args: Any) -> _Row | None:
        sql2, params = _prepare(sql, args)
        cur = await self._c.execute(sql2, params)
        row = await cur.fetchone()
        await cur.close()
        return _Row.from_sqlite(row) if row is not None else None

    async def fetchval(self, sql: str, *args: Any) -> Any:
        sql2, params = _prepare(sql, args)
        cur = await self._c.execute(sql2, params)
        row = await cur.fetchone()
        await cur.close()
        if row is None:
            return None
        return row[0]

    @asynccontextmanager
    async def transaction(self, immediate: bool = False) -> AsyncGenerator[None, None]:
        """Run a block in a transaction (asyncpg-style ``conn.transaction()``)."""
        await self._c.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
        self._in_tx = True
        try:
            yield
        except BaseException:
            await self._c.rollback()
            self._in_tx = False
            raise
        else:
            await self._c.commit()
            self._in_tx = False

    @property
    def raw(self) -> aiosqlite.Connection:
        """Underlying aiosqlite connection (used by the vector store)."""
        return self._c


def _resolve_sqlite_path(dsn: str) -> str:
    """Turn a DATABASE_URL into a filesystem path for SQLite.

    Accepts ``sqlite:///relative/or/abs.db``, ``sqlite:////abs.db``, a bare
    filesystem path, or ``:memory:``. If a Postgres URL is passed (legacy
    config), fall back to a local file and warn, so the app still boots.
    """
    if not dsn or dsn == ":memory:":
        return dsn or ":memory:"
    if dsn.startswith("sqlite://"):
        # sqlite:///relative.db  -> "relative.db"   (3 slashes: relative path)
        # sqlite:////abs/path.db -> "/abs/path.db"  (4 slashes: absolute path)
        rest = dsn[len("sqlite://"):]
        if rest.startswith("//"):          # absolute
            return "/" + rest.lstrip("/")
        return rest.lstrip("/") or ":memory:"
    if dsn.startswith(("postgres://", "postgresql://")):
        logger.warning(
            "DATABASE_URL points at Postgres, but this build uses SQLite. "
            "Falling back to ./naviprobe.db — set DATABASE_URL=sqlite:///... "
            "(or a file path) to choose the location."
        )
        return "naviprobe.db"
    return dsn  # treat as a plain path


class DatabasePool:
    """SQLite-backed pool with an asyncpg-compatible surface.

    The constructor keeps the historical signature (``min_size`` / ``max_size``
    / ``use_ssl`` / ``ssl_ca_bundle``) so existing callers don't change; the
    SSL/pool-size arguments are ignored for SQLite.
    """

    def __init__(
        self,
        dsn: str,
        min_size: int = 2,
        max_size: int = 10,
        use_ssl: bool = False,
        ssl_ca_bundle: str = "",
    ) -> None:
        self._path = _resolve_sqlite_path(dsn)
        self._conn: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()
        self._vec_enabled = False

    async def initialize(self, run_schema: bool = True) -> None:
        """Open the connection, load sqlite-vec, and create the schema."""
        if self._path not in (":memory:",):
            parent = os.path.dirname(os.path.abspath(self._path))
            os.makedirs(parent, exist_ok=True)

        self._conn = await aiosqlite.connect(
            self._path, detect_types=sqlite3.PARSE_DECLTYPES
        )
        self._conn.row_factory = sqlite3.Row
        await self._conn.create_function("NOW", 0, _now_utc, deterministic=False)
        await self._conn.execute("PRAGMA journal_mode=WAL")
        await self._conn.execute("PRAGMA foreign_keys=ON")
        await self._conn.execute("PRAGMA busy_timeout=5000")

        await self._load_vec_extension()

        if run_schema:
            await self._run_schema()

        logger.info(
            f"SQLite database ready at {self._path} "
            f"(vector search: {'sqlite-vec' if self._vec_enabled else 'python fallback'})"
        )

    async def _load_vec_extension(self) -> None:
        """Best-effort load of the sqlite-vec extension for the memory store."""
        try:
            import sqlite_vec  # noqa: WPS433 (optional dependency)

            await self._conn.enable_load_extension(True)
            await self._conn.load_extension(sqlite_vec.loadable_path())
            await self._conn.enable_load_extension(False)
            self._vec_enabled = True
            logger.info("sqlite-vec extension loaded")
        except Exception as e:  # noqa: BLE001 — degrade gracefully
            self._vec_enabled = False
            logger.warning(
                f"sqlite-vec unavailable ({e}); vector memory will use the "
                f"pure-Python fallback (fine for a single workstation)."
            )

    async def _run_schema(self) -> None:
        from naviprobe.db.schema import SCHEMA_SQL

        assert self._conn is not None
        await self._conn.executescript(SCHEMA_SQL)
        await self._conn.commit()
        logger.info("Database schema initialized")

    @asynccontextmanager
    async def acquire(self) -> AsyncGenerator[_SqliteConn, None]:
        """Acquire the (single) connection, serialised by an async lock."""
        if self._conn is None:
            raise RuntimeError("Database not initialized. Call initialize() first.")
        async with self._lock:
            yield _SqliteConn(self._conn)

    async def close(self) -> None:
        if self._conn is not None:
            await self._conn.close()
            self._conn = None
            logger.info("SQLite database closed")

    @property
    def is_connected(self) -> bool:
        return self._conn is not None

    @property
    def vec_enabled(self) -> bool:
        """True when the sqlite-vec extension is loaded and usable."""
        return self._vec_enabled

    async def health_check(self) -> bool:
        try:
            async with self.acquire() as conn:
                await conn.fetchval("SELECT 1")
            return True
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Database health check failed: {e}")
            return False
