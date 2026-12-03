"""Per-repo dirty flag queue with LISTEN/NOTIFY and poll fallback.

Postgres is the durable production backend. SQLite is unit-test only.
"""
from __future__ import annotations
import re
import sqlite3
import threading
import time
from pathlib import Path

__all__ = ['EventQueueError', 'NOTIFY_CHANNEL', 'DEFAULT_DEDUPE_TTL_S', 'DEFAULT_POLL_FALLBACK_S', 'assert_allowed_target', 'PostgresDirtyFlagStore', 'SqliteTestDirtyFlagStore']

NOTIFY_CHANNEL = 'sovworks_repo_dirty'
DEFAULT_DEDUPE_TTL_S = 86400.0
DEFAULT_POLL_FALLBACK_S = 2.0
_FORBIDDEN = frozenset({'gateway-checks', 'sov-qa'})
_REPO_RE = re.compile(r'[a-z0-9-]+')

class EventQueueError(RuntimeError):
    pass

def assert_allowed_target(repo):
    if isinstance(repo, str) and repo.strip().lower() in _FORBIDDEN:
        raise EventQueueError('forbidden_repo')
    if not isinstance(repo, str) or _REPO_RE.fullmatch(repo) is None or repo in {'.', '..'}:
        raise EventQueueError('invalid_repo')
    return repo

def _validate_delivery(delivery_id):
    if not isinstance(delivery_id, str) or not delivery_id or delivery_id.strip() != delivery_id or not delivery_id.isascii() or any(ord(c) < 32 or ord(c) == 127 for c in delivery_id):
        raise EventQueueError('invalid_delivery_id')
    return delivery_id

def _fetch_value(row, index=0, key='generation'):
    if row is None:
        return None
    if isinstance(row, dict):
        return row.get(key)
    try:
        return row[key]
    except Exception:
        pass
    try:
        return row[index]
    except Exception:
        return None

def _cursor(conn):
    if hasattr(conn, 'cursor'):
        try:
            return conn.cursor()
        except Exception:
            pass
    return conn

def _execute(conn, sql, params=()):
    cur = _cursor(conn)
    cur.execute(sql, params)
    return cur

def _commit(conn):
    if hasattr(conn, 'commit'):
        conn.commit()

def _close(obj):
    try:
        if obj is not None and hasattr(obj, 'close'):
            obj.close()
    except Exception:
        pass

class PostgresDirtyFlagStore:
    def __init__(self, dsn, *, connect_fn=None, dedupe_ttl_s=DEFAULT_DEDUPE_TTL_S, now_fn=None):
        if not isinstance(dsn, str) or not dsn:
            raise EventQueueError('invalid_dsn')
        self._dsn = dsn
        self._connect_fn = connect_fn
        self._dedupe_ttl_s = float(dedupe_ttl_s)
        self._now_fn = now_fn or time.time
    def _now(self):
        return float(self._now_fn())
    def _connect(self):
        if self._connect_fn is not None:
            try:
                return self._connect_fn(self._dsn)
            except TypeError:
                try:
                    return self._connect_fn()
                except Exception:
                    raise EventQueueError('postgres_unavailable') from None
            except Exception:
                raise EventQueueError('postgres_unavailable') from None
        try:
            import psycopg
            return psycopg.connect(self._dsn)
        except Exception:
            raise EventQueueError('postgres_unavailable') from None
    def ensure_schema(self):
        conn = None
        try:
            conn = self._connect()
            _execute(conn, 'CREATE TABLE IF NOT EXISTS repo_dirty_flags (repo TEXT PRIMARY KEY, generation BIGINT NOT NULL DEFAULT 0, dirty BOOLEAN NOT NULL DEFAULT FALSE, updated_at DOUBLE PRECISION NOT NULL, last_delivery_id TEXT)')
            _execute(conn, 'CREATE TABLE IF NOT EXISTS webhook_deliveries (delivery_id TEXT PRIMARY KEY, repo TEXT NOT NULL, received_at DOUBLE PRECISION NOT NULL)')
            _commit(conn)
        except Exception:
            raise EventQueueError('queue_unavailable') from None
        finally:
            _close(conn)
    def mark_repo_dirty(self, repo, delivery_id):
        assert_allowed_target(repo)
        _validate_delivery(delivery_id)
        now = self._now()
        cutoff = now - self._dedupe_ttl_s
        conn = None
        try:
            conn = self._connect()
            _execute(conn, 'DELETE FROM webhook_deliveries WHERE received_at < %s', (cutoff,))
            cur = _execute(conn, 'INSERT INTO webhook_deliveries (delivery_id, repo, received_at) VALUES (%s, %s, %s) ON CONFLICT (delivery_id) DO NOTHING RETURNING delivery_id', (delivery_id, repo, now))
            inserted_row = cur.fetchone() if hasattr(cur, 'fetchone') else None
            inserted = _fetch_value(inserted_row, 0, 'delivery_id')
            if inserted is None:
                _commit(conn)
                return {'duplicate': True, 'enqueued': False, 'repo': repo, 'generation': None}
            cur = _execute(conn, 'INSERT INTO repo_dirty_flags (repo, generation, dirty, updated_at, last_delivery_id) VALUES (%s, 1, TRUE, %s, %s) ON CONFLICT(repo) DO UPDATE SET generation = repo_dirty_flags.generation + 1, dirty = TRUE, updated_at = EXCLUDED.updated_at, last_delivery_id = EXCLUDED.last_delivery_id RETURNING generation', (repo, now, delivery_id))
            row = cur.fetchone() if hasattr(cur, 'fetchone') else None
            gen = _fetch_value(row, 0, 'generation')
            _execute(conn, 'SELECT pg_notify(%s, %s)', (NOTIFY_CHANNEL, repo))
            _commit(conn)
            return {'duplicate': False, 'enqueued': True, 'repo': repo, 'generation': int(gen) if gen is not None else None}
        except Exception:
            try:
                if hasattr(conn, 'rollback'):
                    conn.rollback()
            except Exception:
                pass
            raise EventQueueError('queue_unavailable') from None
        finally:
            _close(conn)
    def claim_dirty_repos(self):
        conn = None
        try:
            conn = self._connect()
            cur = _execute(conn, 'SELECT repo, generation, updated_at, last_delivery_id FROM repo_dirty_flags WHERE dirty = TRUE ORDER BY updated_at ASC, repo ASC')
            rows = cur.fetchall() if hasattr(cur, 'fetchall') else []
            out = []
            for row in rows or []:
                if isinstance(row, dict):
                    out.append({'repo': row.get('repo'), 'generation': int(row.get('generation')), 'updated_at': float(row.get('updated_at')), 'last_delivery_id': row.get('last_delivery_id')})
                else:
                    out.append({'repo': row[0], 'generation': int(row[1]), 'updated_at': float(row[2]), 'last_delivery_id': row[3]})
            return out
        except Exception:
            raise EventQueueError('queue_unavailable') from None
        finally:
            _close(conn)
    def ack_repo_clean(self, repo, claimed_generation):
        assert_allowed_target(repo)
        generation = int(claimed_generation)
        conn = None
        try:
            conn = self._connect()
            cur = _execute(conn, 'UPDATE repo_dirty_flags SET dirty = FALSE WHERE repo = %s AND generation = %s', (repo, generation))
            _commit(conn)
            count = getattr(cur, 'rowcount', None)
            return bool(count and count > 0)
        except Exception:
            raise EventQueueError('queue_unavailable') from None
        finally:
            _close(conn)
    def wait_for_dirty_event(self, timeout_s=DEFAULT_POLL_FALLBACK_S):
        try:
            capped = float(timeout_s)
        except Exception:
            capped = DEFAULT_POLL_FALLBACK_S
        capped = max(0.0, min(capped, DEFAULT_POLL_FALLBACK_S))
        conn = None
        try:
            conn = self._connect()
            _execute(conn, 'LISTEN ' + NOTIFY_CHANNEL)
            _commit(conn)
            if hasattr(conn, 'notifies'):
                for _notify in conn.notifies(timeout=capped):
                    return True
                return False
            import select as _select
            ready, _w, _x = _select.select([conn], [], [], capped)
            if not ready:
                return False
            if hasattr(conn, 'poll'):
                conn.poll()
            notifies = getattr(conn, 'notifies', None)
            if callable(notifies):
                return False
            return bool(notifies)
        except Exception:
            raise EventQueueError('queue_unavailable') from None
        finally:
            _close(conn)

class SqliteTestDirtyFlagStore:
    """Unit-test-only SQLite backend with identical semantics."""
    def __init__(self, db_path, *, dedupe_ttl_s=DEFAULT_DEDUPE_TTL_S, now_fn=None):
        self._db_path = str(db_path)
        self._dedupe_ttl_s = float(dedupe_ttl_s)
        self._now_fn = now_fn or time.time
        self._wake = threading.Event()
        self._lock = threading.Lock()
    def _now(self):
        return float(self._now_fn())
    def _connect(self):
        conn = sqlite3.connect(self._db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('PRAGMA synchronous=FULL')
        conn.execute('PRAGMA busy_timeout=5000')
        return conn
    def ensure_schema(self):
        conn = self._connect()
        try:
            conn.execute('CREATE TABLE IF NOT EXISTS repo_dirty_flags (repo TEXT PRIMARY KEY, generation BIGINT NOT NULL DEFAULT 0, dirty BOOLEAN NOT NULL DEFAULT FALSE, updated_at DOUBLE PRECISION NOT NULL, last_delivery_id TEXT)')
            conn.execute('CREATE TABLE IF NOT EXISTS webhook_deliveries (delivery_id TEXT PRIMARY KEY, repo TEXT NOT NULL, received_at DOUBLE PRECISION NOT NULL)')
            conn.commit()
        finally:
            conn.close()
    def mark_repo_dirty(self, repo, delivery_id):
        assert_allowed_target(repo)
        _validate_delivery(delivery_id)
        now = self._now()
        cutoff = now - self._dedupe_ttl_s
        with self._lock:
            conn = self._connect()
            try:
                conn.execute('CREATE TABLE IF NOT EXISTS repo_dirty_flags (repo TEXT PRIMARY KEY, generation BIGINT NOT NULL DEFAULT 0, dirty BOOLEAN NOT NULL DEFAULT FALSE, updated_at DOUBLE PRECISION NOT NULL, last_delivery_id TEXT)')
                conn.execute('CREATE TABLE IF NOT EXISTS webhook_deliveries (delivery_id TEXT PRIMARY KEY, repo TEXT NOT NULL, received_at DOUBLE PRECISION NOT NULL)')
                conn.execute('DELETE FROM webhook_deliveries WHERE received_at < ?', (cutoff,))
                cur = conn.execute('INSERT OR IGNORE INTO webhook_deliveries (delivery_id, repo, received_at) VALUES (?, ?, ?)', (delivery_id, repo, now))
                if cur.rowcount != 1:
                    conn.commit()
                    return {'duplicate': True, 'enqueued': False, 'repo': repo, 'generation': None}
                cur = conn.execute('INSERT INTO repo_dirty_flags (repo, generation, dirty, updated_at, last_delivery_id) VALUES (?, 1, 1, ?, ?) ON CONFLICT(repo) DO UPDATE SET generation = repo_dirty_flags.generation + 1, dirty = 1, updated_at = excluded.updated_at, last_delivery_id = excluded.last_delivery_id RETURNING generation', (repo, now, delivery_id))
                fetched = cur.fetchone()
                gen = fetched[0] if fetched is not None else None
                conn.commit()
            finally:
                conn.close()
        self._wake.set()
        return {'duplicate': False, 'enqueued': True, 'repo': repo, 'generation': int(gen) if gen is not None else None}
    def claim_dirty_repos(self):
        conn = self._connect()
        try:
            conn.execute('CREATE TABLE IF NOT EXISTS repo_dirty_flags (repo TEXT PRIMARY KEY, generation BIGINT NOT NULL DEFAULT 0, dirty BOOLEAN NOT NULL DEFAULT FALSE, updated_at DOUBLE PRECISION NOT NULL, last_delivery_id TEXT)')
            rows = conn.execute('SELECT repo, generation, updated_at, last_delivery_id FROM repo_dirty_flags WHERE dirty = 1 ORDER BY updated_at ASC, repo ASC').fetchall()
            return [{'repo': r['repo'], 'generation': int(r['generation']), 'updated_at': float(r['updated_at']), 'last_delivery_id': r['last_delivery_id']} for r in rows]
        finally:
            conn.close()
    def ack_repo_clean(self, repo, claimed_generation):
        assert_allowed_target(repo)
        conn = self._connect()
        try:
            cur = conn.execute('UPDATE repo_dirty_flags SET dirty = 0 WHERE repo = ? AND generation = ?', (repo, int(claimed_generation)))
            conn.commit()
            return bool(cur.rowcount and cur.rowcount > 0)
        finally:
            conn.close()
    def wait_for_dirty_event(self, timeout_s=DEFAULT_POLL_FALLBACK_S):
        try:
            capped = float(timeout_s)
        except Exception:
            capped = DEFAULT_POLL_FALLBACK_S
        capped = max(0.0, min(capped, DEFAULT_POLL_FALLBACK_S))
        fired = self._wake.wait(capped)
        if fired:
            self._wake.clear()
            return True
        return False
