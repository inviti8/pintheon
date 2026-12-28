"""Who and what may use the node's data besides the owner.

Keys are secrets the owner hands to an app or an agent. Each carries its own
limits, and the node keeps only a hash of it. Links record which page a
database belongs to. Both live in one small SQLite file beside the databases,
so they work whether or not the owner is logged in.
"""

import hashlib
import json
import os
import re
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

from . import DataError, _clean_name

KEY_PREFIX = 'pk_'
FILE_LEVELS = ('none', 'read', 'write')
DATA_LEVELS = ('none', 'read', 'write', 'structure')
MAX_KEYS = 100
HOMEPAGE = 'homepage'

_DATABASE_ID = re.compile(r'^[a-f0-9]{16}$')
_KEY = re.compile(r'^pk_[A-Za-z0-9_-]{43}$')
_CID = re.compile(r'^(Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{50,100})$')
_TIME = '%Y-%m-%dT%H:%M:%SZ'


def _now():
    return datetime.now(timezone.utc)


def clean_permissions(given):
    """The permissions of a key in their stored form. Anything not asked for
    is off."""
    given = given if isinstance(given, dict) else {}
    files = given.get('files', 'none')
    databases = given.get('databases', 'none')
    if files not in FILE_LEVELS or databases not in DATA_LEVELS:
        raise DataError('A permission is not understood.')
    only = {}
    listed = given.get('only') or {}
    if not isinstance(listed, dict):
        raise DataError('A permission is not understood.')
    for database_id, level in listed.items():
        if not isinstance(database_id, str) or not _DATABASE_ID.match(database_id) or level not in DATA_LEVELS:
            raise DataError('A permission is not understood.')
        only[database_id] = level
    return {'files': files, 'databases': databases, 'only': only, 'create_databases': given.get('create_databases') is True,
            'homepage': given.get('homepage') is True}


def allows_files(key, need):
    return FILE_LEVELS.index(key['permissions']['files']) >= FILE_LEVELS.index(need)


def database_level(key, database_id):
    permissions = key['permissions']
    return permissions['only'].get(database_id, permissions['databases'])


def allows_database(key, database_id, need):
    return DATA_LEVELS.index(database_level(key, database_id)) >= DATA_LEVELS.index(need)


def clean_page(page):
    if page == HOMEPAGE or (isinstance(page, str) and _CID.match(page)):
        return page
    raise DataError('A page is the homepage or a file on this node.')


class Registry:
    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self._ready = False

    @contextmanager
    def _open(self):
        with self._lock:
            new = not os.path.exists(self.path)
            if new:
                os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
            connection = sqlite3.connect(self.path, timeout=10, isolation_level=None)
            try:
                connection.row_factory = sqlite3.Row
                if not self._ready:
                    connection.execute('CREATE TABLE IF NOT EXISTS keys (id TEXT PRIMARY KEY, name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, '
                                       'hint TEXT NOT NULL, permissions TEXT NOT NULL, created TEXT NOT NULL, expires TEXT, last_used TEXT)')
                    connection.execute('CREATE TABLE IF NOT EXISTS links (page TEXT PRIMARY KEY, database_id TEXT NOT NULL, created TEXT NOT NULL)')
                    connection.execute('CREATE TABLE IF NOT EXISTS policies (page TEXT NOT NULL, sheet_id INTEGER NOT NULL, see INTEGER NOT NULL, '
                                       'adds INTEGER NOT NULL, see_columns TEXT NOT NULL, add_columns TEXT NOT NULL, PRIMARY KEY (page, sheet_id))')
                    self._ready = True
                connection.execute('BEGIN IMMEDIATE')
                yield connection
                connection.execute('COMMIT')
            except BaseException:
                if connection.in_transaction:
                    connection.execute('ROLLBACK')
                raise
            finally:
                connection.close()
            if new:
                try:
                    os.chmod(self.path, 0o600)
                except OSError:
                    pass

    # ---- keys ----

    @staticmethod
    def _public(row):
        return {'id': row['id'], 'name': row['name'], 'hint': row['hint'], 'permissions': json.loads(row['permissions']),
                'created': row['created'], 'expires': row['expires'], 'last_used': row['last_used']}

    @staticmethod
    def _hash(secret):
        return hashlib.sha256(secret.encode('utf-8')).hexdigest()

    def create_key(self, name, permissions, expires_hours=None):
        """Returns the key's record and the secret. The secret is not kept and
        cannot be shown again."""
        name = _clean_name(name, 'key')
        permissions = clean_permissions(permissions)
        expires = None
        if expires_hours not in (None, '', 0):
            try:
                hours = float(expires_hours)
            except (TypeError, ValueError):
                raise DataError('The expiry is not understood.')
            if not 0 < hours <= 24 * 3660:
                raise DataError('The expiry is not understood.')
            expires = (_now() + timedelta(hours=hours)).strftime(_TIME)
        secret = KEY_PREFIX + secrets.token_urlsafe(32)
        with self._open() as db:
            if db.execute('SELECT COUNT(*) FROM keys').fetchone()[0] >= MAX_KEYS:
                raise DataError(f'A node can have at most {MAX_KEYS} keys. Remove one first.')
            if db.execute('SELECT 1 FROM keys WHERE lower(name) = lower(?)', (name,)).fetchone():
                raise DataError(f'There is already a key called "{name}".')
            key_id = secrets.token_hex(4)
            db.execute('INSERT INTO keys (id, name, hash, hint, permissions, created, expires) VALUES (?, ?, ?, ?, ?, ?, ?)',
                       (key_id, name, self._hash(secret), secret[:7], json.dumps(permissions), _now().strftime(_TIME), expires))
            record = self._public(db.execute('SELECT * FROM keys WHERE id = ?', (key_id,)).fetchone())
        return record, secret

    def keys(self):
        if not os.path.exists(self.path):
            return []
        with self._open() as db:
            return [self._public(row) for row in db.execute('SELECT * FROM keys ORDER BY lower(name)').fetchall()]

    def remove_key(self, key_id):
        with self._open() as db:
            if db.execute('DELETE FROM keys WHERE id = ?', (str(key_id),)).rowcount == 0:
                raise DataError('No such key.', 404)

    def check(self, secret):
        """The key this secret belongs to, or None. Expired keys are no keys."""
        if not isinstance(secret, str) or not _KEY.match(secret) or not os.path.exists(self.path):
            return None
        with self._open() as db:
            row = db.execute('SELECT * FROM keys WHERE hash = ?', (self._hash(secret),)).fetchone()
            if row is None:
                return None
            now = _now()
            if row['expires'] and now.strftime(_TIME) >= row['expires']:
                return None
            # Note when it was used, at most once a minute.
            if not row['last_used'] or row['last_used'] < (now - timedelta(minutes=1)).strftime(_TIME):
                db.execute('UPDATE keys SET last_used = ? WHERE id = ?', (now.strftime(_TIME), row['id']))
            return self._public(row)

    def grant(self, key_id, database_id, level):
        """Give one key a level on one database, as when a key creates one."""
        if level not in DATA_LEVELS or not _DATABASE_ID.match(database_id):
            raise DataError('A permission is not understood.')
        with self._open() as db:
            row = db.execute('SELECT permissions FROM keys WHERE id = ?', (key_id,)).fetchone()
            if row is None:
                raise DataError('No such key.', 404)
            permissions = json.loads(row['permissions'])
            permissions['only'][database_id] = level
            db.execute('UPDATE keys SET permissions = ? WHERE id = ?', (json.dumps(permissions), key_id))

    # ---- links ----

    def links(self, database_id=None):
        if not os.path.exists(self.path):
            return []
        with self._open() as db:
            rows = db.execute('SELECT page, database_id, created FROM links ORDER BY created').fetchall()
        return [{'page': row['page'], 'database': row['database_id'], 'created': row['created']}
                for row in rows if database_id is None or row['database_id'] == database_id]

    def link(self, page, database_id):
        """A page uses one database. Linking it again moves it."""
        page = clean_page(page)
        if not isinstance(database_id, str) or not _DATABASE_ID.match(database_id):
            raise DataError('No such database.', 404)
        with self._open() as db:
            current = db.execute('SELECT database_id FROM links WHERE page = ?', (page,)).fetchone()
            if current is not None and current['database_id'] != database_id:
                # What visitors could do belonged to the old database's sheets.
                db.execute('DELETE FROM policies WHERE page = ?', (page,))
            db.execute('INSERT INTO links (page, database_id, created) VALUES (?, ?, ?) '
                       'ON CONFLICT(page) DO UPDATE SET database_id = excluded.database_id, created = excluded.created',
                       (page, database_id, _now().strftime(_TIME)))

    def unlink(self, page):
        with self._open() as db:
            if db.execute('DELETE FROM links WHERE page = ?', (str(page),)).rowcount == 0:
                raise DataError('That page is not linked.', 404)
            db.execute('DELETE FROM policies WHERE page = ?', (str(page),))

    def linked_database(self, page):
        if not os.path.exists(self.path):
            return None
        with self._open() as db:
            row = db.execute('SELECT database_id FROM links WHERE page = ?', (str(page),)).fetchone()
        return row['database_id'] if row else None

    def move_link(self, old_page, new_page):
        """The page got a new address: carry its link and what visitors may do."""
        new_page = clean_page(new_page)
        with self._open() as db:
            if db.execute('SELECT 1 FROM links WHERE page = ?', (str(old_page),)).fetchone() is None:
                raise DataError('That page is not linked.', 404)
            db.execute('DELETE FROM links WHERE page = ?', (new_page,))
            db.execute('DELETE FROM policies WHERE page = ?', (new_page,))
            db.execute('UPDATE links SET page = ? WHERE page = ?', (new_page, str(old_page)))
            db.execute('UPDATE policies SET page = ? WHERE page = ?', (new_page, str(old_page)))

    # ---- what visitors of a page may do ----
    # Nothing, unless the owner says so, sheet by sheet and column by column.
    # Visitors can be let see rows and add rows. They can never change or
    # delete one.

    def policies(self, page):
        if not os.path.exists(self.path):
            return {}
        with self._open() as db:
            rows = db.execute('SELECT * FROM policies WHERE page = ?', (str(page),)).fetchall()
        return {row['sheet_id']: {'see': bool(row['see']), 'add': bool(row['adds']),
                                  'see_columns': json.loads(row['see_columns']), 'add_columns': json.loads(row['add_columns'])}
                for row in rows}

    def set_policy(self, page, sheet_id, see=False, add=False, see_columns=None, add_columns=None):
        def ids(given):
            if not isinstance(given, list):
                raise DataError('The columns are not understood.')
            try:
                return sorted({int(column_id) for column_id in given if not isinstance(column_id, bool)})
            except (TypeError, ValueError):
                raise DataError('The columns are not understood.')
        see_columns = ids(see_columns or [])
        add_columns = ids(add_columns or [])
        see = see is True and bool(see_columns)
        add = add is True and bool(add_columns)
        try:
            sheet_id = int(sheet_id)
        except (TypeError, ValueError):
            raise DataError('No such sheet.', 404)
        with self._open() as db:
            if db.execute('SELECT 1 FROM links WHERE page = ?', (str(page),)).fetchone() is None:
                raise DataError('That page is not linked.', 404)
            if not see and not add:
                db.execute('DELETE FROM policies WHERE page = ? AND sheet_id = ?', (str(page), sheet_id))
            else:
                db.execute('INSERT INTO policies (page, sheet_id, see, adds, see_columns, add_columns) VALUES (?, ?, ?, ?, ?, ?) '
                           'ON CONFLICT(page, sheet_id) DO UPDATE SET see = excluded.see, adds = excluded.adds, '
                           'see_columns = excluded.see_columns, add_columns = excluded.add_columns',
                           (str(page), sheet_id, int(see), int(add), json.dumps(see_columns if see else []), json.dumps(add_columns if add else [])))

    def forget_database(self, database_id):
        """A database was deleted: drop its links and what keys held on it."""
        if not os.path.exists(self.path):
            return
        with self._open() as db:
            db.execute('DELETE FROM policies WHERE page IN (SELECT page FROM links WHERE database_id = ?)', (database_id,))
            db.execute('DELETE FROM links WHERE database_id = ?', (database_id,))
            for row in db.execute('SELECT id, permissions FROM keys').fetchall():
                permissions = json.loads(row['permissions'])
                if permissions['only'].pop(database_id, None) is not None:
                    db.execute('UPDATE keys SET permissions = ? WHERE id = ?', (json.dumps(permissions), row['id']))
