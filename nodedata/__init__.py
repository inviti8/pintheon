"""Node databases: the owner's records, kept in SQLite.

One file per database under <data>/databases. Each file describes itself:
its name, sheets and columns live in metadata tables beside the data, so a
database can be copied, exported or moved as a single file.

Sheets and columns have two names. The one people see is stored as data. The
physical one is made from a number the node assigns (t_3, c_12), so nothing
typed by a person or sent by a program is ever placed into SQL. Values are
always bound parameters.
"""

import csv
import io
import json
import math
import os
import re
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from datetime import date, datetime, timezone

COLUMN_TYPES = ('text', 'longtext', 'number', 'boolean', 'date', 'datetime', 'choice')
FILTER_OPS = ('eq', 'ne', 'gt', 'gte', 'lt', 'lte', 'contains', 'empty', 'notempty')

MAX_NAME = 64
MAX_TEXT = 2000
MAX_LONGTEXT = 60000
MAX_SHEETS = 50
MAX_COLUMNS = 100
MAX_ROWS = 100000
MAX_CHOICES = 200
MAX_PAGE = 500
MAX_BATCH = 5000
MAX_DATABASE_BYTES = 100 * 1024 * 1024
SNAPSHOTS_KEPT = 7

_ID = re.compile(r'^[a-f0-9]{16}$')
_BYTE_ORDER_MARK = chr(0xFEFF)


class DataError(Exception):
    """Something the caller asked for cannot be done. The message is written
    to be shown to the owner as it is."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _clean_name(name, what):
    name = ' '.join(str(name or '').split())
    if not name:
        raise DataError(f'Give the {what} a name.')
    if len(name) > MAX_NAME:
        raise DataError(f'A {what} name can be at most {MAX_NAME} characters.')
    return name


def _is_blank(value):
    return value is None or (isinstance(value, str) and value.strip() == '')


def coerce(value, column):
    """The stored form of a value for a column, or DataError saying why not."""
    kind = column['type']
    label = column['name']
    if _is_blank(value):
        return None
    if kind in ('text', 'longtext'):
        text = str(value) if not isinstance(value, bool) else ('yes' if value else 'no')
        limit = MAX_TEXT if kind == 'text' else MAX_LONGTEXT
        if len(text) > limit:
            raise DataError(f'"{label}" can hold at most {limit} characters.')
        return text
    if kind == 'number':
        if isinstance(value, bool):
            raise DataError(f'"{label}" needs a number.')
        if isinstance(value, (int, float)):
            number = value
        else:
            text = str(value).strip().replace(',', '')
            try:
                number = int(text)
            except ValueError:
                try:
                    number = float(text)
                except ValueError:
                    raise DataError(f'"{label}" needs a number, not "{str(value)[:40]}".')
        if isinstance(number, float) and not math.isfinite(number):
            raise DataError(f'"{label}" needs a number.')
        if isinstance(number, float) and number.is_integer() and abs(number) < 2 ** 53:
            number = int(number)
        if isinstance(number, int) and abs(number) >= 2 ** 63:
            raise DataError(f'"{label}" cannot hold a number that large.')
        return number
    if kind == 'boolean':
        if isinstance(value, bool):
            return 1 if value else 0
        text = str(value).strip().lower()
        if text in ('1', 'true', 'yes', 'y', 'on'):
            return 1
        if text in ('0', 'false', 'no', 'n', 'off'):
            return 0
        raise DataError(f'"{label}" needs yes or no.')
    if kind == 'date':
        text = str(value).strip()
        try:
            return date.fromisoformat(text[:10]).isoformat()
        except ValueError:
            raise DataError(f'"{label}" needs a date like 2026-03-31, not "{text[:40]}".')
    if kind == 'datetime':
        text = str(value).strip().replace(' ', 'T', 1)
        try:
            moment = datetime.fromisoformat(text.replace('Z', '+00:00'))
        except ValueError:
            raise DataError(f'"{label}" needs a date and time like 2026-03-31T14:30, not "{text[:40]}".')
        if moment.tzinfo is not None:
            moment = moment.astimezone(timezone.utc).replace(tzinfo=None)
        return moment.strftime('%Y-%m-%dT%H:%M:%S')
    if kind == 'choice':
        text = str(value).strip()
        for option in column['options']:
            if option == text or option.lower() == text.lower():
                return option
        raise DataError(f'"{label}" must be one of: {", ".join(column["options"][:8])}.')
    raise DataError('Unknown column type.')


def _present(value, column):
    if value is not None and column['type'] == 'boolean':
        return bool(value)
    return value


def _clean_options(kind, options):
    if kind != 'choice':
        return []
    cleaned = []
    for option in options or []:
        text = ' '.join(str(option).split())
        if text and text not in cleaned:
            cleaned.append(text[:MAX_NAME])
    if not cleaned:
        raise DataError('A choice column needs at least one choice.')
    if len(cleaned) > MAX_CHOICES:
        raise DataError(f'A choice column can have at most {MAX_CHOICES} choices.')
    return cleaned


class DataStore:
    def __init__(self, directory):
        self.directory = directory
        self._locks = {}
        self._guard = threading.Lock()

    # ---- files ----

    def _ensure_directory(self):
        if not os.path.isdir(self.directory):
            os.makedirs(self.directory, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass

    def _path(self, database_id):
        if not isinstance(database_id, str) or not _ID.match(database_id):
            raise DataError('No such database.', 404)
        return os.path.join(self.directory, database_id + '.sqlite')

    def _lock(self, database_id):
        with self._guard:
            return self._locks.setdefault(database_id, threading.Lock())

    @contextmanager
    def _open(self, database_id, write=False, create=False):
        path = self._path(database_id)
        if not create and not os.path.isfile(path):
            raise DataError('No such database.', 404)
        with self._lock(database_id):
            if write and not create:
                self._snapshot_if_due(database_id, path)
            connection = sqlite3.connect(path, timeout=10, isolation_level=None)
            try:
                connection.row_factory = sqlite3.Row
                connection.execute('PRAGMA journal_mode = WAL')
                connection.execute('PRAGMA foreign_keys = ON')
                if write:
                    connection.execute('BEGIN IMMEDIATE')
                yield connection
                if write:
                    connection.execute('COMMIT')
            except BaseException:
                if connection.in_transaction:
                    connection.execute('ROLLBACK')
                raise
            finally:
                connection.close()
        if create:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    # ---- snapshots ----
    # A copy is taken before the first change of each day, so a mistake can be
    # undone by going back to how the database was that morning.

    def _snapshot_directory(self, database_id):
        return os.path.join(self.directory, 'snapshots', database_id)

    def _snapshot_if_due(self, database_id, path):
        folder = self._snapshot_directory(database_id)
        target = os.path.join(folder, date.today().isoformat() + '.sqlite')
        if os.path.exists(target):
            return
        try:
            os.makedirs(folder, mode=0o700, exist_ok=True)
            source = sqlite3.connect(path)
            try:
                copy = sqlite3.connect(target)
                try:
                    source.backup(copy)
                finally:
                    copy.close()
            finally:
                source.close()
            os.chmod(target, 0o600)
            for old in sorted(name for name in os.listdir(folder) if name.endswith('.sqlite'))[:-SNAPSHOTS_KEPT]:
                os.remove(os.path.join(folder, old))
        except (OSError, sqlite3.Error) as error:
            # A failed copy must not stop the owner's change.
            print(f'Snapshot of database {database_id} failed: {error}')
            if os.path.exists(target):
                try:
                    os.remove(target)
                except OSError:
                    pass

    def snapshots(self, database_id):
        self._path(database_id)
        folder = self._snapshot_directory(database_id)
        if not os.path.isdir(folder):
            return []
        return sorted((name[:-7] for name in os.listdir(folder) if name.endswith('.sqlite')), reverse=True)

    def snapshot_path(self, database_id, day):
        if day not in self.snapshots(database_id):
            raise DataError('No such snapshot.', 404)
        return os.path.join(self._snapshot_directory(database_id), day + '.sqlite')

    # ---- databases ----

    def list_databases(self):
        if not os.path.isdir(self.directory):
            return []
        found = []
        for name in sorted(os.listdir(self.directory)):
            database_id = name[:-7]
            if name.endswith('.sqlite') and _ID.match(database_id):
                try:
                    found.append(self.describe(database_id, counts=True))
                except (DataError, sqlite3.Error) as error:
                    print(f'Database file {name} could not be read: {error}')
        return sorted(found, key=lambda d: d['name'].lower())

    def create_database(self, name):
        name = _clean_name(name, 'database')
        self._ensure_directory()
        database_id = secrets.token_hex(8)
        with self._open(database_id, write=True, create=True) as db:
            db.execute('CREATE TABLE _meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
            db.execute('CREATE TABLE _sheets (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, position INTEGER NOT NULL)')
            db.execute('CREATE TABLE _columns (id INTEGER PRIMARY KEY AUTOINCREMENT, sheet_id INTEGER NOT NULL REFERENCES _sheets(id) ON DELETE CASCADE, '
                       'name TEXT NOT NULL, type TEXT NOT NULL, options TEXT NOT NULL, position INTEGER NOT NULL)')
            db.executemany('INSERT INTO _meta (key, value) VALUES (?, ?)', [('name', name), ('created', _now()), ('format', '1')])
            self._add_sheet(db, 'Sheet 1')
        return self.describe(database_id)

    def rename_database(self, database_id, name):
        name = _clean_name(name, 'database')
        with self._open(database_id, write=True) as db:
            db.execute("UPDATE _meta SET value = ? WHERE key = 'name'", (name,))
        return self.describe(database_id)

    def delete_database(self, database_id):
        path = self._path(database_id)
        if not os.path.isfile(path):
            raise DataError('No such database.', 404)
        with self._lock(database_id):
            for suffix in ('', '-wal', '-shm'):
                if os.path.exists(path + suffix):
                    os.remove(path + suffix)
            folder = self._snapshot_directory(database_id)
            if os.path.isdir(folder):
                for name in os.listdir(folder):
                    os.remove(os.path.join(folder, name))
                os.rmdir(folder)

    def export_copy(self, database_id, target):
        """Write a complete copy of the database to target, for download."""
        path = self._path(database_id)
        if not os.path.isfile(path):
            raise DataError('No such database.', 404)
        with self._lock(database_id):
            source = sqlite3.connect(path)
            try:
                copy = sqlite3.connect(target)
                try:
                    source.backup(copy)
                finally:
                    copy.close()
            finally:
                source.close()

    # ---- structure ----

    def _sheets(self, db):
        sheets = []
        for sheet in db.execute('SELECT id, name FROM _sheets ORDER BY position, id').fetchall():
            sheets.append({'id': sheet['id'], 'name': sheet['name'], 'columns': self._columns(db, sheet['id'])})
        return sheets

    def _columns(self, db, sheet_id):
        rows = db.execute('SELECT id, name, type, options FROM _columns WHERE sheet_id = ? ORDER BY position, id', (sheet_id,)).fetchall()
        return [{'id': row['id'], 'name': row['name'], 'type': row['type'], 'options': json.loads(row['options'])} for row in rows]

    def _sheet(self, db, sheet_id):
        try:
            sheet_id = int(sheet_id)
        except (TypeError, ValueError):
            raise DataError('No such sheet.', 404)
        row = db.execute('SELECT id, name FROM _sheets WHERE id = ?', (sheet_id,)).fetchone()
        if row is None:
            raise DataError('No such sheet.', 404)
        return {'id': row['id'], 'name': row['name'], 'table': f't_{int(row["id"])}', 'columns': self._columns(db, row['id'])}

    @staticmethod
    def _column(sheet, column_id):
        try:
            column_id = int(column_id)
        except (TypeError, ValueError):
            raise DataError('No such column.', 404)
        for column in sheet['columns']:
            if column['id'] == column_id:
                return column
        raise DataError('No such column.', 404)

    def describe(self, database_id, counts=False):
        with self._open(database_id) as db:
            meta = {row['key']: row['value'] for row in db.execute('SELECT key, value FROM _meta').fetchall()}
            sheets = self._sheets(db)
            for sheet in sheets:
                sheet['rows'] = db.execute(f'SELECT COUNT(*) FROM t_{int(sheet["id"])}').fetchone()[0]
        description = {'id': database_id, 'name': meta.get('name', 'Untitled'), 'created': meta.get('created'), 'sheets': sheets}
        if counts:
            description['rows'] = sum(sheet['rows'] for sheet in sheets)
            description['size'] = self._size(database_id)
        return description

    def _size(self, database_id):
        path = self._path(database_id)
        return sum(os.path.getsize(path + suffix) for suffix in ('', '-wal') if os.path.exists(path + suffix))

    @staticmethod
    def _unique_name(taken, name, what):
        if name.lower() in (other.lower() for other in taken):
            raise DataError(f'There is already a {what} called "{name}".')

    def _add_sheet(self, db, name):
        position = db.execute('SELECT COALESCE(MAX(position), 0) + 1 FROM _sheets').fetchone()[0]
        sheet_id = db.execute('INSERT INTO _sheets (name, position) VALUES (?, ?)', (name, position)).lastrowid
        db.execute(f'CREATE TABLE t_{int(sheet_id)} (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL, '
                   'updated_at TEXT NOT NULL, created_by TEXT NOT NULL)')
        return sheet_id

    def add_sheet(self, database_id, name):
        name = _clean_name(name, 'sheet')
        with self._open(database_id, write=True) as db:
            existing = [row['name'] for row in db.execute('SELECT name FROM _sheets').fetchall()]
            if len(existing) >= MAX_SHEETS:
                raise DataError(f'A database can have at most {MAX_SHEETS} sheets.')
            self._unique_name(existing, name, 'sheet')
            return self._add_sheet(db, name)

    def rename_sheet(self, database_id, sheet_id, name):
        name = _clean_name(name, 'sheet')
        with self._open(database_id, write=True) as db:
            sheet = self._sheet(db, sheet_id)
            others = [row['name'] for row in db.execute('SELECT name FROM _sheets WHERE id != ?', (sheet['id'],)).fetchall()]
            self._unique_name(others, name, 'sheet')
            db.execute('UPDATE _sheets SET name = ? WHERE id = ?', (name, sheet['id']))

    def delete_sheet(self, database_id, sheet_id):
        with self._open(database_id, write=True) as db:
            sheet = self._sheet(db, sheet_id)
            if db.execute('SELECT COUNT(*) FROM _sheets').fetchone()[0] <= 1:
                raise DataError('A database keeps at least one sheet. Delete the database instead.')
            db.execute(f'DROP TABLE {sheet["table"]}')
            db.execute('DELETE FROM _columns WHERE sheet_id = ?', (sheet['id'],))
            db.execute('DELETE FROM _sheets WHERE id = ?', (sheet['id'],))

    def _add_column(self, db, sheet, name, kind, options):
        position = db.execute('SELECT COALESCE(MAX(position), 0) + 1 FROM _columns WHERE sheet_id = ?', (sheet['id'],)).fetchone()[0]
        column_id = db.execute('INSERT INTO _columns (sheet_id, name, type, options, position) VALUES (?, ?, ?, ?, ?)',
                               (sheet['id'], name, kind, json.dumps(options), position)).lastrowid
        db.execute(f'ALTER TABLE {sheet["table"]} ADD COLUMN c_{int(column_id)}')
        column = {'id': column_id, 'name': name, 'type': kind, 'options': options}
        sheet['columns'].append(column)
        return column

    def add_column(self, database_id, sheet_id, name, kind='text', options=None):
        name = _clean_name(name, 'column')
        if kind not in COLUMN_TYPES:
            raise DataError('Unknown column type.')
        options = _clean_options(kind, options)
        with self._open(database_id, write=True) as db:
            sheet = self._sheet(db, sheet_id)
            if len(sheet['columns']) >= MAX_COLUMNS:
                raise DataError(f'A sheet can have at most {MAX_COLUMNS} columns.')
            self._unique_name([c['name'] for c in sheet['columns']], name, 'column')
            return self._add_column(db, sheet, name, kind, options)

    def update_column(self, database_id, sheet_id, column_id, name=None, kind=None, options=None):
        """Rename a column, change its choices, or change its type. A type
        change goes ahead only if every value already there fits the new type."""
        with self._open(database_id, write=True) as db:
            sheet = self._sheet(db, sheet_id)
            column = self._column(sheet, column_id)
            new_name = column['name'] if name is None else _clean_name(name, 'column')
            new_kind = column['type'] if kind is None else kind
            if new_kind not in COLUMN_TYPES:
                raise DataError('Unknown column type.')
            new_options = _clean_options(new_kind, column['options'] if options is None else options)
            self._unique_name([c['name'] for c in sheet['columns'] if c['id'] != column['id']], new_name, 'column')

            physical = f'c_{int(column["id"])}'
            target = {'id': column['id'], 'name': new_name, 'type': new_kind, 'options': new_options}
            if new_kind != column['type'] or new_options != column['options']:
                changes, problems = [], []
                existing = db.execute(f'SELECT id, {physical} AS value FROM {sheet["table"]} WHERE {physical} IS NOT NULL').fetchall()
                for row in existing:
                    current = _present(row['value'], column)
                    try:
                        converted = coerce(current, target)
                    except DataError:
                        problems.append(str(current)[:40])
                        continue
                    if converted != row['value'] or type(converted) is not type(row['value']):
                        changes.append((converted, row['id']))
                if problems:
                    examples = ', '.join(f'"{value}"' for value in problems[:3])
                    raise DataError(f'{len(problems)} value(s) in "{column["name"]}" do not fit: {examples}. Change them first.')
                db.executemany(f'UPDATE {sheet["table"]} SET {physical} = ? WHERE id = ?', changes)
            db.execute('UPDATE _columns SET name = ?, type = ?, options = ? WHERE id = ?',
                       (new_name, new_kind, json.dumps(new_options), column['id']))
            return target

    def delete_column(self, database_id, sheet_id, column_id):
        with self._open(database_id, write=True) as db:
            sheet = self._sheet(db, sheet_id)
            column = self._column(sheet, column_id)
            db.execute(f'ALTER TABLE {sheet["table"]} DROP COLUMN c_{int(column["id"])}')
            db.execute('DELETE FROM _columns WHERE id = ?', (column['id'],))

    # ---- rows ----

    _CONTAINS = "CAST({0} AS TEXT) LIKE ? ESCAPE '!'"

    @staticmethod
    def _like(text):
        return text.replace('!', '!!').replace('%', '!%').replace('_', '!_')

    def _where(self, sheet, filters, search):
        clauses, values = [], []
        for item in filters or []:
            if not isinstance(item, dict):
                raise DataError('A filter is not understood.')
            column = self._column(sheet, item.get('column'))
            physical = f'c_{int(column["id"])}'
            op = item.get('op')
            if op not in FILTER_OPS:
                raise DataError('A filter is not understood.')
            if op == 'empty':
                clauses.append(f"({physical} IS NULL OR {physical} = '')")
                continue
            if op == 'notempty':
                clauses.append(f"({physical} IS NOT NULL AND {physical} != '')")
                continue
            if op == 'contains':
                clauses.append(self._CONTAINS.format(physical))
                values.append('%' + self._like(str(item.get('value', ''))) + '%')
                continue
            value = coerce(item.get('value'), column)
            if value is None:
                raise DataError(f'Give a value to compare "{column["name"]}" with.')
            sql = {'eq': '=', 'ne': '!=', 'gt': '>', 'gte': '>=', 'lt': '<', 'lte': '<='}[op]
            if op == 'ne':
                clauses.append(f'({physical} IS NULL OR {physical} != ?)')
            else:
                clauses.append(f'({physical} IS NOT NULL AND {physical} {sql} ?)')
            values.append(value)
        if search:
            needle = '%' + self._like(str(search)[:200]) + '%'
            parts = [self._CONTAINS.format(f'c_{int(c["id"])}') for c in sheet['columns']]
            if parts:
                clauses.append('(' + ' OR '.join(parts) + ')')
                values.extend([needle] * len(parts))
            else:
                clauses.append('0')
        return (' WHERE ' + ' AND '.join(clauses)) if clauses else '', values

    def _row(self, sheet, row):
        return {
            'id': row['id'], 'created_at': row['created_at'], 'updated_at': row['updated_at'], 'created_by': row['created_by'],
            'values': {str(c['id']): _present(row[f'c_{int(c["id"])}'], c) for c in sheet['columns']},
        }

    def rows(self, database_id, sheet_id, limit=100, offset=0, sort=None, descending=False, filters=None, search=None, only=None):
        """A page of rows. With only, a list of column ids, nothing outside
        those columns is returned, searched, sorted on or filtered on: that
        is what a visitor is shown, and a search must not reveal the rest."""
        try:
            limit = max(1, min(int(limit), MAX_PAGE))
            offset = max(0, min(int(offset), MAX_ROWS * 10))
        except (TypeError, ValueError, OverflowError):
            raise DataError('The page asked for is not understood.')
        with self._open(database_id) as db:
            sheet = self._sheet(db, sheet_id)
            if only is not None:
                allowed = {int(column_id) for column_id in only}
                sheet['columns'] = [c for c in sheet['columns'] if c['id'] in allowed]
            where, values = self._where(sheet, filters, search)
            order = 'id'
            if sort not in (None, '', 'id'):
                order = f'c_{int(self._column(sheet, sort)["id"])}'
            direction = 'DESC' if descending else 'ASC'
            # Empty cells sort last either way, as in a spreadsheet.
            ordering = f'({order} IS NULL), {order} {direction}, id {direction}'
            found = db.execute(f'SELECT * FROM {sheet["table"]}{where} ORDER BY {ordering} LIMIT ? OFFSET ?', values + [limit, offset]).fetchall()
            total = db.execute(f'SELECT COUNT(*) FROM {sheet["table"]}{where}', values).fetchone()[0]
            totals = {}
            numbers = [c for c in sheet['columns'] if c['type'] == 'number']
            if numbers:
                picks = ', '.join(f'SUM(c_{int(c["id"])}), AVG(c_{int(c["id"])}), COUNT(c_{int(c["id"])})' for c in numbers)
                summary = db.execute(f'SELECT {picks} FROM {sheet["table"]}{where}', values).fetchone()
                for index, column in enumerate(numbers):
                    if summary[index * 3 + 2]:
                        totals[str(column['id'])] = {'sum': summary[index * 3], 'average': summary[index * 3 + 1]}
        return {'rows': [self._row(sheet, row) for row in found], 'total': total, 'offset': offset, 'limit': limit, 'totals': totals}

    def added_since(self, database_id, sheet_id, by, since):
        """How many rows this author added to a sheet since a moment (ISO, UTC)."""
        with self._open(database_id) as db:
            sheet = self._sheet(db, sheet_id)
            return db.execute(f'SELECT COUNT(*) FROM {sheet["table"]} WHERE created_by = ? AND created_at >= ?', (by, since)).fetchone()[0]

    def _checked(self, sheet, values):
        if not isinstance(values, dict):
            raise DataError('A row is not understood.')
        checked = {}
        for key, value in values.items():
            column = self._column(sheet, key)
            checked[f'c_{int(column["id"])}'] = coerce(value, column)
        return checked

    def _insert(self, db, sheet, checked, by):
        now = _now()
        names = ['created_at', 'updated_at', 'created_by'] + list(checked)
        marks = ', '.join('?' for _ in names)
        return db.execute(f'INSERT INTO {sheet["table"]} ({", ".join(names)}) VALUES ({marks})', [now, now, by] + list(checked.values())).lastrowid

    def _room(self, db, sheet, adding, database_id):
        count = db.execute(f'SELECT COUNT(*) FROM {sheet["table"]}').fetchone()[0]
        if count + adding > MAX_ROWS:
            raise DataError(f'A sheet can hold at most {MAX_ROWS:,} rows.')
        if self._size(database_id) > MAX_DATABASE_BYTES:
            raise DataError('This database is full. Delete rows, or export it and start a new one.')

    def add_rows(self, database_id, sheet_id, rows, by='owner'):
        if not isinstance(rows, list) or not rows:
            raise DataError('There are no rows to add.')
        if len(rows) > MAX_BATCH:
            raise DataError(f'At most {MAX_BATCH:,} rows can be added at once.')
        with self._open(database_id, write=True) as db:
            sheet = self._sheet(db, sheet_id)
            self._room(db, sheet, len(rows), database_id)
            ids = []
            for index, values in enumerate(rows):
                try:
                    ids.append(self._insert(db, sheet, self._checked(sheet, values), by))
                except DataError as error:
                    raise DataError(f'Row {index + 1}: {error}' if len(rows) > 1 else str(error), error.status)
            wanted = set(ids)
            found = db.execute(f'SELECT * FROM {sheet["table"]} WHERE id >= ? ORDER BY id', (min(ids),)).fetchall()
            return [self._row(sheet, row) for row in found if row['id'] in wanted]

    def apply(self, database_id, sheet_id, updates=None, adds=None, by='owner'):
        """Change some rows and add others as one step: all of it or none.
        This is what a paste into the grid needs."""
        updates = updates or []
        adds = adds or []
        if not isinstance(updates, list) or not isinstance(adds, list) or not (updates or adds):
            raise DataError('There is nothing to change.')
        if len(updates) + len(adds) > MAX_BATCH:
            raise DataError(f'At most {MAX_BATCH:,} rows can be changed at once.')
        with self._open(database_id, write=True) as db:
            sheet = self._sheet(db, sheet_id)
            touched = []
            for item in updates:
                if not isinstance(item, dict):
                    raise DataError('A row is not understood.')
                try:
                    row_id = int(item.get('id'))
                except (TypeError, ValueError):
                    raise DataError('No such row.', 404)
                checked = self._checked(sheet, item.get('values'))
                if db.execute(f'SELECT 1 FROM {sheet["table"]} WHERE id = ?', (row_id,)).fetchone() is None:
                    raise DataError('A row being changed no longer exists. Reload the sheet.', 404)
                if checked:
                    sets = ', '.join(f'{name} = ?' for name in checked)
                    db.execute(f'UPDATE {sheet["table"]} SET {sets}, updated_at = ? WHERE id = ?', list(checked.values()) + [_now(), row_id])
                touched.append(row_id)
            added = []
            if adds:
                self._room(db, sheet, len(adds), database_id)
                for values in adds:
                    added.append(self._insert(db, sheet, self._checked(sheet, values), by))

            def read(ids):
                found = []
                for row_id in ids:
                    found.append(self._row(sheet, db.execute(f'SELECT * FROM {sheet["table"]} WHERE id = ?', (row_id,)).fetchone()))
                return found
            return {'updated': read(touched), 'added': read(added)}

    def update_row(self, database_id, sheet_id, row_id, values):
        with self._open(database_id, write=True) as db:
            sheet = self._sheet(db, sheet_id)
            checked = self._checked(sheet, values)
            try:
                row_id = int(row_id)
            except (TypeError, ValueError):
                raise DataError('No such row.', 404)
            if db.execute(f'SELECT 1 FROM {sheet["table"]} WHERE id = ?', (row_id,)).fetchone() is None:
                raise DataError('That row no longer exists.', 404)
            if checked:
                sets = ', '.join(f'{name} = ?' for name in checked)
                db.execute(f'UPDATE {sheet["table"]} SET {sets}, updated_at = ? WHERE id = ?', list(checked.values()) + [_now(), row_id])
            return self._row(sheet, db.execute(f'SELECT * FROM {sheet["table"]} WHERE id = ?', (row_id,)).fetchone())

    def delete_rows(self, database_id, sheet_id, row_ids):
        if not isinstance(row_ids, list) or not row_ids:
            raise DataError('There are no rows to delete.')
        try:
            ids = [(int(row_id),) for row_id in row_ids[:MAX_BATCH]]
        except (TypeError, ValueError):
            raise DataError('A row is not understood.')
        with self._open(database_id, write=True) as db:
            sheet = self._sheet(db, sheet_id)
            before = db.total_changes
            db.executemany(f'DELETE FROM {sheet["table"]} WHERE id = ?', ids)
            return db.total_changes - before

    # ---- import and export ----

    def import_csv(self, database_id, sheet_id, text, by='owner'):
        """Add the rows of a CSV file. The first line names the columns:
        a name the sheet already has fills that column, a new name adds a
        text column. Nothing is added unless every row fits."""
        reader = csv.reader(io.StringIO(text.lstrip(_BYTE_ORDER_MARK)))
        try:
            header = next(reader)
        except StopIteration:
            raise DataError('The file is empty.')
        except csv.Error:
            raise DataError('The file is not a CSV file.')
        names = [' '.join(str(name).split()) for name in header]
        if not any(names):
            raise DataError('The first line of the file must name the columns.')
        try:
            lines = [line for line in reader if any(cell.strip() for cell in line)]
        except csv.Error:
            raise DataError('The file is not a CSV file.')
        if len(lines) > MAX_ROWS:
            raise DataError(f'The file has more than {MAX_ROWS:,} rows.')
        with self._open(database_id, write=True) as db:
            sheet = self._sheet(db, sheet_id)
            by_name = {c['name'].lower(): c for c in sheet['columns']}
            targets, added = [], []
            for name in names:
                if not name:
                    targets.append(None)
                    continue
                column = by_name.get(name.lower())
                if column is None:
                    if len(sheet['columns']) >= MAX_COLUMNS:
                        raise DataError(f'A sheet can have at most {MAX_COLUMNS} columns.')
                    column = self._add_column(db, sheet, _clean_name(name, 'column'), 'text', [])
                    by_name[name.lower()] = column
                    added.append(column['name'])
                targets.append(column)
            self._room(db, sheet, len(lines), database_id)
            for number, line in enumerate(lines, start=2):
                checked = {}
                for column, cell in zip(targets, line):
                    if column is None:
                        continue
                    try:
                        checked[f'c_{int(column["id"])}'] = coerce(cell, column)
                    except DataError as error:
                        raise DataError(f'Line {number}: {error}')
                self._insert(db, sheet, checked, by)
        return {'added': len(lines), 'new_columns': added}

    def export_rows(self, database_id, sheet_id):
        """The sheet's name, its columns, and every row, for export."""
        with self._open(database_id) as db:
            sheet = self._sheet(db, sheet_id)
            found = db.execute(f'SELECT * FROM {sheet["table"]} ORDER BY id').fetchall()
            return sheet['name'], sheet['columns'], [self._row(sheet, row) for row in found]

    def export_csv(self, database_id, sheet_id):
        name, columns, rows = self.export_rows(database_id, sheet_id)
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow([c['name'] for c in columns])
        for row in rows:
            cells = []
            for column in columns:
                value = row['values'][str(column['id'])]
                if isinstance(value, bool):
                    value = 'yes' if value else 'no'
                elif isinstance(value, str) and value[:1] in ('=', '+', '-', '@', '\t', '\r') and column['type'] in ('text', 'longtext', 'choice'):
                    # Stops a spreadsheet program running a cell as a formula.
                    value = "'" + value
                cells.append('' if value is None else value)
            writer.writerow(cells)
        return name, out.getvalue()
