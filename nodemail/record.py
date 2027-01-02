"""The node's own record of mail.

SimpleX reports what happens once and keeps its own states. The node keeps
its own: what the owner wrote, before it is handed over, and every arrival
as it first arrived. `catch_up` compares the record with what the bridge
holds, item by item, and takes over what is missing.

The file is SQLite. Everything that says something (names, text, states,
times) is in fields encrypted with a key made from the mail key. Readable
are row numbers, which row belongs to which contact, the direction, and our
random message ids. Each encrypted field is tied to its row and to those
readable values: moved to another row, it does not open.
"""
import json
import os
import secrets
import sqlite3
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SCHEMA = """
CREATE TABLE IF NOT EXISTS about (name TEXT PRIMARY KEY, sealed BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS contacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, conn INTEGER, contact INTEGER UNIQUE, sealed BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT, contact_row INTEGER NOT NULL, out INTEGER NOT NULL,
    item INTEGER, mail_id TEXT, sealed BLOB NOT NULL, UNIQUE (contact_row, out, item));
CREATE INDEX IF NOT EXISTS messages_mail_id ON messages (contact_row, out, mail_id);
"""

# The owner's words for SimpleX's states. A state never goes back from "delivered".
OUT_STATES = {'sndNew': 'waiting', 'sndSent': 'sent', 'sndRcvd': 'delivered',
              'sndErrorAuth': 'not-sent', 'sndError': 'not-sent', 'sndWarning': 'waiting'}
PAGE = 32                   # items asked for at a time: the answer has to fit in one line of the link
MAX_VERSIONS = 20           # of one message that its sender keeps changing
MANY = 1000


class WrongKey(Exception):
    pass


class Record:
    def __init__(self, path, mail_key):
        key = HKDF(hashes.SHA256(), 32, None, b'pintheon-mail-record-v1').derive(mail_key.encode())
        self._seal = AESGCM(key)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))     # never there with wider rights
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.db.executescript('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;' + SCHEMA)
        row = self.db.execute("SELECT sealed FROM about WHERE name = 'record'").fetchone()
        if row is None:
            self.db.execute("INSERT INTO about VALUES ('record', ?)", (self._close('about', {'version': 1}),))
        else:
            self._open('about', row[0])       # raises WrongKey

    # -- sealing --------------------------------------------------------

    @staticmethod
    def _tied(kind, where):
        return json.dumps([kind, *where]).encode()

    def _close(self, kind, value, *where):
        """Encrypt for one place: the kind of row, its number and its readable columns."""
        nonce = secrets.token_bytes(12)
        return nonce + self._seal.encrypt(nonce, json.dumps(value).encode(), self._tied(kind, where))

    def _open(self, kind, sealed, *where):
        try:
            return json.loads(self._seal.decrypt(sealed[:12], sealed[12:], self._tied(kind, where)))
        except (InvalidTag, ValueError):
            raise WrongKey()

    def close(self):
        self.db.close()

    # -- contacts -------------------------------------------------------

    def add_contact(self, name, conn):
        """A contact exists from the moment the owner names it, before anyone answered."""
        about = {'name': name, 'made': time.time(), 'next_n': 1, 'compared': False,
                 'ready': False, 'calls_themselves': '', 'unchanging': True, 'gone': False}
        with self.db:                       # the row's number is part of what seals it
            row = self.db.execute("INSERT INTO contacts (conn, sealed) VALUES (?, x'')", (conn,)).lastrowid
            self.db.execute('UPDATE contacts SET sealed = ? WHERE id = ?', (self._close('contact', about, row), row))
        return row

    def contacts(self):
        return [dict(self._open('contact', sealed, row), row=row, contact=contact)
                for row, contact, sealed in self.db.execute('SELECT id, contact, sealed FROM contacts ORDER BY id')]

    def contact(self, row):
        found = self.db.execute('SELECT contact, sealed FROM contacts WHERE id = ?', (row,)).fetchone()
        return dict(self._open('contact', found[1], row), row=row, contact=found[0]) if found else None

    def _change_contact(self, row, **values):
        known = self._open('contact', self.db.execute('SELECT sealed FROM contacts WHERE id = ?', (row,)).fetchone()[0], row)
        known.update(values)
        self.db.execute('UPDATE contacts SET sealed = ? WHERE id = ?', (self._close('contact', known, row), row))
        return known

    def take_contacts(self, listed):
        """Bring our contacts in line with the bridge's list. Ours keep their names."""
        seen = set()
        for theirs in listed:
            found = self.db.execute('SELECT id FROM contacts WHERE contact = ?', (theirs['contact'],)).fetchone()
            if found is None and theirs['conn'] is not None:
                found = self.db.execute('SELECT id FROM contacts WHERE contact IS NULL AND conn = ?',
                                        (theirs['conn'],)).fetchone()
            if found is None:
                # Nobody here invited or accepted this one. It is shown as what it is.
                found = (self.add_contact('', theirs['conn']),)
                self._change_contact(found[0], unexpected=True)
            row = found[0]
            seen.add(row)
            self.db.execute('UPDATE contacts SET contact = ? WHERE id = ?', (theirs['contact'], row))
            self._change_contact(row, ready=theirs['ready'], compared=theirs['compared'], gone=False,
                                 unchanging=theirs['unchanging'], calls_themselves=theirs['calls_themselves'])
        for row, contact in self.db.execute('SELECT id, contact FROM contacts').fetchall():
            if contact is not None and row not in seen:
                self._change_contact(row, gone=True, ready=False)

    # -- messages -------------------------------------------------------

    def _message(self, row):
        number, contact_row, out, item, mail_id, sealed = row
        return dict(self._open('message', sealed, number, contact_row, int(out), mail_id), row=number, contact_row=contact_row, out=bool(out),
                    item=item, mail_id=mail_id)

    def _save(self, message):
        body = {k: v for k, v in message.items() if k not in ('row', 'contact_row', 'out', 'item', 'mail_id')}
        self.db.execute('UPDATE messages SET item = ?, sealed = ? WHERE id = ?',
                        (message['item'], self._close('message', body, message['row'], message['contact_row'],
                                                      int(message['out']), message['mail_id']), message['row']))

    def _add(self, contact_row, out, item, mail_id, body):
        row = self.db.execute("INSERT INTO messages (contact_row, out, item, mail_id, sealed) VALUES (?, ?, ?, ?, x'')",
                              (contact_row, int(out), item, mail_id)).lastrowid
        self.db.execute('UPDATE messages SET sealed = ? WHERE id = ?',
                        (self._close('message', body, row, contact_row, int(out), mail_id), row))
        return row

    def messages(self, contact_row):
        rows = self.db.execute('SELECT id, contact_row, out, item, mail_id, sealed FROM messages '
                               'WHERE contact_row = ? ORDER BY id', (contact_row,)).fetchall()
        return [self._message(row) for row in rows]

    def write(self, contact_row, text):
        """The owner's message goes into the record first. Handing over comes after."""
        self.db.execute('BEGIN IMMEDIATE')
        try:
            n = self.contact(contact_row)['next_n']
            self._change_contact(contact_row, next_n=n + 1)
            mail_id = secrets.token_urlsafe(16)
            row = self._add(contact_row, True, None, mail_id, {
                'text': text, 'n': n, 'state': 'waiting', 'written': time.time(), 'handed': None, 'reason': None})
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK')
            raise
        return row

    def to_hand_over(self, contact_row):
        return [m for m in self.messages(contact_row) if m['out'] and m['item'] is None and m['state'] == 'waiting']

    def handed_over(self, row, item):
        message = self._one(row)
        message.update(item=item, handed=time.time())
        self._save(message)

    def refused(self, row, reason):
        message = self._one(row)
        message.update(state='not-sent', reason=reason)
        self._save(message)

    def _one(self, row):
        return self._message(self.db.execute('SELECT id, contact_row, out, item, mail_id, sealed FROM messages '
                                             'WHERE id = ?', (row,)).fetchone())

    def _find(self, contact_row, out, item=None, mail_id=None, unhanded=False):
        if mail_id is not None:
            query, values = 'mail_id = ?' + (' AND item IS NULL' if unhanded else ''), (mail_id,)
        else:
            query, values = 'item = ?', (item,)
        rows = self.db.execute('SELECT id, contact_row, out, item, mail_id, sealed FROM messages '
                               f'WHERE contact_row = ? AND out = ? AND {query} ORDER BY id',
                               (contact_row, int(out)) + values).fetchall()
        return [self._message(row) for row in rows]

    # -- catching up ----------------------------------------------------

    def take_items(self, contact_row, items):
        """Compare one page of the bridge's items with the record. Returns how many were new."""
        new = 0
        self.db.execute('BEGIN IMMEDIATE')
        try:
            for item in sorted(items, key=lambda i: i['item']):
                new += self._take_out(contact_row, item) if item['out'] else self._take_in(contact_row, item)
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK')
            raise
        return new

    def _take_out(self, contact_row, item):
        known = self._find(contact_row, True, item=item['item'])
        if not known and item['mail_id']:
            # Handed over, and then we stopped before writing that down.
            known = self._find(contact_row, True, mail_id=item['mail_id'], unhanded=True)
            if known and known[0]['text'] != item['text']:
                known = []                  # the same id with another text is not ours
        state = OUT_STATES.get(item['state'], 'waiting')
        if not known:
            # Sent by this mailbox, but not in the record (a record that was lost or restored).
            self._add(contact_row, True, item['item'], item['mail_id'], {
                'text': item['text'], 'n': item['n'], 'state': state, 'written': None,
                'handed': None, 'reason': None, 'time': item['time'], 'taken_over': True})
            return 1
        message = known[0]
        if message['state'] == 'delivered':
            state = 'delivered'
        if (message['item'], message['state']) != (item['item'], state):
            message.update(item=item['item'], state=state, handed=message.get('handed') or time.time())
            self._save(message)
        return 0

    def _take_in(self, contact_row, item):
        known = self._find(contact_row, False, item=item['item'])
        if not known:
            repeat = None
            if item['mail_id']:
                # A repeat is hidden only when contact, id and content all match.
                same = [m for m in self._find(contact_row, False, mail_id=item['mail_id'])
                        if m['versions'][0]['text'] == item['text'] and not m.get('repeat_of')]
                repeat = same[0]['row'] if same else None
            self._add(contact_row, False, item['item'], item['mail_id'], {
                'n': item['n'], 'time': item['time'], 'arrived': time.time(), 'repeat_of': repeat,
                'readable': item['text'] is not None, 'withdrawn': item['withdrawn'], 'vanishes': item['vanishes'],
                'versions': [{'text': item['text'], 'seen': time.time()}]})
            return 1
        message = known[0]
        before = json.dumps(message, sort_keys=True)
        if message['versions'][-1]['text'] != item['text']:
            # Mail does not change after it arrives. A later version is kept beside the first.
            # The first is what arrived. Of a long row of changes only the newest are kept.
            if len(message['versions']) >= MAX_VERSIONS:
                del message['versions'][1]
                message['more_versions'] = True
            message['versions'].append({'text': item['text'], 'seen': time.time()})
        message['withdrawn'] = message['withdrawn'] or item['withdrawn']
        message['vanishes'] = message['vanishes'] or item['vanishes']
        if json.dumps(message, sort_keys=True) != before:
            self._save(message)
        return 0

    def missing(self, contact_row):
        """How many of the contact's running numbers we have not seen, below the
        highest we have. The numbers are the contact's own word, so this is
        counted, never listed, and beyond MANY it is only "many"."""
        seen = {m['n'] for m in self.messages(contact_row) if not m['out'] and m.get('n')}
        return min(max(seen, default=0) - len(seen), MANY)
