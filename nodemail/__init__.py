"""Private Mail on the node: the record, and the one connection to the bridge.

See docs/PRIVATE_MAIL.md. First version for tests: text only.
"""
import base64
import contextlib
import os
import re
import threading
import time

from .link import Link, LinkError, Refused, INVITATION, CODE
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .record import Record, WrongKey, PAGE

__all__ = ['Mail', 'MailError', 'LinkError', 'WrongKey']

MAX_TEXT = 12_000           # one message; longer text comes with stage 1b
MAX_PAGES = 20_000          # of one conversation, when all of it is compared
CATCH_UP_TIME = 300         # seconds for one comparison with the bridge
WAIT = 3                    # seconds a request waits for its turn: the node answers one request at a time
NAME = re.compile(r'[^\x00-\x1f\x7f\u200e\u200f\u202a-\u202e\u2066-\u2069]{1,60}')


class MailError(Exception):
    """Something the owner can be told. `reason` is a short word of ours."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def mailbox_key(mail_key):
    """What the bridge gets to open the mailbox. Made from the mail key, which
    itself never leaves the node: the bridge cannot open the node's record."""
    made = HKDF(hashes.SHA256(), 32, None, b'pintheon-mail-mailbox-v1').derive(mail_key.encode())
    return base64.urlsafe_b64encode(made).decode().rstrip('=')


class Mail:
    def __init__(self, record_path, socket_path):
        self._record_path, self._socket_path = record_path, socket_path
        self._lock = threading.RLock()
        self.link = self.record = None
        self._caught_up = set()             # contacts compared in full since the mailbox was opened
        self._stop = threading.Event()

    @property
    def is_open(self):
        return self.link is not None

    def open(self, mail_key, smp, xftp):
        """Called when the owner logs in. Opens record and mailbox and catches up."""
        with self._lock:
            if self.is_open:
                return
            new = not os.path.exists(self._record_path)
            record = Record(self._record_path, mail_key)      # a wrong key stops here
            link = None
            try:
                link = Link(self._socket_path)
                link.ask('open', key=mailbox_key(mail_key), smp=smp, xftp=xftp)
            except BaseException as error:
                if link is not None:
                    link.close()
                record.close()
                if new:                     # leave no empty record behind: it would hide that this node is new
                    for end in ('', '-wal', '-shm'):
                        if os.path.exists(self._record_path + end):
                            os.unlink(self._record_path + end)
                if isinstance(error, Refused):
                    raise MailError('old-mailbox' if new and error.reason == 'wrong-key' else 'bridge:' + error.reason)
                raise
            self.link, self.record = link, record
            self._caught_up.clear()
            self._stop.clear()
            try:
                self.catch_up(everything=True)
            except BaseException:
                self._drop()                # never open without a watcher
                raise
        threading.Thread(target=self._watch, daemon=True).start()

    def erase_old_mailbox(self):
        """For a node that has started again: the mailbox of the node before it
        cannot be opened with the new key, and is deleted so that a new one can
        be made. Never done without the owner's word, and never when this node
        has a record of its own."""
        with self._lock:
            if self.is_open or os.path.exists(self._record_path):
                raise MailError('has-a-record')
            link = Link(self._socket_path)
            try:
                link.ask('erase', confirm='erase the mailbox')
            except Refused as refused:
                raise MailError('bridge:' + refused.reason)
            finally:
                link.close()

    def lock(self):
        """"Lock now", and whenever the node stops: the bridge forgets the key."""
        self._stop.set()
        if not self._lock.acquire(timeout=WAIT):
            link = self.link                # someone waits for the bridge: end that
            if link is not None:
                link.close()
            self._lock.acquire()
        try:
            self._lock_now()
        finally:
            self._lock.release()

    def _lock_now(self):
        if not self.is_open:
            return
        try:
            self.link.ask('close')
        except (LinkError, Refused):
            pass
        self._drop()

    def _drop(self):
        if self.link is not None:
            self.link.close()
            self.record.close()
        self.link = self.record = None

    @contextlib.contextmanager
    def _turn(self):
        """One request at a time, and none waits long: the whole node has one worker.
        If the bridge fails in it, the mailbox is closed, and the next login opens it."""
        if not self._lock.acquire(timeout=WAIT):
            raise MailError('busy')
        try:
            self._need()
            yield
        except LinkError:
            self._drop()
            raise
        finally:
            self._lock.release()

    def _watch(self):
        last_full = time.monotonic()
        while not self._stop.wait(0.5):
            with self._lock:
                if not self.is_open:
                    return
                try:
                    everything = time.monotonic() - last_full > 600
                    if everything or self.link.events():
                        self.catch_up(everything=everything)
                        last_full = time.monotonic() if everything else last_full
                except Exception as error:  # whatever it is: never open without a watcher
                    if not isinstance(error, LinkError):
                        print(f'Private Mail closed: {type(error).__name__}')
                    self._drop()            # the next login opens it again
                    return

    def _need(self):
        if not self.is_open:
            raise MailError('closed')

    def _contact(self, row, ready=True):
        contact = self.record.contact(row) if type(row) is int else None
        if contact is None or (ready and (contact['contact'] is None or contact['gone'])):
            raise MailError('no-such-contact')
        return contact

    # -- catching up ----------------------------------------------------

    def catch_up(self, everything=False):
        """Compare the record with the bridge. Events only say when; they are never believed.

        The newest page of every contact is always compared. The first time
        after opening, and whenever `everything` is set, all of it is.
        Then what the owner wrote and the bridge does not have is handed over.
        """
        with self._lock:
            self._need()
            until = time.monotonic() + CATCH_UP_TIME
            self.link.look = False
            self.record.take_contacts(self._must('contacts')['contacts'])
            for contact in self.record.contacts():
                if contact['contact'] is None or contact['gone']:
                    continue
                full = everything or contact['row'] not in self._caught_up
                before = None
                for _ in range(MAX_PAGES):
                    if time.monotonic() > until:
                        raise LinkError('too-slow')
                    page = self._must('items', contact=contact['contact'], count=PAGE,
                                      **({'before': before} if before else {}))
                    self.record.take_items(contact['row'], page['items'])
                    if not full or not page['full'] or page['lowest'] is None \
                            or (before is not None and page['lowest'] >= before):
                        break
                    before = page['lowest']
                if full:
                    self._caught_up.add(contact['row'])
                    self._hand_over(contact)

    def _must(self, action, **values):
        """For what the bridge has no reason to refuse."""
        try:
            return self.link.ask(action, **values)
        except Refused:
            self.link.close()
            raise LinkError('bridge-refused')

    def _hand_over(self, contact):
        # Only after a full comparison: what the bridge already has was found there.
        for message in self.record.to_hand_over(contact['row']):
            try:
                answer = self.link.ask('send', contact=contact['contact'], text=message['text'],
                                       mail_id=message['mail_id'], n=message['n'])
            except Refused as refused:
                self.record.refused(message['row'], refused.reason)
                continue
            self.record.handed_over(message['row'], answer['item'])

    # -- what the owner does ---------------------------------------------

    @staticmethod
    def _name(name):
        if not isinstance(name, str) or not NAME.fullmatch(name.strip()):
            raise MailError('bad-name')
        return name.strip()

    def invite(self, name):
        with self._turn():
            name = self._name(name)
            answer = self._ask('invite')
            return {'row': self.record.add_contact(name, answer['conn']), 'link': answer['link']}

    def accept(self, name, invitation):
        with self._turn():
            name = self._name(name)
            if not isinstance(invitation, str) or not INVITATION.fullmatch(invitation.strip()):
                raise MailError('not-an-invitation')
            answer = self._ask('accept', link=invitation.strip())
            return {'row': self.record.add_contact(name, answer['conn'])}

    def contacts(self):
        with self._turn():
            return self.record.contacts()

    def messages(self, row):
        with self._turn():
            self._contact(row, ready=False)
            return self.record.messages(row), self.record.missing(row)

    def safety(self, row):
        with self._turn():
            return self._ask('safety', contact=self._contact(row)['contact'])['code']

    def compared(self, row, code):
        with self._turn():
            if not isinstance(code, str) or not CODE.fullmatch(code):
                raise MailError('bad-code')
            done = self._ask('compared', contact=self._contact(row)['contact'], code=code)['compared']
            self.link.look = True
            return done

    def send(self, row, text, anyway=False):
        with self._turn():
            contact = self._contact(row)
            if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT or '\x00' in text:
                raise MailError('bad-text')
            if not contact['ready']:
                raise MailError('not-connected-yet')
            if not contact['compared'] and anyway is not True:
                raise MailError('not-compared')
            written = self.record.write(row, text)
            if row in self._caught_up:
                self._hand_over(contact)
            self.link.look = True
            return written

    def _ask(self, action, **values):
        try:
            return self.link.ask(action, **values)
        except Refused as refused:
            raise MailError('bridge:' + refused.reason)
