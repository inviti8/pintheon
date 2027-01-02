"""The node's end of the connection to the mail bridge.

The bridge shares a container with SimpleX's library, which handles what
strangers send. So nothing it answers is trusted: every answer is checked
here, field by field, and anything else is an error. Only checked values
leave this module.
"""
import json
import re
import select
import socket

MAX_LINE = 8 * 1024 * 1024
MAX_TEXT = 64_000
WORD = re.compile(r'[A-Za-z_-]{1,40}(:[A-Za-z_]{0,40})?')
MAIL_ID = re.compile(r'[A-Za-z0-9_-]{16,40}')
SHARED_ID = re.compile(r'[A-Za-z0-9+/=_-]{1,64}')
TIME = re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z')
CODE = re.compile(r'[0-9 ]{10,200}')
INVITATION = re.compile(r'(simplex:/invitation#|https://[a-z0-9.-]{1,120}(:\d{1,5})?/i#)[A-Za-z0-9%&=?/._~:@+,;!*()#-]{20,4000}')
STATES = {'sndNew', 'sndSent', 'sndRcvd', 'sndErrorAuth', 'sndError', 'sndWarning',
          'rcvNew', 'rcvRead', 'invalid'}
BIG = 2 ** 31


class LinkError(Exception):
    """The bridge is gone, or said something it must not say."""


class Refused(Exception):
    """The bridge did not do it. `reason` is one short word of the bridge's."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _int(value, low=1, none=False):
    if value is None and none:
        return None
    if type(value) is not int or not low <= value < BIG:
        raise LinkError('bad-answer')
    return value


def _bool(value):
    if type(value) is not bool:
        raise LinkError('bad-answer')
    return value


def _str(value, pattern=None, limit=MAX_TEXT, none=False):
    if value is None and none:
        return None
    if not isinstance(value, str) or len(value) > limit or (pattern and not pattern.fullmatch(value)):
        raise LinkError('bad-answer')
    return value


def _list(value, limit):
    if not isinstance(value, list) or len(value) > limit or not all(isinstance(entry, dict) for entry in value):
        raise LinkError('bad-answer')
    return value


def _contact(raw):
    return {'contact': _int(raw.get('contact')), 'conn': _int(raw.get('conn'), none=True),
            'ready': _bool(raw.get('ready')), 'compared': _bool(raw.get('compared')),
            'unchanging': _bool(raw.get('unchanging')),
            'calls_themselves': _str(raw.get('calls_themselves'), limit=80)}


def _item(raw):
    item = {'item': _int(raw.get('item')), 'out': _bool(raw.get('out')),
            'state': _str(raw.get('state'), WORD, 60),
            'shared': _str(raw.get('id'), SHARED_ID, none=True),
            'time': _str(raw.get('time'), TIME, none=True),
            'changed': _bool(raw.get('changed')), 'withdrawn': _bool(raw.get('withdrawn')),
            'vanishes': _bool(raw.get('vanishes')), 'text': None, 'mail_id': None, 'n': None}
    if item['state'] not in STATES:
        item['state'] = 'invalid'
    if raw.get('kind') == 'text':
        item['text'] = _str(raw.get('text'))
        if 'mail_id' in raw:
            item['mail_id'] = _str(raw.get('mail_id'), MAIL_ID)
            item['n'] = _int(raw.get('n'))
    elif raw.get('kind') != 'other':
        raise LinkError('bad-answer')
    return item


# What each action may answer. Everything else in an answer is dropped.
ANSWERS = {
    'open': lambda a: {},
    'close': lambda a: {},
    'remove': lambda a: {},
    'erase': lambda a: {},
    'status': lambda a: {'open': _bool(a.get('open'))},
    'invite': lambda a: {'link': _str(a.get('link'), INVITATION, 4100), 'conn': _int(a.get('conn'))},
    'accept': lambda a: {'conn': _int(a.get('conn'))},
    'contacts': lambda a: {'contacts': [_contact(c) for c in _list(a.get('contacts'), 10_000)]},
    'safety': lambda a: {'code': _str(a.get('code'), CODE)},
    'compared': lambda a: {'compared': _bool(a.get('compared'))},
    'send': lambda a: {'item': _int(a.get('item'))},
    'items': lambda a: {'items': [_item(i) for i in _list(a.get('items'), 200)],
                        'lowest': _int(a.get('lowest'), none=True), 'highest': _int(a.get('highest'), none=True),
                        'full': _bool(a.get('full'))},
}


class Link:
    def __init__(self, path, timeout=60):
        self.look = True                    # something may have changed: look at everything
        self._number = 0
        self._waiting = b''
        self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._socket.settimeout(timeout)
        try:
            self._socket.connect(path)
        except OSError:
            self._socket.close()
            raise LinkError('no-bridge')

    def _line(self, wait):
        """One line from the bridge, or None if none comes within `wait` seconds."""
        while b'\n' not in self._waiting:
            if wait is not None and not select.select([self._socket], [], [], wait)[0]:
                return None
            try:
                piece = self._socket.recv(65536)
            except OSError:
                piece = b''
            if not piece or len(self._waiting) + len(piece) > MAX_LINE:
                self.close()
                raise LinkError('bridge-gone')
            self._waiting += piece
        line, self._waiting = self._waiting.split(b'\n', 1)
        try:
            answer = json.loads(line)
        except ValueError:
            answer = None
        if not isinstance(answer, dict):
            self.close()
            raise LinkError('bad-answer')
        return answer

    def events(self):
        """Take in what the bridge said by itself. True if there is reason to look."""
        while True:
            line = self._line(0)
            if line is None:
                break
            self.look = True                # whatever it was
        return self.look

    def ask(self, action, **values):
        check = ANSWERS[action]
        self._number += 1
        try:
            self._socket.sendall(json.dumps({'id': self._number, 'action': action, **values}).encode() + b'\n')
        except OSError:
            self.close()
            raise LinkError('bridge-gone')
        while True:
            answer = self._line(None)
            if 'event' in answer:
                self.look = True
                continue
            if answer.get('id') != self._number:
                self.close()
                raise LinkError('bad-answer')
            if answer.get('ok') is True:
                try:
                    return check(answer)
                except LinkError:
                    self.close()
                    raise
            reason = answer.get('error')
            if answer.get('ok') is not False or not isinstance(reason, str) or not WORD.fullmatch(reason):
                self.close()
                raise LinkError('bad-answer')
            raise Refused(reason)

    def close(self):
        try:
            self._socket.close()
        except OSError:
            pass
