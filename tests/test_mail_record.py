"""Private Mail: the node's record, against a bridge that exists only in this file."""
import pytest

import nodemail
from nodemail import Mail, MailError
from nodemail.link import ANSWERS, LinkError, Refused
from nodemail.record import Record, WrongKey

KEY = 'k' * 40


class Bridge:
    """Keeps contacts and items the way the real one reports them."""

    def __init__(self):
        self.look, self.contacts, self.items, self.calls, self.next = True, [], {}, [], 1
        self.fail_after_send = False

    def contact(self, number=1, conn=1, **more):
        self.contacts.append({'contact': number, 'conn': conn, 'ready': True, 'compared': True, 'unchanging': True,
                              'calls_themselves': 'mail', **more})
        self.items.setdefault(number, [])

    def item(self, contact, out, text, state=None, **more):
        entry = {'item': self.next, 'out': out, 'state': state or ('sndSent' if out else 'rcvNew'), 'shared': None,
                 'time': '2027-01-01T10:00:00Z', 'changed': False, 'withdrawn': False, 'vanishes': False,
                 'text': text, 'mail_id': None, 'n': None, **more}
        self.next += 1
        self.items[contact].append(entry)
        return entry

    def events(self):
        return self.look

    def close(self):
        pass

    def ask(self, action, **values):
        self.calls.append((action, values))
        if action == 'contacts':
            return {'contacts': [dict(c) for c in self.contacts]}
        if action == 'items':
            every = sorted(self.items[values['contact']], key=lambda i: -i['item'])
            if 'before' in values:
                every = [i for i in every if i['item'] < values['before']]
            page = every[:values['count']]
            return {'items': [dict(i) for i in page], 'lowest': min((i['item'] for i in page), default=None),
                    'highest': max((i['item'] for i in page), default=None), 'full': len(page) >= values['count']}
        if action == 'send':
            if values['text'] == 'too long':
                raise Refused('simplex-refused:largeMsg')
            entry = self.item(values['contact'], True, values['text'], 'sndNew', mail_id=values['mail_id'], n=values['n'])
            if self.fail_after_send:
                raise LinkError('bridge-gone')
            return {'item': entry['item']}
        if action == 'invite':
            return {'link': 'simplex:/invitation#/?v=6-8&smp=' + 'a' * 40, 'conn': 7}
        return {}


@pytest.fixture
def mail(tmp_path, monkeypatch):
    bridge = Bridge()
    bridge.contact()
    made = Mail(str(tmp_path / 'mail' / 'index'), 'unused')
    made.record, made.link = Record(made._record_path, KEY), bridge
    made.record.add_contact('Ben', 1)
    made.bridge = bridge
    return made


def sent(mail):
    return [values for action, values in mail.bridge.calls if action == 'send']


def test_written_before_it_is_handed_over_and_never_twice(mail):
    mail.catch_up()
    mail.bridge.fail_after_send = True          # the bridge takes it, then everything stops
    with pytest.raises(LinkError):
        mail.send(1, 'hello')
    message = mail.record.messages(1)[0]
    assert (message['text'], message['state'], message['item']) == ('hello', 'waiting', None)

    mail.bridge.fail_after_send = False
    mail._caught_up.clear()                     # as after a new start
    mail.catch_up()
    message = mail.record.messages(1)[0]
    assert message['item'] == 1 and len(mail.record.messages(1)) == 1
    assert len(sent(mail)) == 1                 # found at the bridge, not sent again


def test_what_never_reached_the_bridge_is_handed_over_after_a_start(mail):
    mail.record.write(1, 'written, then the power went')
    mail.catch_up()
    assert [s['text'] for s in sent(mail)] == ['written, then the power went']
    assert sent(mail)[0]['n'] == 1 and mail.record.messages(1)[0]['item'] == 1
    mail.catch_up(everything=True)
    assert len(sent(mail)) == 1


def test_nothing_is_handed_over_before_everything_was_compared(mail):
    mail.record.write(1, 'early')
    for number in range(450):
        mail.bridge.item(1, False, f'old {number}')
    mail.catch_up()
    calls = [action for action, _ in mail.bridge.calls]
    assert calls.index('send') > max(i for i, action in enumerate(calls) if action == 'items')
    assert len([m for m in mail.record.messages(1) if not m['out']]) == 450     # three pages


def test_states_follow_and_delivered_stays(mail):
    mail.catch_up()
    mail.send(1, 'hello')
    assert mail.record.messages(1)[0]['state'] == 'waiting'
    item = mail.bridge.items[1][0]
    for theirs, ours in (('sndSent', 'sent'), ('sndRcvd', 'delivered'), ('sndSent', 'delivered'), ('sndError', 'delivered')):
        item['state'] = theirs
        mail.catch_up()
        assert mail.record.messages(1)[0]['state'] == ours


def test_refused_text_is_kept(mail):
    mail.catch_up()
    mail.send(1, 'too long')
    message = mail.record.messages(1)[0]
    assert (message['state'], message['reason'], message['text']) == ('not-sent', 'simplex-refused:largeMsg', 'too long')
    mail.catch_up(everything=True)
    assert len(sent(mail)) == 1


def test_mail_does_not_change_after_it_arrived(mail):
    item = mail.bridge.item(1, False, 'pay 100')
    mail.catch_up()
    item.update(text='pay 900', changed=True)
    mail.catch_up()
    item.update(withdrawn=True)
    mail.catch_up()
    [message] = mail.record.messages(1)
    assert [v['text'] for v in message['versions']] == ['pay 100', 'pay 900'] and message['withdrawn']
    mail.catch_up()
    assert len(mail.record.messages(1)[0]['versions']) == 2


def test_a_repeat_is_hidden_only_when_id_and_content_match(mail):
    mail.bridge.item(1, False, 'once', mail_id='a' * 22, n=1)
    mail.bridge.item(1, False, 'once', mail_id='a' * 22, n=1)          # sent again
    mail.bridge.item(1, False, 'other words', mail_id='a' * 22, n=1)   # the same id, misused
    mail.bridge.contact(2, 2)
    mail.record.add_contact('Cy', 2)
    mail.bridge.item(2, False, 'once', mail_id='a' * 22, n=1)          # another contact
    mail.catch_up()
    first, again, other = mail.record.messages(1)
    assert (first['repeat_of'], again['repeat_of'], other['repeat_of']) == (None, first['row'], None)
    assert mail.record.messages(2)[0]['repeat_of'] is None


def test_gaps_in_the_contacts_numbers_are_named(mail):
    for n in (1, 2, 5):
        mail.bridge.item(1, False, f'number {n}', mail_id=f'{n}' * 22, n=n)
    mail.catch_up()
    assert mail.messages(1)[1] == [3, 4]
    mail.bridge.item(1, False, 'late', mail_id='3' * 22, n=3)
    mail.catch_up()
    assert mail.messages(1)[1] == [4]


def test_the_name_is_the_owners(mail):
    mail.bridge.contacts[0]['calls_themselves'] = 'Your bank'
    mail.bridge.contact(9, 9, calls_themselves='Ben', compared=False)   # nobody here invited this one
    mail.catch_up()
    ben, stranger = mail.contacts()
    assert (ben['name'], ben['calls_themselves']) == ('Ben', 'Your bank')
    assert stranger['name'] == '' and stranger['unexpected'] and not stranger['compared']


def test_not_compared_needs_send_anyway(mail):
    mail.bridge.contacts[0]['compared'] = False
    mail.catch_up()
    with pytest.raises(MailError, match='not-compared'):
        mail.send(1, 'secret')
    assert mail.record.messages(1) == [] and sent(mail) == []
    mail.send(1, 'secret', anyway=True)
    assert len(sent(mail)) == 1


def test_a_removed_contact_keeps_its_mail_and_gets_no_more(mail):
    mail.bridge.item(1, False, 'before')
    mail.catch_up()
    mail.bridge.contacts.clear()
    mail.catch_up()
    assert mail.contacts()[0]['gone'] and mail.messages(1)[0][0]['versions'][0]['text'] == 'before'
    with pytest.raises(MailError, match='no-such-contact'):
        mail.send(1, 'after')


@pytest.mark.parametrize('name', ['', ' ', 'a' * 61, 'Ben\u202egnp.exe', 'Ben\nAdmin', 7, None])
def test_names_that_are_refused(mail, name):
    with pytest.raises(MailError, match='bad-name'):
        mail.invite(name)


def test_the_record_is_unreadable_without_the_key(mail, tmp_path):
    mail.catch_up()
    mail.send(1, 'the text of the message')
    mail.record.db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
    raw = b''.join(path.read_bytes() for path in (tmp_path / 'mail').iterdir())
    assert b'the text' not in raw and b'Ben' not in raw and b'waiting' not in raw
    with pytest.raises(WrongKey):
        Record(mail._record_path, 'x' * 40)
    assert Record(mail._record_path, KEY).messages(1)[0]['text'] == 'the text of the message'


def test_a_sealed_field_cannot_be_moved_to_another_table(mail):
    mail.catch_up()
    mail.send(1, 'hello')
    sealed = mail.record.db.execute('SELECT sealed FROM messages').fetchone()[0]
    mail.record.db.execute('UPDATE contacts SET sealed = ?', (sealed,))
    with pytest.raises(WrongKey):
        mail.record.contacts()


# -- the bridge's answers are checked as a stranger's ---------------------

GOOD_ITEM = {'item': 3, 'out': False, 'state': 'rcvNew', 'id': 'abc=', 'time': '2027-01-01T10:00:00Z', 'changed': False,
             'withdrawn': False, 'vanishes': False, 'kind': 'text', 'text': 'hi'}


def items(**change):
    return {'items': [{**GOOD_ITEM, **change}], 'lowest': 3, 'highest': 3, 'full': False}


def test_a_good_answer_passes_and_loses_what_is_not_expected():
    answer = ANSWERS['items']({**items(html='<script>'), 'extra': 1})
    assert 'extra' not in answer and 'html' not in answer['items'][0] and answer['items'][0]['text'] == 'hi'
    assert ANSWERS['items'](items(state='somethingNew'))['items'][0]['state'] == 'invalid'


@pytest.mark.parametrize('change', [
    {'item': '3'}, {'item': True}, {'item': 0}, {'item': 2 ** 40}, {'out': 1}, {'text': None}, {'text': ['hi']},
    {'text': 'x' * 64_001}, {'kind': 'html'}, {'time': 'yesterday'}, {'state': 'a b'}, {'id': 'x' * 65},
    {'mail_id': 'short', 'n': 1}, {'mail_id': 'a' * 22, 'n': '1'}, {'mail_id': 'a' * 22}, {'changed': 'no'},
])
def test_wrong_items_are_not_taken(change):
    with pytest.raises(LinkError):
        ANSWERS['items'](items(**change))


@pytest.mark.parametrize('action,answer', [
    ('items', {'items': 'none', 'lowest': 1, 'highest': 1, 'full': False}),
    ('items', {'items': [[]], 'lowest': 1, 'highest': 1, 'full': False}),
    ('items', {'items': [GOOD_ITEM] * 201, 'lowest': 1, 'highest': 1, 'full': True}),
    ('contacts', {'contacts': [{'contact': 1, 'conn': 1, 'ready': True, 'compared': 'yes', 'unchanging': True, 'calls_themselves': ''}]}),
    ('contacts', {'contacts': [{'contact': 1, 'conn': 1, 'ready': True, 'compared': True, 'unchanging': True, 'calls_themselves': 'x' * 81}]}),
    ('invite', {'link': 'javascript:alert(1)', 'conn': 1}),
    ('invite', {'link': 'simplex:/contact#/?v=2-7&smp=' + 'a' * 40, 'conn': 1}),
    ('safety', {'code': '<b>12345 67890</b>'}),
    ('send', {'item': None}),
    ('status', {'open': 'yes'}),
])
def test_wrong_answers_are_not_taken(action, answer):
    with pytest.raises(LinkError):
        ANSWERS[action](answer)
