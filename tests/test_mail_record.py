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
    assert not mail.is_open                     # a bridge that fails closes the mailbox
    mail.record, mail.link = Record(mail._record_path, KEY), mail.bridge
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
    assert mail.messages(1)[1] == 2
    mail.bridge.item(1, False, 'late', mail_id='3' * 22, n=3)
    mail.catch_up()
    assert mail.messages(1)[1] == 1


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


@pytest.mark.parametrize('change', [{'item': '3'}, {'item': True}, {'item': 0}, {'item': 2 ** 40}, {'item': None}])
def test_an_item_without_a_good_number_is_not_taken(change):
    with pytest.raises(LinkError):
        ANSWERS['items'](items(**change))


@pytest.mark.parametrize('change,taken', [
    # What a contact sends decides these. A wrong part is left out; the link stays.
    ({'text': None}, {'text': None}), ({'text': ['hi']}, {'text': None}), ({'text': 'x' * 64_001}, {'text': None}),
    ({'kind': 'html'}, {'text': None}), ({'time': 'yesterday'}, {'time': None}), ({'state': 'a b'}, {'state': 'invalid'}),
    ({'id': 'x' * 6500}, {'text': 'hi'}), ({'out': 1}, {'out': False}), ({'changed': 'no'}, {'changed': False}),
    ({'withdrawn': 1}, {'withdrawn': False}),
    ({'mail_id': 'short', 'n': 1}, {'mail_id': None, 'n': None, 'text': 'hi'}),
    ({'mail_id': 'a' * 22, 'n': '1'}, {'mail_id': None, 'n': None}),
    ({'mail_id': 'a' * 22}, {'mail_id': None, 'n': None}),
    ({'mail_id': 'a' * 22, 'n': 2 ** 31}, {'mail_id': None, 'n': None}),
    ({'mail_id': 'a' * 22, 'n': 7, 'text': 'x' * 64_001}, {'mail_id': None, 'n': None, 'text': None}),
])
def test_a_wrong_part_of_an_item_is_left_out_and_the_link_stays(change, taken):
    item = ANSWERS['items'](items(**change))['items'][0]
    assert {name: item[name] for name in taken} == taken and 'shared' not in item and 'id' not in item


def test_an_unreadable_item_is_recorded_as_that_and_mail_goes_on(mail):
    mail.bridge.item(1, False, None)
    mail.bridge.item(1, False, 'after it')
    mail.catch_up()
    first, second = mail.record.messages(1)
    assert first['readable'] is False and second['versions'][0]['text'] == 'after it' and mail.is_open


def test_a_huge_running_number_costs_nothing(mail):
    mail.bridge.item(1, False, 'far ahead', mail_id='9' * 22, n=2 ** 31 - 1)
    mail.catch_up()
    assert mail.messages(1)[1] == 1000          # "many"


def test_a_message_changed_again_and_again_keeps_the_first_and_the_newest(mail):
    entry = mail.bridge.item(1, False, 'version 0')
    mail.catch_up()
    for n in range(1, 60):
        entry['text'] = f'version {n}'
        mail.catch_up()
    message = mail.record.messages(1)[0]
    texts = [v['text'] for v in message['versions']]
    assert len(texts) == 20 and texts[0] == 'version 0' and texts[-1] == 'version 59' and message['more_versions']


def test_a_sealed_field_does_not_open_in_another_row(mail):
    mail.catch_up()
    mail.record.add_contact('Eve', 2)
    db = mail.record.db
    first = db.execute('SELECT sealed FROM contacts WHERE id = 1').fetchone()[0]
    db.execute('UPDATE contacts SET sealed = ? WHERE id = 2', (first,))
    with pytest.raises(WrongKey):
        mail.record.contacts()
    db.execute('DELETE FROM contacts WHERE id = 2')
    mail.send(1, 'for Ben')
    # a copy of the waiting message under another contact, or with another direction or id
    for contact_row, out, mail_id in ((5, 1, None), (1, 0, None), (1, 1, 'x' * 22)):
        db.execute('DELETE FROM messages WHERE id > 1')
        db.execute('INSERT INTO messages (contact_row, out, item, mail_id, sealed) '
                   'SELECT ?, ?, NULL, COALESCE(?, mail_id), sealed FROM messages WHERE id = 1', (contact_row, out, mail_id))
        with pytest.raises(WrongKey):
            mail.record.messages(contact_row)


def test_whatever_fails_while_watching_closes_the_mailbox(mail, monkeypatch):
    monkeypatch.setattr(mail, 'catch_up', lambda everything=False: 1 / 0)
    mail._stop.clear()
    mail._watch()                               # returns instead of dying with the mailbox open
    assert not mail.is_open


def test_a_refusal_where_none_is_expected_closes_the_mailbox(mail):
    def refuse(action, **values):
        raise Refused('failed')
    mail.bridge.ask = refuse
    with pytest.raises(LinkError):
        mail.catch_up()
    with pytest.raises(LinkError):
        with mail._turn():
            mail.catch_up()
    assert not mail.is_open


def test_a_request_does_not_wait_for_ever_for_its_turn(mail, monkeypatch):
    import threading
    monkeypatch.setattr(nodemail, 'WAIT', 0.2)
    held, go = threading.Event(), threading.Event()

    def hold():
        with mail._lock:
            held.set()
            go.wait(5)
    threading.Thread(target=hold).start()
    held.wait(5)
    with pytest.raises(MailError, match='busy'):
        mail.contacts()
    go.set()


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
