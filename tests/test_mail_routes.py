"""Private Mail's routes: who may call them, and what reaches the owner."""
import time

import pytest

import json

from conftest import Client, login
from nodemail import MailError, LinkError


SERVERS = {'smp': 'smp://' + 'f' * 43 + '=:' + 'p' * 32 + '@smp.example.org:5223',
           'xftp': 'xftp://' + 'g' * 43 + '=:' + 'q' * 32 + '@xftp.example.org:5443'}


class FakeMail:
    def __init__(self):
        self.is_open, self.opened_with, self.sent, self.locked, self.servers = False, None, [], 0, None

    def open(self, key, smp, xftp):
        self.opened_with, self.is_open, self.servers = key, True, (smp, xftp)

    def lock(self):
        self.is_open, self.locked = False, self.locked + 1

    def contacts(self):
        return [{'row': 1, 'contact': 5, 'conn': 2, 'name': 'Ben', 'ready': True, 'compared': False, 'gone': False,
                 'calls_themselves': '<b>Bank</b>', 'unchanging': True, 'next_n': 9, 'made': 1.0}]

    def messages(self, row):
        if row != 1:
            raise MailError('no-such-contact')
        return [
            {'row': 1, 'out': True, 'text': 'hello', 'state': 'delivered', 'n': 1, 'written': 5.0, 'mail_id': 'a' * 22, 'item': 3},
            {'row': 2, 'out': False, 'time': '2027-01-01T10:00:00Z', 'withdrawn': True, 'repeat_of': None, 'n': 1, 'item': 4,
             'mail_id': 'b' * 22, 'versions': [{'text': 'pay 100', 'seen': 1.0}, {'text': 'pay 900', 'seen': 2.0}]},
            {'row': 3, 'out': False, 'time': None, 'withdrawn': False, 'repeat_of': 2, 'n': 1, 'item': 5, 'mail_id': 'b' * 22,
             'versions': [{'text': 'pay 100', 'seen': 3.0}]},
        ], 1

    def send(self, row, text, anyway=False):
        if not anyway:
            raise MailError('not-compared')
        self.sent.append((row, text))
        return 7

    def invite(self, name):
        raise LinkError('bridge-gone')


@pytest.fixture
def mail(app_module, monkeypatch, tmp_path):
    fake = FakeMail()
    monkeypatch.setattr(app_module, 'MAIL', fake)
    monkeypatch.setattr(app_module, 'MAIL_PATH', str(tmp_path / 'mail'))
    monkeypatch.setattr(app_module, 'MAIL_SERVERS_FILE', str(tmp_path / 'mail' / 'servers.json'))
    (tmp_path / 'mail').mkdir()
    (tmp_path / 'mail' / 'servers.json').write_text(json.dumps(SERVERS))
    return fake


@pytest.fixture
def owner(machine, new_browser, mail):
    browser, client = new_browser(), Client()
    login(browser, machine, client)

    def call(action, status=200, **fields):
        for _ in range(100):                    # the login opens the mailbox by itself, in the background
            response = browser.post('/admin/mail/' + action, json=dict(client.form(machine), **fields))
            if (response.get_json() or {}).get('reason') != 'opening':
                break
            time.sleep(0.05)
        assert response.status_code == status, response.get_data(as_text=True)
        return response.get_json()
    call.browser, call.client, call.machine = browser, client, machine
    return call


ACTIONS = ['state', 'open', 'lock', 'erase_old', 'invite', 'accept', 'messages', 'safety', 'compared', 'send']


@pytest.mark.parametrize('action', ACTIONS)
def test_without_the_bridge_there_is_no_private_mail(machine, new_browser, action, app_module):
    assert app_module.MAIL is None
    browser, client = new_browser(), Client()
    login(browser, machine, client)
    assert browser.post('/admin/mail/' + action, json=client.form(machine)).status_code == 404
    page = browser.get('/admin').get_data(as_text=True)
    assert '"mail": false' in page or '"mail":false' in page


@pytest.mark.parametrize('action', ACTIONS)
def test_nobody_but_the_logged_in_owner(machine, new_browser, mail, action):
    stranger, client = new_browser(), Client()
    assert stranger.get('/admin').status_code == 200
    assert stranger.post('/admin/mail/' + action, json={}).status_code == 400
    assert stranger.post('/admin/mail/' + action, json=client.form(machine)).status_code in (401, 403)
    assert stranger.get('/admin/mail/' + action).status_code == 405
    assert mail.sent == [] and mail.opened_with is None


def test_a_request_cannot_be_used_twice(owner, machine):
    form = owner.client.form(machine)
    assert owner.browser.post('/admin/mail/state', json=form).status_code == 200
    assert owner.browser.post('/admin/mail/state', json=form).status_code in (401, 403)


def test_opening_uses_a_sealed_key_that_stays_the_same(owner, mail, app_module, machine, tmp_path):
    owner('open')
    first = mail.opened_with
    sealed = (tmp_path / 'mail' / 'key').read_text()
    assert len(first) >= 40 and first not in sealed and machine._unseal(sealed) == first
    owner('lock')
    assert mail.locked == 1 and owner('state') == {'open': False, 'opening': False, 'contacts': []}
    owner('open')
    assert mail.opened_with == first


def test_the_key_cannot_be_read_while_the_node_is_locked(owner, mail, machine, app_module):
    owner('open')
    machine._vault_key = None
    with pytest.raises(Exception):
        app_module._mail_key()


def test_state_gives_only_what_the_page_needs(owner):
    owner('open')
    [contact] = owner('state')['contacts']
    assert contact == {'row': 1, 'name': 'Ben', 'ready': True, 'compared': False, 'gone': False,
                       'calls_themselves': '<b>Bank</b>', 'unchanging': True, 'unexpected': False}


def test_messages_show_the_first_version_and_hide_repeats(owner):
    owner('open')
    thread = owner('messages', contact=1)
    assert thread['missing'] == 1 and [m['row'] for m in thread['messages']] == [1, 2]
    mine, theirs = thread['messages']
    assert mine == {'row': 1, 'out': True, 'text': 'hello', 'state': 'delivered', 'reason': None, 'taken_over': False, 'time': 5.0}
    assert theirs['text'] == 'pay 100' and [v['text'] for v in theirs['changed']] == ['pay 900'] and theirs['withdrawn']


def test_errors_reach_the_owner_in_words(owner, mail):
    owner('open')
    assert 'not compared' in owner('send', status=400, contact=1, text='x')['error']
    assert owner('messages', status=400, contact=99)['reason'] == 'no-such-contact'
    assert 'mail program' in owner('invite', status=503, name='Cy')['error']
    assert owner('send', contact=1, text='x', anyway=True) == {'row': 7}
    assert owner('send', status=400, contact=1, text='x', anyway='yes')['reason'] == 'not-compared'     # only true is true


def test_login_opens_the_mailbox_and_a_broken_one_does_not_stop_the_login(machine, new_browser, mail, monkeypatch):
    import time
    browser, client = new_browser(), Client()
    response, _ = login(browser, machine, client)
    assert response.status_code == 200
    for _ in range(50):
        if mail.is_open:
            break
        time.sleep(0.05)
    assert mail.is_open

    def broken(*args):
        raise LinkError('no-bridge')
    mail.lock()
    monkeypatch.setattr(mail, 'open', broken)
    machine.end_session()
    response, _ = login(new_browser(), machine, Client())
    assert response.status_code == 200


def test_the_servers_come_from_the_file_metavinci_writes(owner, mail, tmp_path):
    owner('open')
    assert mail.servers == (SERVERS['smp'], SERVERS['xftp'])
    owner('lock')
    changed = dict(SERVERS, smp=SERVERS['smp'].replace('p' * 32, 'n' * 32))
    (tmp_path / 'mail' / 'servers.json').write_text(json.dumps(changed))
    owner('open')
    assert mail.servers[0] == changed['smp']        # read again at every opening


@pytest.mark.parametrize('content', [
    None, '', 'not json', '[]', '{}', json.dumps({'smp': SERVERS['smp']}),
    json.dumps(dict(SERVERS, smp=SERVERS['xftp'])),                 # the wrong kind
    json.dumps(dict(SERVERS, smp=SERVERS['smp'] + ' /_stop')),      # something attached
    json.dumps(dict(SERVERS, xftp=7)),
])
def test_without_good_addresses_mail_is_not_set_up_and_nothing_is_made(owner, mail, tmp_path, content):
    import time
    time.sleep(0.2)                             # the login's own opening is over
    mail.lock()
    mail.opened_with = None
    (tmp_path / 'mail' / 'key').unlink(missing_ok=True)
    path = tmp_path / 'mail' / 'servers.json'
    path.unlink() if content is None else path.write_text(content)
    answer = owner('open', status=400)
    assert answer['reason'] == 'not-set-up' and 'not set up yet' in answer['error']
    assert mail.opened_with is None and not (tmp_path / 'mail' / 'key').exists()


def test_only_one_key_is_ever_made(owner, mail, app_module, monkeypatch, tmp_path):
    import threading
    import time
    keys, slow = [], app_module.PINTHEON._seal

    def slowly(text):
        time.sleep(0.05)
        return slow(text)
    owner('open')                               # the login's own opening is over
    mail.is_open = False
    monkeypatch.setattr(app_module.PINTHEON, '_seal', slowly)
    monkeypatch.setattr(mail, 'open', lambda key, smp, xftp: keys.append(key))
    (tmp_path / 'mail' / 'key').unlink(missing_ok=True)
    threads = [threading.Thread(target=app_module._mail_open) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(keys) == 8 and len(set(keys)) == 1


def test_a_request_does_not_wait_for_a_mailbox_that_is_opening(owner, mail, app_module):
    owner('open')                               # the login's own opening is over
    owner('lock')
    assert owner('state')['opening'] is False
    with app_module._mail_opening:              # as while the login's opening is at work on a slow disk
        assert owner('state') == {'open': False, 'opening': True, 'contacts': []}
        response = owner.browser.post('/admin/mail/open', json=owner.client.form(owner.machine))
        assert response.status_code == 400 and response.get_json()['reason'] == 'opening'
    assert owner('open')['open'] is True


def test_the_page_is_told_about_mail_and_loads_its_part(owner):
    page = owner.browser.get('/admin').get_data(as_text=True)
    assert '"mail": true' in page or '"mail":true' in page
    script = owner.browser.get('/static/ui/mail.js').get_data(as_text=True)
    assert 'dangerouslySetInnerHTML' not in script and 'innerHTML' not in script and 'href=${' not in script
