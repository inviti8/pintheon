"""Starting again after losing the keystore: who may do it, that the old node
is set aside whole, and that a failure leaves it exactly as it was."""

import json
import os

import pytest

from conftest import Client, RealMachine, login

KEPT = {
    'databases/registry.sqlite': b'keys',
    'databases/abc.sqlite': b'sales',
    'custom_homepage/index.html': b'old site',
    'well-known/stellar.toml': b'toml',
    'db/pintheon.ini': b'master key',
    'db/enc_db.json': b'records',
}


class Fresh:
    """The machine a real start would build in the emptied directory."""
    state = 'initialized'
    node_name = 'PINTHEON'


def _files(root):
    found = {}
    for folder, _, names in os.walk(root):
        for name in names:
            path = os.path.join(folder, name)
            with open(path, 'rb') as handle:
                found[os.path.relpath(path, root).replace(os.sep, '/')] = handle.read()
    return found


@pytest.fixture
def node(app_module, machine, tmp_path, monkeypatch):
    for name, content in KEPT.items():
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(content)
    (tmp_path / 'ssl').mkdir()
    (tmp_path / 'ssl' / 'pintheon.crt').write_bytes(b'certificate')
    monkeypatch.setattr(app_module.config, 'DATA_DIR', str(tmp_path))
    monkeypatch.setattr(app_module.config, 'DB_PATH', str(tmp_path / 'db'))
    monkeypatch.setattr(app_module, 'DB_PATH', str(tmp_path / 'db' / 'enc_db.json'))
    monkeypatch.setattr(app_module, 'DATABASES_PATH', str(tmp_path / 'databases'))
    monkeypatch.setattr(app_module, 'CUSTOM_HOMEPAGE_PATH', str(tmp_path / 'custom_homepage'))
    monkeypatch.setattr(app_module, 'TOML_PATH', str(tmp_path / 'well-known'))
    # Put back afterwards: a reset replaces all three.
    monkeypatch.setattr(app_module, 'PINTHEON', machine)
    monkeypatch.setattr(app_module, 'DATA', app_module.DATA)
    monkeypatch.setattr(app_module, 'REGISTRY', app_module.REGISTRY)
    monkeypatch.setattr(machine, 'node_name', 'My shop', raising=False)
    monkeypatch.setattr(machine, 'account_summary', lambda: ('GNODE', 12.5), raising=False)
    monkeypatch.setattr(machine, 'set_mfs_aside', lambda stamp: True, raising=False)

    def start():
        # A start writes its own records where the old ones were.
        (tmp_path / 'db' / 'pintheon.ini').write_bytes(b'new key')
        (tmp_path / 'db' / 'enc_db.json').write_bytes(b'new records')
        return Fresh()
    monkeypatch.setattr(app_module, '_start_machine', start)
    return tmp_path


def _ask(browser, machine, **changes):
    assert browser.get('/admin').status_code == 200
    client = Client()
    return browser.post('/admin/reset', json={**client.form(machine), 'name': 'My shop', **changes})


def test_the_old_node_is_set_aside_whole_and_a_new_one_starts(app_module, node, machine, new_browser):
    response = _ask(new_browser(), machine)
    assert response.status_code == 200, response.get_json()

    assert app_module.PINTHEON.state == 'initialized'
    [aside] = os.listdir(node / 'set-aside')
    moved = _files(node / 'set-aside' / aside)
    assert {name: moved[name] for name in KEPT} == KEPT
    assert json.loads(moved['node.json'])['address'] == 'GNODE'
    assert b'My shop' in moved['README.txt']

    left = {name: content for name, content in _files(node).items() if not name.startswith('set-aside/')}
    assert left == {'ssl/pintheon.crt': b'certificate', 'db/pintheon.ini': b'new key', 'db/enc_db.json': b'new records'}
    assert (node / 'custom_homepage').is_dir()
    assert app_module.DATA.list_databases() == []


@pytest.mark.parametrize('broken', ['start', 'ipfs', 'move'])
def test_a_failure_leaves_the_old_node_as_it_was(app_module, node, machine, new_browser, monkeypatch, broken):
    before = _files(node)
    if broken == 'start':
        real = app_module._start_machine

        def start():
            real()
            raise RuntimeError('no network')
        monkeypatch.setattr(app_module, '_start_machine', start)
    elif broken == 'ipfs':
        monkeypatch.setattr(machine, 'set_mfs_aside', lambda stamp: False)
    else:
        import nodedata.set_aside as module
        move = module.shutil.move

        def stuck(source, target):
            if source.endswith('enc_db.json') and 'set-aside' in target:
                raise PermissionError('in use')
            return move(source, target)
        monkeypatch.setattr(module.shutil, 'move', stuck)

    response = _ask(new_browser(), machine)

    assert response.status_code == 503
    assert app_module.PINTHEON is machine
    assert _files(node) == before


def test_it_needs_the_nodes_name(node, machine, new_browser):
    before = _files(node)
    assert _ask(new_browser(), machine, name='Another').status_code == 400
    assert _ask(new_browser(), machine, name='').status_code == 400
    assert _files(node) == before


def test_another_website_cannot_ask(node, machine, new_browser):
    """It can send a request to this computer but cannot read the login page,
    so it has no token; and it cannot read the answer to the question either."""
    before = _files(node)
    browser = new_browser()
    assert _ask(browser, machine, token='made up').status_code == 401
    other = RealMachine.__new__(RealMachine)
    other._forget_request_numbers, other.session_hours = lambda: None, 1
    other.new_session()
    assert _ask(browser, machine, token=Client().session_token(other)).status_code == 401
    assert 'Access-Control-Allow-Origin' not in browser.get('/admin/reset', headers={'Origin': 'https://evil.example'}).headers
    assert _files(node) == before


def test_without_a_login_page_having_been_served_it_is_refused(node, machine, new_browser):
    body = {'token': 'x', 'client_pub': 'y', 'name': 'My shop'}
    assert new_browser().post('/admin/reset', json=body).status_code == 401


@pytest.mark.parametrize('headers', [{'Host': 'shop.example.org'}, {'X-Forwarded-Host': 'shop.example.org'}])
def test_it_is_not_reachable_by_a_public_name(node, machine, new_browser, headers):
    browser = new_browser()
    assert browser.get('/admin/reset', headers=headers).status_code == 403
    assert browser.post('/admin/reset', json={}, headers=headers).status_code == 403


def test_it_is_refused_while_the_owner_is_logged_in(node, machine, new_browser):
    before = _files(node)
    response, _ = login(new_browser(), machine, Client())
    assert response.status_code == 200
    refused = _ask(new_browser(), machine)
    assert refused.status_code == 409 and 'logged in' in refused.get_json()['error']
    assert machine.logged_in and _files(node) == before


def test_there_is_nothing_to_reset_before_setup(node, machine, new_browser):
    machine.state = 'initialized'
    assert new_browser().get('/admin/reset').status_code == 409
    assert _ask(new_browser(), machine).status_code == 409


def test_the_page_can_show_what_would_be_lost(node, machine, new_browser):
    assert new_browser().get('/admin/reset').get_json() == {'name': 'My shop', 'address': 'GNODE', 'balance': 12.5}


class Kubo:
    """The few MFS calls a reset makes, on a set of paths."""

    def __init__(self, names, refuse=None):
        self.paths, self.refuse = {'/' + n for n in names}, refuse

    def __call__(self, url, params=None, **_):
        answer = type('Answer', (), {'status_code': 200})()
        call = url.rsplit('/', 1)[1]
        if call == 'ls':
            entries = [{'Name': p[1:], 'Type': 1} for p in sorted(self.paths) if p.count('/') == 1]
            answer.json = lambda: {'Entries': entries or None}
        elif call == 'mkdir':
            self.paths.add('/.set-aside')
        elif call == 'mv':
            source, target = params[0][1], params[1][1]
            if source == self.refuse:
                answer.status_code = 500
            else:
                self.paths.remove(source)
                self.paths.add(target)
        return answer


@pytest.fixture
def ipfs():
    machine = RealMachine.__new__(RealMachine)
    machine.FAKE_IPFS, machine.ipfs_endpoint = False, 'http://127.0.0.1:5001/api/v0'
    return machine


def test_old_directories_move_out_of_sight(ipfs):
    ipfs._ipfs_post = kubo = Kubo(['photos', 'music', '.set-aside'])
    assert ipfs.set_mfs_aside('now') is True
    assert kubo.paths == {'/.set-aside', '/.set-aside/now/photos', '/.set-aside/now/music'}


def test_directories_go_back_if_one_cannot_move(ipfs):
    ipfs._ipfs_post = kubo = Kubo(['music', 'photos'], refuse='/photos')
    assert ipfs.set_mfs_aside('now') is False
    assert {'/music', '/photos'} <= kubo.paths


def test_it_stops_when_ipfs_is_not_running(ipfs):
    ipfs._ipfs_post = lambda *a, **k: None
    assert ipfs.set_mfs_aside('now') is False
