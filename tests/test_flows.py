"""Regression tests for user-facing flows that were broken as written."""

import base64
import io
import json
import re

import py7zr
import pytest
import requests
from cryptography.fernet import Fernet
from hvym_stellar import Stellar25519KeyPair, StellarSharedKey
from stellar_sdk import Account, Keypair, Network
from tinydb import Query

import pintheonMachine
from conftest import Client, login

RealMachine = pintheonMachine.PintheonMachine


def _file(name, cid, mime='image/png'):
    return {'Name': name, 'Type': mime, 'Encrypted': False, 'Hash': cid, 'CID': cid, 'ContractID': '',
            'Size': 1, 'IsLogo': False, 'IsBgImg': False, 'Balance': 0, 'ReceiverPub': None,
            'Directory': '/', 'IPNSHash': None, 'Pinned': False, 'PinSlotId': None, 'PinQty': 0,
            'PinsRemaining': 0, 'PinOfferPrice': 0}


class FakeResponse:
    def __init__(self, payload=None, text=None, status_code=200):
        self.status_code = status_code
        self._payload = payload
        self.text = text if text is not None else json.dumps(payload)

    def json(self):
        return self._payload


@pytest.fixture
def db(machine, tmp_path):
    """Give the machine a real encrypted TinyDB in a temp dir."""
    machine.master_key = base64.b64encode(Fernet.generate_key()).decode('utf-8')
    machine.db_path = str(tmp_path / 'enc_db.json')
    machine.FAKE_IPFS = False
    machine.ipfs_endpoint = 'http://ipfs.invalid/api/v0'
    machine._open_db()
    machine.db.close()
    return machine


def _records(machine):
    machine._open_db()
    records = machine.file_book.all()
    machine.db.close()
    return {r['CID']: r for r in records}


def _seed(machine, *records):
    machine._open_db()
    for record in records:
        machine.file_book.insert(record)
    machine.db.close()


def test_reuploading_a_file_leaves_other_records_alone(db, monkeypatch):
    _seed(db, _file('a.png', 'CID_A'), _file('b.png', 'CID_B'))

    def fake_post(url, **kwargs):
        if url.endswith('/add'):
            return FakeResponse({'Name': 'a.png', 'Hash': 'CID_A', 'Size': '7'})
        if '/pin/add' in url:
            return FakeResponse({'Pins': ['CID_A']})
        raise AssertionError(url)

    monkeypatch.setattr(pintheonMachine.requests, 'post', fake_post)
    db.add_file_to_ipfs(file_name='a.png', file_type='image/png', file_data=b'payload')

    records = _records(db)
    assert set(records) == {'CID_A', 'CID_B'}
    assert records['CID_B']['Name'] == 'b.png'
    assert records['CID_A']['Size'] == '7'


def test_html_checks_look_at_the_cid_asked_about(db):
    _seed(db, _file('index.html', 'CID_HTML', 'text/html'), _file('pic.png', 'CID_PNG'))

    assert db.is_html_file('CID_HTML')
    assert not db.is_html_file('CID_PNG')
    assert not db.is_html_file('CID_UNKNOWN')

    assert db.file_hash_exists('CID_HTML', 'text/html')
    assert not db.file_hash_exists('CID_PNG', 'text/html')
    assert not db.file_hash_exists('CID_UNKNOWN', 'text/html')


def test_encrypted_upload_contains_the_file(machine, new_browser, tmp_path):
    node_keys = Stellar25519KeyPair(Keypair.random())
    receiver_keys = Stellar25519KeyPair(Keypair.random())
    machine.stellar_25519_keypair = node_keys

    captured = {}

    def capture(**kwargs):
        # the archive is handed over as an open file, to be read while the call lasts
        captured.update(kwargs, file_data=kwargs['file_data'].read())
        return []

    machine.add_file_to_ipfs = capture
    try:
        browser, owner = new_browser(), Client()
        login(browser, machine, owner)
        # field names exactly as the dashboard sends them
        form = owner.form(machine, encrypted='true', receiver_pub=receiver_keys.public_key(),
                          file=(io.BytesIO(b'the secret payload'), 'note.txt'))
        response = browser.post('/upload', data=form, content_type='multipart/form-data')
    finally:
        del machine.add_file_to_ipfs

    assert response.status_code == 200
    assert captured['file_name'] == 'note.txt.7z'

    archive_path = tmp_path / 'note.txt.7z'
    archive_path.write_bytes(captured['file_data'])
    password = StellarSharedKey(receiver_keys, node_keys.public_key()).hash_of_shared_secret()
    with py7zr.SevenZipFile(archive_path, 'r', password=password) as archive:
        archive.extractall(path=tmp_path / 'out')
    assert (tmp_path / 'out' / 'note.txt').read_bytes() == b'the secret payload'


def test_publish_accepts_the_fields_the_dashboard_sends(machine, new_browser):
    machine.publish_file = lambda cid: {'hash': 'abc', 'successful': True, 'transaction_url': 'u', 'logo': None}
    try:
        browser, owner = new_browser(), Client()
        login(browser, machine, owner)
        form = owner.form(machine, name='a.png', cid='CID_A', encrypted='false', receiver_pub='undefined')
        response = browser.post('/publish_file', data=form)
    finally:
        del machine.publish_file
    assert response.status_code == 200
    assert response.get_json()['success'] is True


def test_dashboard_can_republish_a_directory(machine, new_browser):
    machine._auto_publish_directory_to_ipns = lambda directory: {'Name': 'k51...', 'Value': '/ipfs/Qm...'}
    try:
        browser, owner = new_browser(), Client()
        login(browser, machine, owner)

        ok = browser.post('/api_publish_directory', data=owner.form(machine, directory='/pub'))
        assert ok.status_code == 200 and ok.get_json()['ipns_name'] == 'k51...'

        intruder = Client()
        assert new_browser().post('/api_publish_directory', data=intruder.form(machine, directory='/pub')).status_code == 403
        assert new_browser().post('/api_publish_directory', data={'directory': '/pub'}).status_code == 403
        assert new_browser().post('/api_publish_directory', data={'directory': '/pub', 'access_token': 'bad'}).status_code == 401
    finally:
        del machine._auto_publish_directory_to_ipns


def test_folder_upload_rejects_paths_outside_the_folder(machine, new_browser, app_module, tmp_path, monkeypatch):
    from nodedata.registry import Registry
    registry = Registry(str(tmp_path / 'registry.sqlite'))
    monkeypatch.setattr(app_module, 'REGISTRY', registry)
    _, secret = registry.create_key('Uploader', {'files': 'write'})
    called = []
    machine.upload_folder_to_ipfs = lambda path: called.append(path)
    try:
        for name in ('../escape.txt', 'ok/../../escape.txt', 'C:/Windows/x.txt'):
            data = {'access_token': secret, 'files[]': (io.BytesIO(b'x'), name)}
            response = new_browser().post('/api/upload_folder', data=data, content_type='multipart/form-data')
            assert response.status_code == 400, name
    finally:
        del machine.upload_folder_to_ipfs
    assert called == []


def test_relative_path_normalisation(app_module):
    safe = app_module._safe_relative_path
    assert safe('site/css/main.css').replace('\\', '/') == 'site/css/main.css'
    assert safe('./index.html') == 'index.html'
    # werkzeug already strips backslash paths from multipart file names, but
    # the helper must not depend on that
    for name in ('..\\escape.txt', 'a\\..\\..\\b', '', '/', '..', 'C:\\x'):
        assert safe(name) is None, name


def test_folder_upload_reports_the_wrapping_directory(db, monkeypatch, tmp_path):
    folder = tmp_path / 'site'
    (folder / 'css').mkdir(parents=True)
    (folder / 'index.html').write_text('<h1>hi</h1>')
    (folder / 'css' / 'main.css').write_text('body{}')
    sent = {}

    def fake_post(url, **kwargs):
        if url.endswith('/add'):
            sent['names'] = sorted(re.findall(rb'filename="([^"]+)"', b''.join(kwargs['data'])))
            sent['names'] = [name.decode() for name in sent['names']]
            lines = [{'Name': 'index.html', 'Hash': 'CID_1', 'Size': '11'},
                     {'Name': 'css/main.css', 'Hash': 'CID_2', 'Size': '6'},
                     {'Name': 'css', 'Hash': 'CID_3', 'Size': '60'},
                     {'Name': '', 'Hash': 'CID_DIR', 'Size': '200'}]
            return FakeResponse(text='\n'.join(json.dumps(line) for line in lines))
        if '/pin/add' in url:
            return FakeResponse({'Pins': ['CID_DIR']})
        raise AssertionError(url)

    monkeypatch.setattr(pintheonMachine.requests, 'post', fake_post)
    result = db.upload_folder_to_ipfs(str(folder))

    assert sent['names'] == ['css/main.css', 'index.html']
    assert result['directory_hash'] == 'CID_DIR'
    assert len(result['files']) == 3
    assert _records(db)['CID_DIR']['Type'] == 'directory'


def test_token_routes_reject_bad_amounts(machine, new_browser):
    browser, owner = new_browser(), Client()
    login(browser, machine, owner)
    for amount in ('abc', '1.5', '0', '-3'):
        form = owner.form(machine, name='opus', token_id='C...', amount=amount, to_address='G...')
        assert browser.post('/send_token', data=form).status_code == 400, amount


def test_setting_the_home_domain_builds_and_submits_a_transaction(machine):
    keypair = Keypair.random()
    submitted = []

    class FakeHorizon:
        def load_account(self, account_id):
            return Account(account_id, 1)

        def submit_transaction(self, transaction):
            submitted.append(transaction)
            return {'successful': True}

    machine.stellar_keypair = keypair
    machine.stellar_server = FakeHorizon()
    machine.NETWORK_PASSPHRASE = Network.TESTNET_NETWORK_PASSPHRASE
    machine.BASE_FEE = 100

    result = machine.stellar_set_home_domain('node.example.com')

    assert result == {'success': True, 'result': {'successful': True}}
    operation = submitted[0].transaction.operations[0]
    assert operation.home_domain == 'node.example.com'
    assert submitted[0].signatures


def test_dashboard_data_survives_ipfs_being_down(db, monkeypatch):
    db.theme, db.themes = 0, ['default', 'dark', 'light']
    db.stellar_logo_light = db.stellar_logo_dark = 'logo.png'
    db.homepage_types, db.bg_img = ['none', 'ipfs-hash', 'upload'], None
    db.opus_logo = db.boros_logo = None
    db.node_name, db.node_descriptor = 'node', 'desc'
    db.gateway_host, db.stellar_25519_keypair = None, None
    db.stellar_keypair = None
    db._update_customization()

    def refuse(url, **kwargs):
        raise requests.exceptions.ConnectionError('connection refused')

    monkeypatch.setattr(pintheonMachine.requests, 'post', refuse)
    data = RealMachine.get_dashboard_data(db)

    assert data['authorized'] is True
    assert data['peer_id'] is None
    assert data['repo']['usedPercentage'] == 0
    assert data['directory_list'] == []


def test_launch_token_must_match_the_node_network(machine):
    from stellar_sdk import Keypair
    from hvym_stellar import Stellar25519KeyPair, StellarSharedKeyTokenBuilder, TokenType

    issuer = Stellar25519KeyPair(Keypair.random())
    lock = Keypair.random()

    def token(network):
        return StellarSharedKeyTokenBuilder(
            issuer, Stellar25519KeyPair(lock).public_key(), token_type=TokenType.SECRET,
            caveats={'network': network}, secret=Keypair.random().secret).serialize()

    machine.use_testnet = False
    assert machine.launch_token_verifier(lock.secret, token('mainnet')).valid()
    assert not machine.launch_token_verifier(lock.secret, token('testnet')).valid()

    machine.use_testnet = True
    assert machine.launch_token_verifier(lock.secret, token('testnet')).valid()
    assert not machine.launch_token_verifier(lock.secret, token('mainnet')).valid()


def test_upload_keeps_only_the_last_part_of_the_file_name(app_module, machine, new_browser):
    import io
    from conftest import Client
    client, browser = new_browser(), Client()
    login(client, machine, browser)
    seen = {}

    def add(**kwargs):
        seen.update(kwargs)
        return {'ok': True}
    machine.add_file_to_ipfs = add
    try:
        response = client.post('/upload', data={
            **browser.form(machine), 'encrypted': 'false',
            'file': (io.BytesIO(b'data'), '../../etc/passwd'),
        }, content_type='multipart/form-data')
        bad = client.post('/upload', data={
            **browser.form(machine), 'encrypted': 'false',
            'file': (io.BytesIO(b'data'), 'dir/..'),
        }, content_type='multipart/form-data')
    finally:
        del machine.add_file_to_ipfs

    assert response.status_code == 200
    assert seen['file_name'] == 'passwd'
    assert bad.status_code == 400


def test_encrypted_archive_is_built_inside_its_temporary_directory(machine, monkeypatch, tmp_path):
    import io
    import pintheonMachine

    from werkzeug.datastructures import FileStorage

    monkeypatch.setattr(pintheonMachine, 'StellarSharedKey',
                        lambda keypair, pub: type('K', (), {'hash_of_shared_secret': lambda self: 'pw'})())
    machine.stellar_25519_keypair = object()
    work = tmp_path / 'work'
    work.mkdir()

    path = machine.stellar_shared_archive(FileStorage(io.BytesIO(b'secret'), filename='../escaped.txt'), 'RECEIVER', str(work))

    assert open(path, 'rb').read(6) == b"7z\xbc\xaf\x27\x1c"
    # only the archive is left, and nothing was written outside the directory
    assert [p.name for p in work.iterdir()] == ['escaped.txt.7z'] and [p.name for p in tmp_path.iterdir()] == ['work']
