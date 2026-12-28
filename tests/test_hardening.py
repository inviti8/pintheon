"""Fixes that came out of the security audit of the admin and key surfaces."""

import io
import zipfile

import pytest


@pytest.fixture
def node():
    import pintheon
    return pintheon


@pytest.fixture
def browser(node):
    return node.app.test_client()


@pytest.mark.parametrize('host, status', [
    ('localhost', 200), ('LOCALHOST:9999', 200), ('127.0.0.1:9999', 200), ('[::1]:9999', 200), ('local.pintheon.com', 200),
    ('node.example', 403), ('NODE.EXAMPLE', 403), ('10.0.0.5:9999', 403), ('localhost.evil.example', 403), ('evil.example:9999', 403),
])
def test_the_admin_page_answers_only_to_this_machines_names(browser, machine, host, status):
    machine.url_host = 'node.example'
    try:
        assert browser.get('/admin', headers={'Host': host}).status_code == status
    finally:
        machine.url_host = None


def test_a_node_with_no_public_name_still_refuses_other_names(browser, machine):
    assert machine.url_host is None
    assert browser.get('/admin', headers={'Host': 'rebound.example'}).status_code == 403
    assert browser.get('/admin', headers={'Host': 'localhost', 'X-Forwarded-Host': 'node.example'}).status_code == 403
    assert browser.post('/data/databases', json={}, headers={'Host': 'rebound.example'}).status_code == 403
    assert browser.get('/data/v1/key', headers={'Host': 'rebound.example'}).status_code == 403


def test_more_names_can_be_allowed(node, browser, monkeypatch):
    monkeypatch.setattr(node, 'ADMIN_HOSTS', node.ADMIN_HOSTS | {'box.lan'})
    assert browser.get('/admin', headers={'Host': 'Box.LAN:9999'}).status_code == 200


def test_loading_the_page_again_does_not_break_a_login_under_way(node, machine):
    owner_tab, stranger = node.app.test_client(), node.app.test_client()
    assert owner_tab.get('/admin').status_code == 200
    given, nonce = machine.session_pub, machine.session_nonce
    for _ in range(3):
        assert stranger.get('/admin').status_code == 200
    assert machine.session_pub == given and machine.session_nonce == nonce
    # A form left open too long is replaced, so a session offer does not live for ever.
    machine.session_started -= __import__('datetime').timedelta(minutes=31)
    stranger.get('/admin')
    assert machine.session_pub != given


def test_malformed_login_input_is_refused_not_crashed_on(browser, machine):
    browser.get('/admin')
    junk = {'token': 'not a token', 'client_pub': 'not a key', 'auth_token': chr(233) * 9, 'generator_pub': 'x', 'vault_key': 'x'}
    assert browser.post('/authorize', json=junk).status_code == 401
    assert browser.post('/authorize', json=dict(junk, token=['a'], client_pub={'b': 1})).status_code == 400
    assert browser.post('/authorized', json=junk).status_code in (401, 403)
    assert browser.post('/authorized', json=dict(junk, auth_token=5)).status_code == 400
    assert machine.token_not_expired('not a key', 'not a token') is False
    assert machine.verify_generator('x', 'not a token') is False


def site(files):
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    data.seek(0)
    return data


def test_a_site_archive_is_checked_whole_before_the_site_in_place_is_touched(node, tmp_path, monkeypatch):
    home = tmp_path / 'site'
    monkeypatch.setattr(node, 'CUSTOM_HOMEPAGE_PATH', str(home))
    assert node._extract_zip_to_homepage(site({'index.html': 'first'})) is True
    assert (home / 'index.html').read_text() == 'first'

    monkeypatch.setattr(node, 'SITE_MAX_BYTES', 1000)
    assert node._extract_zip_to_homepage(site({'index.html': 'x', 'big.bin': b'0' * 5000})) is False     # 5000 bytes that pack to almost nothing
    monkeypatch.setattr(node, 'SITE_MAX_BYTES', 10 ** 6)
    monkeypatch.setattr(node, 'SITE_MAX_FILES', 3)
    assert node._extract_zip_to_homepage(site({str(n): 'x' for n in range(4)})) is False
    assert node._extract_zip_to_homepage(site({'index.html': 'x', '../outside.txt': 'x'})) is False
    assert node._extract_zip_to_homepage(io.BytesIO(b'not a zip')) is False
    monkeypatch.setattr(node, 'SITE_MAX_FILES', 100000)
    monkeypatch.setattr(node, '_disk_free', lambda path: node.SITE_SPARE_BYTES + 3)
    assert node._extract_zip_to_homepage(site({'index.html': 'four'})) is False      # would leave too little room
    assert node.config.SITE_MAX_MB == 4096 and node.config.SITE_MAX_FILES == 100000
    assert (home / 'index.html').read_text() == 'first' and not (tmp_path / 'outside.txt').exists()


def test_requests_have_a_size_limit(node):
    assert node.app.config['MAX_CONTENT_LENGTH'] == 1025 * 1024 * 1024


class Chunked:
    """An upload that may only be read a piece at a time."""

    def __init__(self, size):
        self.left, self.largest = size, 0

    def read(self, size=None):
        assert size is not None and size > 0, 'the whole file was asked for at once'
        self.largest = max(self.largest, size)
        piece = b'x' * min(size, self.left)
        self.left -= len(piece)
        return piece


def parse(headers, body):
    from werkzeug.formparser import parse_form_data
    data = b''.join(body)
    environ = {'REQUEST_METHOD': 'POST', 'CONTENT_TYPE': headers['Content-Type'], 'CONTENT_LENGTH': str(len(data)), 'wsgi.input': io.BytesIO(data)}
    return parse_form_data(environ)[2]


def test_an_upload_is_passed_to_ipfs_a_piece_at_a_time(machine, tmp_path):
    import types
    from pathlib import Path
    (tmp_path / 'on disk.bin').write_bytes(b'd' * 3000)
    upload = Chunked(5 * 1024 * 1024 + 7)
    headers, body = machine._multipart([('big "one".bin', upload), ('sub/on disk.bin', Path(tmp_path / 'on disk.bin')), ('note.txt', b'hello')])
    assert isinstance(body, types.GeneratorType)
    files = parse(headers, body).getlist('file')
    assert [f.filename for f in files] == ['big "one".bin', 'sub/on disk.bin', 'note.txt']
    assert [len(f.read()) for f in files] == [5 * 1024 * 1024 + 7, 3000, 5]
    assert upload.largest == 1024 * 1024 and upload.left == 0


def test_the_upload_route_hands_ipfs_a_stream(node, machine, monkeypatch):
    import pintheonMachine
    sent = {}

    class Answer:
        status_code = 200
        def json(self):
            return {'Name': 'a.bin', 'Hash': 'CID_STREAM', 'Size': '9'}

    def post(url, **kwargs):
        if url.endswith('/add'):
            assert 'files' not in kwargs                      # requests would build the whole body in memory
            sent['files'] = [(f.filename, f.read()) for f in parse(kwargs['headers'], kwargs['data']).getlist('file')]
        return Answer()

    monkeypatch.setattr(pintheonMachine.requests, 'post', post)
    monkeypatch.setattr(machine, 'FAKE_IPFS', False, raising=False)
    monkeypatch.setattr(machine, 'ipfs_endpoint', 'http://kubo.invalid/api/v0', raising=False)
    monkeypatch.setattr(machine, 'pin_cid_to_ipfs', lambda cid: None, raising=False)     # stop before the node's records
    with node.app.test_request_context('/upload', method='POST', data={'file': (io.BytesIO(b'streamed!'), '../a.bin')}):
        node._handle_upload([], node.request)
    assert sent['files'] == [('a.bin', b'streamed!')]


def test_the_development_server_stays_on_this_machine_by_default(node, monkeypatch):
    import importlib
    monkeypatch.delenv('PINTHEON_HOST', raising=False)
    monkeypatch.setattr(importlib.import_module('dotenv'), 'load_dotenv', lambda *a, **k: False)
    source = open(node.config.__file__, encoding='utf-8').read()
    assert "os.getenv('PINTHEON_HOST', '127.0.0.1')" in source and '0.0.0.0' not in source
