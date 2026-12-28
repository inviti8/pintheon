"""Keys for apps and agents: what each lets through, on the app routes and on
the /data/v1 API."""

import io
import json

import pytest

from conftest import Client, login

HTML = 'QmQmcxKsuTaSsdNn5eH86vWp8ajat3my5EdYwsemB1ii8f'
OTHER = 'QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG'


@pytest.fixture
def node(app_module, machine, tmp_path, monkeypatch):
    from nodedata import DataStore
    from nodedata.registry import Registry
    monkeypatch.setattr(app_module, 'DATA', DataStore(str(tmp_path / 'databases')))
    monkeypatch.setattr(app_module, 'REGISTRY', Registry(str(tmp_path / 'databases' / 'registry.sqlite')))
    pages = {}
    machine.is_html_file = lambda cid: cid in pages
    machine.read_file = lambda cid, limit=None: pages.get(cid)
    machine.homepage_type = 0
    app_module.pages = pages
    yield app_module
    del machine.is_html_file, machine.read_file


@pytest.fixture
def owner(machine, new_browser, node):
    browser, client = new_browser(), Client()
    login(browser, machine, client)

    def call(action, status=200, **fields):
        response = browser.post('/data/' + action, json=dict(client.form(machine), **fields))
        assert response.status_code == status, response.get_data(as_text=True)
        return response.get_json()
    return call


@pytest.fixture
def api(new_browser):
    def make(secret):
        browser = new_browser()

        def call(method, path, status=200, **kwargs):
            headers = {'Authorization': 'Bearer ' + secret} if secret else {}
            response = browser.open('/data/v1' + path, method=method, headers=headers, **kwargs)
            assert response.status_code == status, (path, response.status_code, response.get_data(as_text=True))
            return response.get_json()
        return call
    return make


def new_key(owner, name='Agent', **permissions):
    return owner('create_key', name=name, permissions=permissions)['secret']


def test_owner_creates_lists_and_removes_keys(owner, node):
    made = owner('create_key', name='Glasswing', permissions={'files': 'write'}, expires_hours=24)
    assert made['secret'].startswith('pk_') and made['key']['expires']
    listed = owner('keys')['keys']
    assert [k['name'] for k in listed] == ['Glasswing'] and 'secret' not in listed[0] and 'hash' not in listed[0]
    assert made['secret'] not in json.dumps(listed)
    assert owner('create_key', 400, name='', permissions={})['error']
    assert owner('create_key', 400, name='x', permissions={'files': 'everything'})['error']
    assert owner('remove_key', id=made['key']['id'])['keys'] == []
    assert node.REGISTRY.check(made['secret']) is None


def test_app_routes_take_the_key_and_respect_its_limits(owner, machine, new_browser):
    reader = new_key(owner, 'Reader', files='read')
    writer = new_key(owner, 'Writer', files='write')
    nothing = new_key(owner, 'Data only', databases='structure')
    machine.list_mfs_directories = lambda path='/': [{'Name': 'photos', 'Path': '/photos'}]
    machine.create_mfs_directory = lambda name: True
    machine.get_pinned_files_data = lambda: {'files': []}
    app = new_browser()
    try:
        # no key, a wrong key, a key without file rights
        assert app.post('/api_list_directories').status_code == 401
        assert app.post('/api_list_directories', data={'access_token': 'pk_' + 'A' * 43}).status_code == 401
        assert app.post('/api_list_directories', data={'access_token': nothing}).status_code == 403
        assert app.get('/api/pinned_files').status_code == 401
        assert app.get('/api/pinned_files', headers={'Authorization': 'Bearer ' + nothing}).status_code == 403

        # reading: form field, header, and the old query form
        assert app.post('/api_list_directories', data={'access_token': reader}).get_json() == {'directories': [{'Name': 'photos', 'Path': '/photos'}]}
        assert app.post('/api_list_directories', headers={'Authorization': 'Bearer ' + reader}).status_code == 200
        assert app.get('/api/pinned_files', headers={'Authorization': 'Bearer ' + reader}).status_code == 200
        assert app.get('/api/pinned_files?token=' + reader).status_code == 200

        machine.get_files = lambda: [{'Name': 'a.html', 'Type': 'text/html', 'Size': 5, 'CID': HTML, 'Directory': None, 'Encrypted': 'false', 'ContractID': 'C'}]
        listed = app.get('/data/v1/files', headers={'Authorization': 'Bearer ' + reader})
        del machine.get_files
        assert listed.get_json() == {'files': [{'name': 'a.html', 'type': 'text/html', 'size': 5, 'cid': HTML, 'directory': '/', 'encrypted': False}]}
        assert app.get('/data/v1/files', headers={'Authorization': 'Bearer ' + nothing}).status_code == 403

        # writing needs more than reading
        assert app.post('/api_create_directory', data={'access_token': reader, 'name': 'x'}).status_code == 403
        assert app.post('/api_create_directory', data={'access_token': writer, 'name': 'x'}).status_code == 200
        publisher = new_key(owner, name='Publisher', files='write', homepage=True)
        for route in ('/api_upload', '/api/upload_folder', '/api_upload_homepage'):
            assert app.post(route, data={'access_token': reader}).status_code == 403, route
            assert app.post(route).status_code == 401, route
            assert app.post(route, data={'access_token': publisher}).status_code == 400, route   # allowed in, but no file was sent
        # Adding files is not enough to replace what every visitor runs.
        assert app.post('/api_upload', data={'access_token': writer}).status_code == 400
        assert app.post('/api_upload_homepage', data={'access_token': writer}).status_code == 403
        assert app.post('/api_publish_directory', data={'access_token': reader, 'directory': '/x'}).status_code == 403
    finally:
        del machine.list_mfs_directories, machine.create_mfs_directory, machine.get_pinned_files_data


def test_keys_work_when_nobody_is_logged_in(owner, machine, new_browser, api):
    secret = new_key(owner, databases='read')
    machine.session_active = False
    machine.logged_in = False
    assert api(secret)('GET', '/key')['name'] == 'Agent'


def test_the_data_api_needs_a_key(node, api, owner):
    for method, path in (('GET', '/key'), ('GET', '/databases'), ('POST', '/databases'), ('GET', '/links')):
        api(None)(method, path, 401)
        api('pk_' + 'B' * 43)(method, path, 401)
    # A session does not open it either.
    assert node.app.test_client().get('/data/v1/databases').status_code == 401


def test_an_agent_builds_and_fills_a_database(owner, api):
    agent = api(new_key(owner, create_databases=True))
    shop = agent('POST', '/databases', json={'name': 'Shop'})
    db = shop['id']
    assert agent('GET', '/key')['permissions']['only'] == {db: 'structure'}

    sheet = agent('POST', f'/databases/{db}/sheets', json={'name': 'Orders', 'columns': [
        {'name': 'Item'}, {'name': 'Amount', 'type': 'number'}, {'name': 'Status', 'type': 'choice', 'options': ['New', 'Sent']}]})
    assert [c['name'] for c in sheet['columns']] == ['Item', 'Amount', 'Status']

    added = agent('POST', f'/databases/{db}/sheets/Orders/rows', json={'rows': [
        {'Item': 'Print', 'Amount': 30, 'Status': 'new'}, {'item': 'Frame', 'amount': '12'}]})['rows']
    assert added[0]['values'] == {'Item': 'Print', 'Amount': 30, 'Status': 'New'}
    assert added[0]['created_by'] == 'key:Agent'

    assert 'no column called "Price"' in agent('POST', f'/databases/{db}/sheets/Orders/rows', 400, json={'rows': [{'Price': 1}]})['error']
    assert 'needs a number' in agent('POST', f'/databases/{db}/sheets/Orders/rows', 400, json={'rows': [{'Amount': 'lots'}]})['error']

    changed = agent('PATCH', f'/databases/{db}/sheets/Orders/rows/{added[1]["id"]}', json={'values': {'Status': 'Sent'}})
    assert changed['values']['Status'] == 'Sent'

    page = agent('GET', f'/databases/{db}/sheets/{sheet["id"]}/rows?sort=Amount&descending=1&limit=1')
    assert page['total'] == 2 and [r['values']['Item'] for r in page['rows']] == ['Print']
    filters = json.dumps([{'column': 'Status', 'op': 'eq', 'value': 'Sent'}])
    assert agent('GET', f'/databases/{db}/sheets/Orders/rows', query_string={'filters': filters})['total'] == 1
    assert agent('GET', f'/databases/{db}/sheets/Orders/rows', query_string={'search': 'fra'})['total'] == 1
    agent('GET', f'/databases/{db}/sheets/Orders/rows', 400, query_string={'filters': '{bad'})
    agent('GET', f'/databases/{db}/sheets/Orders/rows', 400, query_string={'sort': 'Nope'})

    agent('PATCH', f'/databases/{db}/sheets/Orders/columns/Amount', json={'name': 'Price'})
    agent('POST', f'/databases/{db}/sheets/Orders/columns', json={'name': 'Paid', 'type': 'boolean'})
    after = agent('DELETE', f'/databases/{db}/sheets/Orders/columns/Status')
    assert [c['name'] for c in after['columns']] == ['Item', 'Price', 'Paid']
    assert agent('PATCH', f'/databases/{db}/sheets/Orders', json={'name': 'Sales'})['name'] == 'Sales'
    agent('DELETE', f'/databases/{db}/sheets/Sales/rows/{added[0]["id"]}')
    agent('DELETE', f'/databases/{db}/sheets/Sales/rows/{added[0]["id"]}', 404)
    assert [s['name'] for s in agent('DELETE', f'/databases/{db}/sheets/Sheet 1')['sheets']] == ['Sales']

    # The owner sees the same database, and who added the row.
    assert owner('rows', db=db, sheet=sheet['id'])['rows'][0]['created_by'] == 'key:Agent'


def test_a_key_reaches_only_what_it_was_given(owner, api):
    mine = owner('create', name='Mine')
    theirs = owner('create', name='Theirs')
    reader = api(new_key(owner, 'Reader', only={mine['id']: 'read'}))
    writer = api(new_key(owner, 'Writer', only={mine['id']: 'write'}))
    sheet = mine['sheets'][0]['id']
    owner('add_column', db=mine['id'], sheet=sheet, name='Item')

    assert [d['id'] for d in reader('GET', '/databases')['databases']] == [mine['id']]
    reader('GET', f'/databases/{mine["id"]}')
    # The other database is not there as far as this key can tell.
    for call in (reader, writer):
        assert call('GET', f'/databases/{theirs["id"]}', 404)['error'] == 'No such database.'
        call('GET', f'/databases/{theirs["id"]}/sheets/1/rows', 404)
        call('POST', f'/databases/{theirs["id"]}/sheets/1/rows', 404, json={'rows': [{}]})
    reader('GET', '/databases/0123456789abcdef', 404)
    reader('GET', '/databases/..%2F..%2Fx', 404)

    reader('POST', '/databases', 403, json={'name': 'New'})
    reader('POST', f'/databases/{mine["id"]}/sheets/{sheet}/rows', 403, json={'rows': [{'Item': 'x'}]})
    row = writer('POST', f'/databases/{mine["id"]}/sheets/{sheet}/rows', json={'rows': [{'Item': 'x'}]})['rows'][0]
    reader('PATCH', f'/databases/{mine["id"]}/sheets/{sheet}/rows/{row["id"]}', 403, json={'values': {'Item': 'y'}})
    reader('DELETE', f'/databases/{mine["id"]}/sheets/{sheet}/rows/{row["id"]}', 403)
    for call in (reader, writer):
        call('POST', f'/databases/{mine["id"]}/sheets', 403, json={'name': 'More'})
        call('POST', f'/databases/{mine["id"]}/sheets/{sheet}/columns', 403, json={'name': 'More'})
        call('DELETE', f'/databases/{mine["id"]}/sheets/{sheet}/columns/Item', 403)
        call('PUT', '/links', 403, json={'page': 'homepage', 'database': mine['id']})
    assert owner('rows', db=mine['id'], sheet=sheet)['total'] == 1


def test_no_key_can_delete_a_database_or_manage_keys(owner, api, node):
    agent = api(new_key(owner, databases='structure', create_databases=True, files='write'))
    db = agent('POST', '/databases', json={'name': 'Shop'})['id']
    agent('DELETE', f'/databases/{db}', 405)
    for action in ('delete', 'keys', 'create_key', 'remove_key', 'databases'):
        response = node.app.test_client().post('/data/' + action, json={'db': db}, headers={'Authorization': 'Bearer x'})
        assert response.status_code == 400, action


def test_linking_a_page(owner, api, node, machine, tmp_path, monkeypatch):
    shop = owner('create', name='Shop')
    node.pages[HTML] = b'<html><head><script src="/data/client.js"></script></head></html>'
    node.pages[OTHER] = b'<html><body>no script here</body></html>'

    assert owner('link', 400, db=shop['id'], page='QmNotAFileOnThisNode')['error']
    assert owner('link', 400, db=shop['id'], page='../etc/passwd')['error']
    assert owner('link', 404, db='0123456789abcdef', page='homepage')['error']
    owner('link', db=shop['id'], page=HTML)
    owner('link', db=shop['id'], page=OTHER)
    links = {l['page']: l for l in owner('link', db=shop['id'], page='homepage')['links']}
    assert links[HTML]['ready'] is True and links[OTHER]['ready'] is False
    assert links['homepage']['ready'] is None and links['homepage']['database_name'] == 'Shop'

    # An uploaded site is read from disk.
    site = tmp_path / 'site'
    site.mkdir()
    (site / 'index.html').write_text('<SCRIPT defer SRC=/data/client.js></SCRIPT>')
    monkeypatch.setattr(node, 'CUSTOM_HOMEPAGE_PATH', str(site))
    machine.homepage_type = 2
    assert {l['page']: l['ready'] for l in owner('links')['links']}['homepage'] is True

    agent = api(new_key(owner, only={shop['id']: 'structure'}))
    assert len(agent('GET', '/links')['links']) == 3
    agent('DELETE', '/links', json={'page': OTHER})
    agent('DELETE', '/links', 404, json={'page': OTHER})
    other = owner('create', name='Other')
    agent('PUT', '/links', 404, json={'page': HTML, 'database': other['id']})
    owner('link', db=other['id'], page=OTHER)
    # A page linked to a database the key has no say over cannot be taken away from it.
    agent('PUT', '/links', 403, json={'page': OTHER, 'database': shop['id']})
    assert len(agent('GET', '/links')['links']) == 2

    owner('unlink', page=HTML)
    owner('delete', db=shop['id'])
    assert [l['page'] for l in owner('links')['links']] == [OTHER]


def test_oversized_and_malformed_requests(owner, api, node, monkeypatch):
    agent = api(new_key(owner, create_databases=True))
    agent('POST', '/databases', 400, data='[1, 2]', content_type='application/json')
    agent('POST', '/databases', 400, data='not json', content_type='application/json')
    monkeypatch.setattr(node, 'DATA_REQUEST_LIMIT', 100)
    agent('POST', '/databases', 413, json={'name': 'x' * 300})
