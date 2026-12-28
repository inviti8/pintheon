"""The owner's /data/ routes: who may call them, and that they do the work."""

import sqlite3

import pytest

from conftest import Client, login


@pytest.fixture
def data(app_module, tmp_path, monkeypatch):
    from nodedata import DataStore
    store = DataStore(str(tmp_path / 'databases'))
    monkeypatch.setattr(app_module, 'DATA', store)
    return store


@pytest.fixture
def owner(machine, new_browser, data):
    browser, client = new_browser(), Client()
    login(browser, machine, client)

    def call(action, status=200, **fields):
        response = browser.post('/data/' + action, json=dict(client.form(machine), **fields))
        assert response.status_code == status, response.get_data(as_text=True)
        return response.get_json()
    call.browser, call.client = browser, client
    return call


def test_every_data_route_needs_the_owners_session(app_module, machine, new_browser, data, owner):
    routes = [rule.rule for rule in app_module.app.url_map.iter_rules() if rule.rule.startswith('/data/') and not rule.rule.startswith(('/data/v1', '/data/pub/', '/data/client.js'))]
    assert len(routes) >= 26
    database = owner('create', name='Private')['id']
    intruder, stranger = Client(), new_browser()
    for route in routes:
        assert stranger.get(route).status_code == 405, route
        assert stranger.post(route, json={'db': database}).status_code == 400, route
        assert stranger.post(route, json=dict(intruder.form(machine), db=database)).status_code == 401, route
        assert stranger.post(route, json={'token': 'junk', 'client_pub': 'junk', 'db': database}).status_code == 401, route
    assert [d['id'] for d in owner('databases')['databases']] == [database]


def test_data_routes_close_when_the_session_ends(machine, owner):
    owner('create', name='Shop')
    form = owner.client.form(machine)
    assert owner.browser.post('/deauthorize', json=form).status_code == 200
    assert owner.browser.post('/data/databases', json=form).status_code in (401, 403)


def test_a_sheet_can_be_built_filled_and_read(owner):
    shop = owner('create', name='Shop')
    db, sheet = shop['id'], shop['sheets'][0]['id']
    described = owner('add_column', db=db, sheet=sheet, name='Item')
    described = owner('add_column', db=db, sheet=sheet, name='Amount', type='number')
    item, amount = [str(c['id']) for c in described['sheets'][0]['columns']]

    done = owner('apply', db=db, sheet=sheet, adds=[{item: 'Print', amount: '30'}, {item: 'Frame', amount: 12}])
    first = done['added'][0]['id']
    owner('apply', db=db, sheet=sheet, updates=[{'id': first, 'values': {amount: 35}}])

    page = owner('rows', db=db, sheet=sheet, sort=int(amount), descending=True)
    assert [r['values'][item] for r in page['rows']] == ['Print', 'Frame']
    assert page['totals'][amount]['sum'] == 47
    assert owner('rows', db=db, sheet=sheet, search='fra')['total'] == 1

    assert 'needs a number' in owner('apply', 400, db=db, sheet=sheet, adds=[{amount: 'many'}])['error']
    assert owner('rows', db=db, sheet=sheet)['total'] == 2
    assert owner('delete_rows', db=db, sheet=sheet, ids=[first])['deleted'] == 1

    owner('update_column', db=db, sheet=sheet, column=int(item), name='Product')
    second = owner('add_sheet', db=db, name='Customers')
    assert [s['name'] for s in second['sheets']] == ['Sheet 1', 'Customers']
    owner('rename_sheet', db=db, sheet=second['sheet'], name='People')
    after = owner('delete_sheet', db=db, sheet=sheet)
    assert [s['name'] for s in after['sheets']] == ['People']
    assert owner('rename', db=db, name='Store')['name'] == 'Store'


def test_csv_in_and_out(owner):
    shop = owner('create', name='Shop')
    db, sheet = shop['id'], shop['sheets'][0]['id']
    assert owner('import_csv', db=db, sheet=sheet, csv='Item,Amount\nPrint,30\n') == {'added': 1, 'new_columns': ['Item', 'Amount']}
    out = owner('export_csv', db=db, sheet=sheet)
    assert out['name'] == 'Sheet 1' and out['csv'].splitlines() == ['Item,Amount', 'Print,30']
    assert owner('import_csv', 400, db=db, sheet=sheet, csv=5)['error']


def test_download_is_a_working_database_file(owner, machine, tmp_path):
    shop = owner('create', name='Shop')
    response = owner.browser.post('/data/download', json=dict(owner.client.form(machine), db=shop['id']))
    assert response.status_code == 200
    assert response.headers['Cache-Control'] == 'no-store'
    target = tmp_path / 'download.sqlite'
    target.write_bytes(response.get_data())
    response.close()
    copy = sqlite3.connect(str(target))
    try:
        assert copy.execute("SELECT value FROM _meta WHERE key = 'name'").fetchone()[0] == 'Shop'
    finally:
        copy.close()


def test_errors_are_readable_and_unknown_things_are_not_found(owner):
    assert owner('describe', 404, db='0123456789abcdef')['error'] == 'No such database.'
    assert owner('describe', 404, db='../../etc/passwd')['error'] == 'No such database.'
    assert owner('describe', 404)['error'] == 'No such database.'
    shop = owner('create', name='Shop')
    assert owner('rows', 404, db=shop['id'], sheet=99)['error'] == 'No such sheet.'
    assert owner('rows', 404, db=shop['id'], sheet={'x': 1})['error'] == 'No such sheet.'
    assert owner('create', 400, name='')['error']
    assert owner('delete', db=shop['id'])['databases'] == []


def test_oversized_requests_are_refused(owner, machine, app_module, monkeypatch):
    monkeypatch.setattr(app_module, 'DATA_REQUEST_LIMIT', 200)
    response = owner.browser.post('/data/create', json=dict(owner.client.form(machine), name='x' * 400))
    assert response.status_code == 413
