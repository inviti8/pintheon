"""Visitors of a linked page: they get what the owner opened and nothing else."""

import json

import pytest

from conftest import Client, login

CID = 'QmQmcxKsuTaSsdNn5eH86vWp8ajat3my5EdYwsemB1ii8f'
OTHER = 'QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG'


@pytest.fixture
def node(app_module, machine, tmp_path, monkeypatch):
    from nodedata import DataStore
    from nodedata.registry import Registry
    monkeypatch.setattr(app_module, 'DATA', DataStore(str(tmp_path / 'databases')))
    monkeypatch.setattr(app_module, 'REGISTRY', Registry(str(tmp_path / 'databases' / 'registry.sqlite')))
    monkeypatch.setattr(app_module, '_pass_adds', {})
    pages = {CID: b'<html><head></head><body>shop</body></html>', OTHER: b'<p>other</p>'}
    machine.is_html_file = lambda cid: cid in pages
    machine.read_file = lambda cid, limit=None: pages.get(cid)
    machine.get_files = lambda: [{'CID': CID, 'Name': 'shop.html'}]
    machine.homepage_type = 0
    machine.homepage_hash = 'none'
    app_module.pages = pages
    yield app_module
    del machine.is_html_file, machine.read_file, machine.get_files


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
def shop(owner):
    """A database linked to a page: Products are shown (not their cost),
    Orders can be added (not read), Staff is closed."""
    db = owner('create', name='Shop')['id']
    ids = {}
    for sheet, columns in (('Products', ['Name', 'Price', 'Cost']), ('Orders', ['Buyer', 'Item', 'Handled']), ('Staff', ['Person'])):
        sheet_id = owner('add_sheet', db=db, name=sheet)['sheet']
        for column in columns:
            described = owner('add_column', db=db, sheet=sheet_id, name=column, type='number' if column in ('Price', 'Cost') else 'text')
        found = [s for s in described['sheets'] if s['id'] == sheet_id][0]
        ids[sheet] = (sheet_id, {c['name']: c['id'] for c in found['columns']})
    products, p = ids['Products']
    owner('apply', db=db, sheet=products, adds=[{str(p['Name']): 'Print', str(p['Price']): 45, str(p['Cost']): 7},
                                                {str(p['Name']): 'Frame', str(p['Price']): 30, str(p['Cost']): 21}])
    owner('apply', db=db, sheet=ids['Staff'][0], adds=[{str(ids['Staff'][1]['Person']): 'Secret Sam'}])
    owner('link', db=db, page=CID)
    owner('set_policy', page=CID, sheet=products, see=True, see_columns=[p['Name'], p['Price']])
    orders, o = ids['Orders']
    owner('set_policy', page=CID, sheet=orders, add=True, add_columns=[o['Buyer'], o['Item']])
    return {'db': db, 'ids': ids}


@pytest.fixture
def visitor(new_browser):
    browser = new_browser()

    def call(action, status=200, headers=None, **body):
        response = browser.post('/data/pub/' + action, json=body, headers=headers or {'Sec-Fetch-Site': 'same-origin'})
        assert response.status_code == status, (action, response.status_code, response.get_data(as_text=True))
        return response.get_json()
    return call


def enter(visitor, path='/ipfs/' + CID):
    return visitor('pass', page=path)


def test_nothing_is_open_until_the_owner_opens_it(owner, visitor):
    db = owner('create', name='Shop')
    visitor('pass', 404, page='/ipfs/' + CID)
    visitor('pass', 404, page='/')
    owner('link', db=db['id'], page=CID)
    entered = enter(visitor)
    assert entered['sheets'] == []
    visitor('rows', 403, **{'pass': entered['pass'], 'sheet': 'Sheet 1'})
    visitor('add', 403, **{'pass': entered['pass'], 'sheet': 'Sheet 1', 'values': {'x': 1}})


def test_a_visitor_sees_only_the_opened_columns(shop, visitor):
    entered = enter(visitor)
    assert entered['sheets'] == [
        {'name': 'Products', 'see': ['Name', 'Price'], 'add': None},
        {'name': 'Orders', 'see': None, 'add': [{'name': 'Buyer', 'type': 'text', 'options': []}, {'name': 'Item', 'type': 'text', 'options': []}]},
    ]
    token = entered['pass']
    page = visitor('rows', **{'pass': token, 'sheet': 'products', 'sort': 'Price'})
    assert [r['values'] for r in page['rows']] == [{'Name': 'Frame', 'Price': 30}, {'Name': 'Print', 'Price': 45}]
    assert set(page['rows'][0]) == {'id', 'added', 'values'}
    text = json.dumps(page)
    assert 'Cost' not in text and 'created_by' not in text

    # The hidden column cannot be sorted, filtered or searched on, so it cannot be guessed at either.
    visitor('rows', 400, **{'pass': token, 'sheet': 'Products', 'sort': 'Cost'})
    visitor('rows', 400, **{'pass': token, 'sheet': 'Products', 'filters': [{'column': 'Cost', 'op': 'gt', 'value': 10}]})
    assert visitor('rows', **{'pass': token, 'sheet': 'Products', 'search': '21'})['total'] == 0
    assert visitor('rows', **{'pass': token, 'sheet': 'Products', 'search': 'fra'})['total'] == 1
    assert visitor('rows', **{'pass': token, 'sheet': 'Products', 'filters': [{'column': 'Price', 'op': 'gt', 'value': 40}]})['total'] == 1
    assert visitor('rows', **{'pass': token, 'sheet': 'Products', 'limit': 100000})['limit'] == 100

    # Closed sheets, add-only sheets and sheets that do not exist all answer alike.
    for sheet in ('Staff', 'Orders', 'Sheet 1', 'Nope', None, {'a': 1}):
        assert visitor('rows', 403, **{'pass': token, 'sheet': sheet})['error'] == 'That is not open to visitors of this page.'


def test_a_visitor_adds_only_to_the_opened_columns_and_cannot_read_back(shop, visitor, owner):
    token = enter(visitor)['pass']
    assert visitor('add', **{'pass': token, 'sheet': 'Orders', 'values': {'Buyer': 'Ada', 'item': 'Print'}}) == {'added': True}
    visitor('add', 400, **{'pass': token, 'sheet': 'Orders', 'values': {'Buyer': 'Ada', 'Handled': 'yes'}})
    visitor('add', 400, **{'pass': token, 'sheet': 'Orders', 'values': {'Buyer': 'x' * 3000}})
    visitor('add', 400, **{'pass': token, 'sheet': 'Orders', 'values': {}})
    visitor('add', 400, **{'pass': token, 'sheet': 'Orders', 'values': {'Buyer': '  '}})
    visitor('add', 400, **{'pass': token, 'sheet': 'Orders', 'values': [1]})
    visitor('add', 403, **{'pass': token, 'sheet': 'Products', 'values': {'Name': 'Free stuff', 'Price': 0}})
    visitor('add', 403, **{'pass': token, 'sheet': 'Staff', 'values': {'Person': 'Me'}})
    visitor('rows', 403, **{'pass': token, 'sheet': 'Orders'})

    orders = shop['ids']['Orders']
    rows = owner('rows', db=shop['db'], sheet=orders[0])['rows']
    assert len(rows) == 1 and rows[0]['created_by'] == 'visitor:' + CID
    assert rows[0]['values'][str(orders[1]['Handled'])] is None


def test_there_is_no_way_to_change_or_delete(node, shop, visitor):
    rules = [r for r in node.app.url_map.iter_rules() if r.rule.startswith('/data/pub/')]
    assert sorted(r.rule for r in rules) == ['/data/pub/add', '/data/pub/pass', '/data/pub/rows']
    assert all(r.methods - {'OPTIONS', 'HEAD'} == {'POST'} for r in rules)
    token = enter(visitor)['pass']
    # A pass opens nothing on the owner's or the keys' routes.
    stranger = node.app.test_client()
    assert stranger.post('/data/rows', json={'pass': token, 'db': shop['db'], 'sheet': 1}).status_code == 400
    assert stranger.get('/data/v1/databases', headers={'Authorization': 'Bearer ' + token}).status_code == 401
    assert stranger.post('/data/delete_rows', json={'pass': token, 'token': token, 'client_pub': 'x', 'db': shop['db']}).status_code in (401, 403)


def test_requests_from_other_websites_are_refused(shop, visitor, node):
    for headers in ({'Sec-Fetch-Site': 'cross-site'}, {'Sec-Fetch-Site': 'same-site'}, {'Sec-Fetch-Site': 'none'},
                    {'Origin': 'https://evil.example'}):
        visitor('pass', 403, headers=headers, page='/ipfs/' + CID)
    visitor('pass', headers={'Origin': 'http://localhost'}, page='/ipfs/' + CID)
    visitor('pass', headers={}, page='/ipfs/' + CID)          # not a browser: gets what any visitor gets
    browser = node.app.test_client()
    # A form or plain-text post, which another site could send without asking, is not accepted.
    for kind in ('text/plain', 'application/x-www-form-urlencoded'):
        assert browser.post('/data/pub/pass', data=json.dumps({'page': '/'}), content_type=kind).status_code == 415
    assert browser.get('/data/pub/rows').status_code == 405
    assert 'Access-Control-Allow-Origin' not in browser.post('/data/pub/pass', json={'page': '/ipfs/' + CID}, headers={'Origin': 'http://localhost'}).headers


def test_passes_are_checked(shop, visitor, node, owner, monkeypatch):
    token = enter(visitor)['pass']
    payload, signature = token.split('.')
    for bad in (None, '', 'x', payload + '.' + '0' * 64, payload[:-2] + 'AA.' + signature, token + 'x', 'a.b.c', 'x' * 5000):
        assert visitor('rows', 401, **{'pass': bad, 'sheet': 'Products'})['error']
    # One made for another page is good for that page only.
    owner('link', db=owner('create', name='Other')['id'], page=OTHER)
    other = enter(visitor, '/ipfs/' + OTHER)['pass']
    visitor('rows', 403, **{'pass': other, 'sheet': 'Products'})
    # It runs out.
    real = node.time.time
    with monkeypatch.context() as later:
        later.setattr(node.time, 'time', lambda: real() + node.PASS_SECONDS + 5)
        visitor('rows', 401, **{'pass': token, 'sheet': 'Products'})
    visitor('rows', **{'pass': token, 'sheet': 'Products'})
    # Unlinking the page, or pointing it elsewhere, ends it at once.
    owner('unlink', page=CID)
    visitor('rows', 401, **{'pass': token, 'sheet': 'Products'})


def test_absurd_input_is_refused_not_crashed_on(shop, visitor, node, owner):
    token = enter(visitor)['pass']
    payload, signature = token.split('.')
    assert shop['db'] not in __import__('base64').urlsafe_b64decode(payload).decode()      # the pass does not name the database
    for bad in ('a.' + chr(233), payload + '.' + chr(233) * 64, chr(8364) + '.' + signature):
        visitor('rows', 401, **{'pass': bad, 'sheet': 'Products'})
    visitor('rows', **{'pass': token, 'sheet': 'Products', 'offset': 10 ** 30})
    visitor('rows', 400, **{'pass': token, 'sheet': 'Products', 'offset': 'x'})
    visitor('rows', 400, **{'pass': token, 'sheet': 'Products', 'filters': [{'column': 'Price', 'op': 'gt', 'value': 10 ** 30}]})
    deep = '{"pass": "x", "sheet": ' + '[' * 5000 + ']' * 5000 + '}'
    response = node.app.test_client().post('/data/pub/rows', data=deep, content_type='application/json')
    assert response.status_code in (400, 401)
    assert owner('rows', 400, db=shop['db'], sheet=10 ** 30)['error'] or True
    assert owner('delete_rows', db=shop['db'], sheet=shop['ids']['Products'][0], ids=[10 ** 30], status=400)['error']


def test_closing_a_sheet_takes_effect_at_once(shop, visitor, owner):
    token = enter(visitor)['pass']
    visitor('rows', **{'pass': token, 'sheet': 'Products'})
    owner('set_policy', page=CID, sheet=shop['ids']['Products'][0], see=False, see_columns=[])
    visitor('rows', 403, **{'pass': token, 'sheet': 'Products'})
    owner('set_policy', page=CID, sheet=shop['ids']['Orders'][0], add=False, add_columns=[])
    visitor('add', 403, **{'pass': token, 'sheet': 'Orders', 'values': {'Buyer': 'Ada'}})


def test_adding_is_capped_per_pass_and_per_day(shop, visitor, node, owner, monkeypatch):
    monkeypatch.setattr(node, 'PASS_ADDS', 3)
    token = enter(visitor)['pass']
    for _ in range(3):
        visitor('add', **{'pass': token, 'sheet': 'Orders', 'values': {'Buyer': 'Ada'}})
    assert 'enough for now' in visitor('add', 429, **{'pass': token, 'sheet': 'Orders', 'values': {'Buyer': 'Ada'}})['error']
    monkeypatch.setattr(node, 'VISITOR_ROWS_PER_DAY', 4)
    fresh = enter(visitor)['pass']
    visitor('add', **{'pass': fresh, 'sheet': 'Orders', 'values': {'Buyer': 'Ben'}})
    assert 'today' in visitor('add', 429, **{'pass': fresh, 'sheet': 'Orders', 'values': {'Buyer': 'Ben'}})['error']
    assert owner('rows', db=shop['db'], sheet=shop['ids']['Orders'][0])['total'] == 4


def test_large_requests_are_refused(shop, visitor, node):
    token = enter(visitor)['pass']
    visitor('add', 413, **{'pass': token, 'sheet': 'Orders', 'values': {'Buyer': 'x' * 70000}})


def test_which_page_a_path_means(shop, visitor, owner, machine):
    owner('link', db=shop['db'], page='homepage')
    assert enter(visitor, '/')['sheets'] == []
    for path in ('', None, '/about.html', '/ipfs/', '/ipfs/../x', 5):
        visitor('pass', page=path)                                  # all mean the homepage
    assert len(enter(visitor, '/ipfs/' + CID + '/index.html')['sheets']) == 2
    visitor('pass', 404, page='/ipfs/' + OTHER)
    # A homepage that is a file on the node is the homepage at that file's address too.
    machine.homepage_type, machine.homepage_hash = 1, OTHER
    visitor('pass', page='/ipfs/' + OTHER)


def test_the_homepage_redirect_keeps_the_visitor_at_the_address_they_came_by(node, machine):
    machine.homepage_type, machine.homepage_hash = 1, CID
    machine.file_hash_exists = lambda cid, kind: True
    machine.port, machine.gateway_host, machine.url_host = 9999, '127.0.0.1:9998', '127.0.0.1:9999'
    browser = node.app.test_client()
    try:
        # Through a tunnel the node cannot know the public name; a relative address needs none.
        for host in ('node.example', '127.0.0.1:9998', 'localhost'):
            response = browser.get('/', headers={'Host': host})
            assert response.status_code == 302 and response.headers['Location'] == '/ipfs/' + CID, host
        # The admin address serves no files, so from there the gateway is named.
        response = browser.get('/', headers={'Host': '127.0.0.1:9999'})
        assert response.headers['Location'] == 'https://127.0.0.1:9998/ipfs/' + CID
    finally:
        del machine.file_hash_exists, machine.port, machine.gateway_host


def test_being_limited_is_reported_as_json(node):
    with node.app.test_request_context('/'):
        from werkzeug.exceptions import TooManyRequests
        response = node.app.handle_user_exception(TooManyRequests())
    assert response[1] == 429 and 'error' in response[0].get_json()


def test_the_client_script_is_served(node):
    response = node.app.test_client().get('/data/client.js')
    assert response.status_code == 200 and response.mimetype == 'text/javascript'
    assert b'window.Pintheon' in response.get_data()
    response.close()


def test_owner_sets_and_reads_what_visitors_may_do(shop, owner):
    view = owner('policies', page=CID)
    by_name = {s['name']: s for s in view['sheets']}
    assert by_name['Products']['policy']['see'] is True and by_name['Staff']['policy'] == {'see': False, 'add': False, 'see_columns': [], 'add_columns': []}
    owner('policies', 404, page='homepage')
    owner('set_policy', 404, page=CID, sheet=9999, see=True, see_columns=[1])
    owner('set_policy', 400, page=CID, sheet=by_name['Staff']['id'], see=True, see_columns='all')


def test_add_it_for_me_copies_an_ipfs_page_and_moves_the_link(shop, owner, node, machine, visitor):
    added = {}

    def add(file_name, file_type, file_data, return_file_info=False, **more):
        added.update(name=file_name, data=file_data)
        node.pages[OTHER] = file_data
        return {'Hash': OTHER, 'Name': file_name}
    machine.add_file_to_ipfs = add
    try:
        done = owner('add_script', page=CID)
    finally:
        del machine.add_file_to_ipfs
    assert done == {'changed': True, 'page': OTHER, 'new_address': OTHER}
    assert added['name'] == 'shop.html'
    assert added['data'] == b'<html><head><script src="/data/client.js"></script>\n</head><body>shop</body></html>'
    assert node.pages[CID] == b'<html><head></head><body>shop</body></html>'      # the original is untouched
    links = {l['page']: l['ready'] for l in owner('links')['links']}
    assert links == {OTHER: True}
    assert len(enter(visitor, '/ipfs/' + OTHER)['sheets']) == 2                     # what visitors may do came along
    assert owner('add_script', page=OTHER) == {'changed': False, 'page': OTHER}
    owner('add_script', 404, page=CID)


def test_add_it_for_me_edits_an_uploaded_site_in_place(shop, owner, node, machine, tmp_path, monkeypatch):
    site = tmp_path / 'site'
    site.mkdir()
    (site / 'index.html').write_bytes(b'<HTML><BODY>hi</BODY></HTML>')
    monkeypatch.setattr(node, 'CUSTOM_HOMEPAGE_PATH', str(site))
    machine.homepage_type = 2
    owner('link', db=shop['db'], page='homepage')
    assert owner('add_script', page='homepage') == {'changed': True, 'page': 'homepage'}
    assert (site / 'index.html').read_bytes() == b'<HTML><BODY>hi<script src="/data/client.js"></script>\n</BODY></HTML>'
    assert [p.name for p in site.iterdir()] == ['index.html']
    assert owner('add_script', page='homepage')['changed'] is False
