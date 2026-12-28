"""Session hardening tests for the admin surface.

These run the real Flask routes and the real PintheonMachine session/crypto
methods. Only the parts that need a network (Stellar, IPFS, the registry) or
the database are stubbed, so nothing here touches a chain or a daemon.

    pytest tests/test_session_auth.py
"""

from datetime import datetime, timedelta

from conftest import Client, login

def test_owner_can_log_in_and_use_the_dashboard(machine, new_browser):
    browser, owner = new_browser(), Client()
    response, _ = login(browser, machine, owner)
    assert response.status_code == 200
    assert machine.session_active and machine.logged_in

    assert browser.post('/dashboard_data', data=owner.form(machine)).status_code == 200


def test_login_needs_the_keystore(machine, new_browser):
    response, _ = login(new_browser(), machine, Client(), keystore=Client())
    assert response.status_code == 401
    assert not machine.session_active


def test_other_client_cannot_ride_an_active_session(machine, new_browser):
    browser, owner = new_browser(), Client()
    login(browser, machine, owner)

    # Everything this client needs is printed in the /admin page, and its
    # token carries a valid signature for the key it presents.
    intruder = Client()
    assert machine.verify_session_token(intruder.pub, intruder.session_token(machine))

    other_browser = new_browser()
    for route in ('/dashboard_data', '/api/heartbeat', '/remove_bg_img'):
        assert other_browser.post(route, data=intruder.form(machine)).status_code == 401, route
    payload = intruder.form(machine, name='xlm', token_id='C...', amount='1', to_address='G...')
    assert other_browser.post('/send_token', data=payload).status_code == 401
    assert other_browser.post('/deauthorize', json=intruder.form(machine)).status_code == 401

    # ...and the owner is unaffected.
    assert machine.session_active
    assert browser.post('/dashboard_data', data=owner.form(machine)).status_code == 200


def test_heartbeat_requires_the_session_client(machine, new_browser):
    browser, owner = new_browser(), Client()
    login(browser, machine, owner)

    anonymous = new_browser()
    assert anonymous.get('/api/heartbeat').status_code == 405
    assert anonymous.post('/api/heartbeat').status_code == 400

    response = browser.post('/api/heartbeat', data=owner.form(machine))
    assert response.status_code == 200
    assert response.get_json()['nonce'] == machine.auth_nonce


def test_session_expires_on_the_server(machine, new_browser):
    browser, owner = new_browser(), Client()
    login(browser, machine, owner)
    form = owner.form(machine)

    machine.session_ends = datetime.now() - timedelta(seconds=1)

    assert browser.post('/dashboard_data', data=form).status_code == 401
    assert not machine.session_active and not machine.logged_in
    assert machine.auth_nonce is None

    # The next visit gets a fresh session and the login page.
    page = browser.get('/admin').get_data(as_text=True)
    assert 'page="authorize.html"' in page
    assert machine.session_ends > datetime.now()


def test_expired_session_cannot_be_restored(machine, new_browser):
    browser, owner = new_browser(), Client()
    response, _ = login(browser, machine, owner)
    nonce = response.get_json()['nonce']
    body = {'token': owner.session_token(machine), 'client_pub': owner.pub,
            'auth_token': owner.restore_token(machine, nonce)}
    assert browser.post('/authorized', json=body).status_code == 200

    machine.session_ends = datetime.now() - timedelta(seconds=1)
    assert browser.post('/authorized', json=body).status_code == 403
    assert not machine.session_active


def test_restore_is_bound_to_the_session_client(machine, new_browser):
    browser, owner = new_browser(), Client()
    response, _ = login(browser, machine, owner)
    nonce = response.get_json()['nonce']

    intruder = Client()
    body = {'token': intruder.session_token(machine), 'client_pub': intruder.pub,
            'auth_token': intruder.restore_token(machine, nonce)}
    assert new_browser().post('/authorized', json=body).status_code == 401


def test_admin_page_shows_dashboard_only_to_the_session_browser(machine, new_browser):
    browser, owner = new_browser(), Client()
    login(browser, machine, owner)
    session_pub, session_ends = machine.session_pub, machine.session_ends

    assert 'page="dashboard.html"' in browser.get('/admin').get_data(as_text=True)
    assert 'page="authorize.html"' in new_browser().get('/admin').get_data(as_text=True)

    # A stranger loading the page must not disturb the live session.
    assert machine.session_active
    assert machine.session_pub == session_pub and machine.session_ends == session_ends
    assert browser.post('/dashboard_data', data=owner.form(machine)).status_code == 200


def test_owner_can_take_the_session_over_from_another_browser(machine, new_browser):
    first_browser, first = new_browser(), Client()
    login(first_browser, machine, first)

    second_browser, second = new_browser(), Client()
    response, _ = login(second_browser, machine, second)
    assert response.status_code == 200

    assert second_browser.post('/dashboard_data', data=second.form(machine)).status_code == 200
    assert first_browser.post('/dashboard_data', data=first.form(machine)).status_code == 401
    assert 'page="authorize.html"' in first_browser.get('/admin').get_data(as_text=True)


def test_authorize_request_cannot_be_replayed(machine, new_browser):
    browser, owner = new_browser(), Client()
    response, captured = login(browser, machine, owner)
    assert response.status_code == 200

    # Same keystore proof, attacker's own session key.
    attacker = Client()
    replay = dict(captured, client_pub=attacker.pub, token=attacker.session_token(machine))
    assert new_browser().post('/authorize', json=replay).status_code == 401
    assert browser.post('/dashboard_data', data=owner.form(machine)).status_code == 200


def test_logout_ends_the_session(machine, new_browser):
    browser, owner = new_browser(), Client()
    login(browser, machine, owner)
    form = owner.form(machine)

    assert browser.post('/deauthorize', json=form).status_code == 200
    assert not machine.session_active
    assert browser.post('/dashboard_data', data=form).status_code == 403
    assert 'page="authorize.html"' in browser.get('/admin').get_data(as_text=True)


def test_cors_is_limited_to_access_token_routes(machine, new_browser):
    browser, owner = new_browser(), Client()
    login(browser, machine, owner)
    origin = {'Origin': 'https://evil.example'}

    for response in (
        browser.get('/admin', headers=origin),
        browser.post('/dashboard_data', data=owner.form(machine), headers=origin),
        browser.post('/api/heartbeat', data=owner.form(machine), headers=origin),
    ):
        assert response.status_code == 200
        assert 'Access-Control-Allow-Origin' not in response.headers

    api = new_browser().get('/api/pinned_files?token=nope', headers=origin)
    assert api.status_code == 401
    assert api.headers.get('Access-Control-Allow-Origin') == 'https://evil.example' or api.headers.get('Access-Control-Allow-Origin') == '*'


def test_rate_limit_key_uses_proxy_header_only_without_a_peer_address(app_module):
    app = app_module.app
    with app.test_request_context('/', headers={'X-Real-IP': '10.0.0.7'}, environ_base={'REMOTE_ADDR': ''}):
        assert app_module._client_address() == '10.0.0.7'
    with app.test_request_context('/', headers={'X-Real-IP': '10.0.0.7'}, environ_base={'REMOTE_ADDR': '192.168.1.5'}):
        assert app_module._client_address() == '192.168.1.5'
    with app.test_request_context('/', environ_base={'REMOTE_ADDR': ''}):
        assert app_module._client_address() == '127.0.0.1'
