"""A node can be set up with no launch token, on an account it makes itself.
Everything local works; what is paid from the account waits until the owner
funds it and turns network features on."""

import base64

import pytest
from cryptography.fernet import Fernet
from stellar_sdk import Keypair
from stellar_sdk.exceptions import NotFoundError

import pintheonMachine
from conftest import Client, RealMachine, login


class NoNetwork:
    """Stands where the Horizon client would: any use of it fails the test."""

    def __getattr__(self, name):
        pytest.fail('setup without a launch token must not contact the network')


def _blank(tmp_path):
    machine = RealMachine.__new__(RealMachine)
    machine.master_key = base64.b64encode(Fernet.generate_key()).decode('utf-8')
    machine.db_path = str(tmp_path / 'enc_db.json')
    machine._vault_key = None
    machine.node_priv = machine.node_pub = machine.session_pub = None
    machine._client_node_pub = None
    machine.stellar_keypair = machine.stellar_25519_keypair = machine.stellar_account = None
    machine.stellar_server = NoNetwork()
    machine.opus = NoNetwork()
    machine.node_name = 'node'
    machine.node_contract = None
    machine.static_path = str(tmp_path)
    machine.XLM_REQUIRED_START_BALANCE = 10
    machine.XLM_ID, machine.OPUS_ID = 'CXLM', 'COPUS'
    machine.stellar_logo = machine.opus_logo = None
    machine.theme = 0
    machine.state = 'initialized'
    machine._seed = None
    machine._update_state_data = lambda: None
    machine._update_customization = lambda: None
    machine._write_wallet_qr_codes = lambda: None
    return machine


def _create(machine, owner):
    machine.new_node()
    machine.set_client_node_pub(owner.pub)
    return RealMachine.create_new_node.fget(machine)


def test_setup_without_a_launch_token_makes_its_own_account_offline(tmp_path):
    machine, owner = _blank(tmp_path), Client()

    assert _create(machine, owner) is True

    assert machine._defer_network is True
    assert machine.stellar_keypair.public_key.startswith('G')
    assert machine.network_features == 'off'
    machine._open_db()
    stored = str({name: machine.db.table(name).all() for name in machine.db.tables()})
    balances = {t['Name']: t['Balance'] for t in machine.token_book.all()}
    machine.db.close()
    assert machine.stellar_keypair.secret not in stored          # sealed like any other secret
    assert balances == {'xlm': 0, 'opus': 0}


def test_each_node_makes_a_different_account(tmp_path):
    first, second = _blank(tmp_path / 'a'), _blank(tmp_path / 'b')
    (tmp_path / 'a').mkdir(), (tmp_path / 'b').mkdir()
    _create(first, Client()), _create(second, Client())
    assert first.stellar_keypair.public_key != second.stellar_keypair.public_key


def test_a_launch_token_account_is_still_checked_for_funds(tmp_path):
    machine, owner = _blank(tmp_path), Client()
    machine._seed = Keypair.random().secret
    machine.stellar_server = None        # the lookup fails, as for an unfunded account

    assert _create(machine, owner) is False
    assert machine._defer_network is False


def test_establishing_a_token_free_node_skips_the_network(machine):
    machine._defer_network = True
    machine.DEBUG = machine.FAKE_IPFS = False
    machine.url_host = machine.node_contract = None
    machine.port, machine.gateway_port = 9999, 9998
    saved = []
    stubs = {
        'is_member': lambda: pytest.fail('must not ask the network'),
        'join_collective': lambda: pytest.fail('must not join'),
        'deploy_node_token': lambda *a: pytest.fail('must not deploy'),
        'load_stellar_toml': lambda: object(),
        '_update_node_data': lambda *a: saved.append(a),
    }
    for name, stub in stubs.items():
        setattr(machine, name, stub)
    try:
        machine.set_node_data('node', 'desc', '{}', 'host:9999')
    finally:
        for name in stubs:
            delattr(machine, name)

    assert machine.network_features == 'off'
    assert machine.gateway_host == 'host:9998'
    assert saved and saved[0][3] is None


def test_an_unfunded_account_has_a_balance_of_zero(machine):
    class Horizon:
        def accounts(self): return self
        def account_id(self, _): return self
        def call(self): raise NotFoundError(type('R', (), {'status_code': 404, 'text': '{}', 'json': lambda self: {}})())

    machine.stellar_server = Horizon()
    machine.stellar_keypair = Keypair.random()
    assert machine.stellar_xlm_balance() == 0


@pytest.fixture
def unactivated(machine):
    machine.node_contract = None
    machine._defer_network = True
    machine.node_name, machine.node_descriptor = 'node', 'desc'
    machine.logo_url = None
    machine.url_host = 'gallery.example.com'
    machine.XLM_REQUIRED_START_BALANCE = 10
    machine.XLM_ID = 'CXLM'
    steps = []
    stubs = {
        'stellar_xlm_balance': lambda: 25.0,
        '_update_token_book_balance': lambda token_id, balance: None,
        'reconcile_pending_transactions': lambda: [],
        'is_member': lambda: False,
        'join_collective': lambda: steps.append('join') or {'success': True, 'result': None},
        'deploy_node_token': lambda name, descriptor: steps.append('deploy') or {'success': True, 'address': 'CNEW'},
        'stellar_set_home_domain': lambda host: steps.append('domain ' + host) or {'success': True},
        'load_stellar_toml': lambda: steps.append('toml') or object(),
        '_update_node_data': lambda *a: steps.append('saved'),
    }
    for name, stub in stubs.items():
        setattr(machine, name, stub)
    yield steps
    for name in stubs:
        machine.__dict__.pop(name, None)


def test_activation_needs_a_funded_account(machine, unactivated):
    machine.stellar_xlm_balance = lambda: 3.0
    with pytest.raises(pintheonMachine.NodeSetupError, match='at least 10 XLM'):
        machine.activate_network()
    assert unactivated == [] and machine.network_features == 'off'


def test_activation_runs_the_steps_setup_left_out(machine, unactivated):
    assert machine.activate_network() is None
    assert unactivated == ['join', 'deploy', 'saved', 'domain gallery.example.com', 'toml']
    assert machine.network_features == 'on' and machine.node_contract == 'CNEW'
    assert machine._defer_network is False

    assert machine.activate_network() is None        # already on: nothing more is done
    assert unactivated.count('deploy') == 1


def test_an_account_enrolled_from_outside_is_not_joined_again(machine, unactivated):
    machine.is_member = lambda: True
    machine.activate_network()
    assert 'join' not in unactivated and 'deploy' in unactivated


def test_a_failed_activation_can_be_retried(machine, unactivated):
    attempts = iter([{'success': False, 'error': 'timeout'}, {'success': True, 'address': 'CNEW'}])
    machine.deploy_node_token = lambda name, descriptor: next(attempts)
    joined = []
    machine.is_member = lambda: bool(joined)
    machine.join_collective = lambda: joined.append(1) or {'success': True, 'result': None}

    with pytest.raises(pintheonMachine.NodeSetupError, match='timeout'):
        machine.activate_network()
    assert machine.network_features == 'off'
    machine.activate_network()
    assert machine.network_features == 'on' and len(joined) == 1


def test_an_unrecorded_address_is_a_warning_not_a_failure(machine, unactivated):
    machine.stellar_set_home_domain = lambda host: {'success': False, 'error': {'error': 'x'}}
    assert 'could not be recorded' in machine.activate_network()
    assert machine.network_features == 'on'


# ---- routes ----

def _logged_in(machine, new_browser):
    browser, session = new_browser(), Client()
    response, _ = login(browser, machine, session)
    assert response.status_code == 200
    return browser, session


def _setup_request(machine, new_browser, **extra):
    browser, owner = new_browser(), Client()
    machine.state = 'initialized'
    assert browser.get('/admin').status_code == 200
    calls = {}
    machine.new_node = lambda: calls.setdefault('new_node', True)
    machine.set_client_node_pub = lambda pub: None
    machine.new = lambda: True
    machine.establish_data = lambda: {'node_id': 'id', 'node_pub': 'pub'}
    try:
        body = {'token': owner.session_token(machine), 'client_pub': owner.pub, 'generator_pub': Client().pub, **extra}
        return browser.post('/new_node', json=body), calls
    finally:
        for name in ('new_node', 'set_client_node_pub', 'new', 'establish_data'):
            machine.__dict__.pop(name, None)


def test_new_node_route_works_without_a_launch_token(machine, new_browser):
    machine._seed = 'left over'
    response, calls = _setup_request(machine, new_browser)
    assert response.status_code == 200 and calls == {'new_node': True}
    assert machine._seed is None


def test_new_node_route_refuses_half_a_launch_token(machine, new_browser):
    for extra in ({'launch_token': 'abc'}, {'launch_key': Keypair.random().secret}, {'launch_token': 'abc', 'launch_key': 5}):
        response, calls = _setup_request(machine, new_browser, **extra)
        assert response.status_code == 400 and calls == {}


def test_new_node_route_still_checks_a_launch_token(machine, new_browser):
    class Verifier:
        def __init__(self, valid): self._valid = valid
        def valid(self): return self._valid
        def secret(self): return ' SSEED '

    machine.launch_token_verifier = lambda key, token: Verifier(token == 'good')
    try:
        bad, bad_calls = _setup_request(machine, new_browser, launch_key='k', launch_token='bad')
        good, good_calls = _setup_request(machine, new_browser, launch_key='k', launch_token='good')
    finally:
        del machine.launch_token_verifier
    assert bad.status_code == 400 and bad_calls == {}
    assert good.status_code == 200 and machine._seed == 'SSEED'


NETWORK_ROUTES = {
    '/tokenize_file': {'cid': 'CID', 'allocation': '1'},
    '/send_file_token': {'cid': 'CID', 'amount': '1', 'to_address': 'G'},
    '/publish_file': {'name': 'a', 'cid': 'CID', 'encrypted': 'false', 'receiver_pub': ''},
    '/create_pin': {'cid': 'CID', 'filename': 'a', 'offer_price': '1', 'pin_qty': '1'},
    '/cancel_pin': {'cid': 'CID'},
}


@pytest.mark.parametrize('route', sorted(NETWORK_ROUTES))
def test_network_routes_refuse_while_features_are_off(machine, new_browser, route):
    browser, session = _logged_in(machine, new_browser)
    machine.node_contract = None

    response = browser.post(route, data=session.form(machine, **NETWORK_ROUTES[route]))

    assert response.status_code == 409
    assert response.get_json()['code'] == 'network_off'


def test_network_routes_still_need_a_login_first(machine, new_browser):
    machine.node_contract = None
    browser, stranger = new_browser(), Client()
    assert browser.get('/admin').status_code == 200
    response = browser.post('/publish_file', data=stranger.form(machine, **NETWORK_ROUTES['/publish_file']))
    assert response.status_code in (401, 403)


def test_saving_the_address_does_not_touch_the_network_while_off(machine, new_browser):
    browser, session = _logged_in(machine, new_browser)
    machine.node_contract = None
    machine.port, machine.gateway_port = 9999, 9998
    stubs = {
        'stellar_set_home_domain': lambda host: pytest.fail('must not record on the network'),
        'public_url': lambda: None,
        'load_stellar_toml': lambda stale_org_urls=(): object(),
        'update_node_data': lambda: None,
    }
    for name, stub in stubs.items():
        setattr(machine, name, stub)
    try:
        response = browser.post('/update_gateway', data=session.form(machine, gateway='gallery.example.com'))
    finally:
        for name in stubs:
            delattr(machine, name)
    assert response.status_code == 200
    assert machine.url_host == 'gallery.example.com'
    assert response.get_json().get('success') is not False


def test_activate_route_reports_what_is_missing(machine, new_browser):
    browser, session = _logged_in(machine, new_browser)

    def refuse():
        raise pintheonMachine.NodeSetupError("The node's account holds 0 XLM.")

    machine.activate_network = refuse
    try:
        response = browser.post('/activate_network', data=session.form(machine))
    finally:
        del machine.activate_network
    assert response.status_code == 400 and '0 XLM' in response.get_json()['error']


def test_activate_route_passes_a_warning_on(machine, new_browser):
    browser, session = _logged_in(machine, new_browser)
    machine.activate_network = lambda: 'recorded later'
    try:
        response = browser.post('/activate_network', data=session.form(machine))
    finally:
        del machine.activate_network
    assert response.status_code == 200 and response.get_json()['warning'] == 'recorded later'
    assert browser.post('/activate_network', data={}).status_code in (400, 401, 403)
