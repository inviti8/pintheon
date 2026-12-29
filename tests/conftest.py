"""Shared fixtures: the real Flask app wired to a real PintheonMachine whose
network and database edges are stubbed. See the individual test modules."""

import base64
import itertools
import os
import time
import sys
import tempfile

import pytest
import hashlib

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pymacaroons import Macaroon

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

os.environ.setdefault('PINTHEON_DATA_DIR', tempfile.mkdtemp(prefix='pintheon-test-'))
os.environ['PINTHEON_DEBUG'] = 'false'

import pintheonMachine  # noqa: E402

RealMachine = pintheonMachine.PintheonMachine


def _reset(machine):
    """Put the machine in the state of an established node nobody is logged in to."""
    if hasattr(machine, '_pending'):
        del machine._pending[:]
    machine.DEBUG = False
    machine.state = 'idle'
    machine.session_active = False
    machine.logged_in = False
    machine.session_started = None
    machine.session_ends = None
    machine.session_nonce = None
    machine.session_hours = 1
    machine.session_priv = None
    machine.session_pub = None
    machine.session_client_id = None
    machine.auth_nonce = None
    machine.auth_token = None
    machine._vault_key = None
    machine._client_session_pub = None
    machine.active_page = 'authorize'
    machine.stellar_keypair = object()
    machine.stellar_account = None
    machine.node_contract = 'CNODE'
    machine._defer_network = False
    # Switched off in the release; on here so the code behind them stays tested.
    machine.OPUS_ENABLED = True
    machine.PINNING_ENABLED = True
    machine.pin_service = object()
    machine.OPUS_ID = 'COPUS'


def _build_machine():
    machine = RealMachine.__new__(RealMachine)
    _reset(machine)

    # view state read by /admin
    machine.view_template = 'admin.html'
    machine.view_components = 'dashboard'
    machine.shared_dialogs = 'shared_dialogs'
    machine.url_host = None
    machine.logo_url = None
    machine.stellar_logo = 'logo.png'
    machine.homepage_type = 0
    machine.homepage_hash = 'none'

    # node identity, and the keystore ("generator") key the owner holds
    node = machine._new_keypair()
    machine.node_priv = node['priv']
    machine.node_pub = node['pub']
    machine.owner = Client()
    machine._client_node_pub = machine.owner.pub
    machine.root_token = Macaroon(
        location='',
        identifier='PINTHEON_GENERATOR',
        key=machine.generate_shared_node_secret(),
    ).serialize()

    # the sealed Stellar secret, as setup would have stored it
    vault_key = RealMachine._vault_key_from_shared_secret(machine.generate_shared_node_secret())
    sealed = Fernet(vault_key).encrypt(b'not-a-real-secret').decode('utf-8')
    machine._stellar_record = lambda: {'pub': 'GNODE', 'priv_sealed': sealed}

    # pending-transaction store, kept in memory
    machine._pending = []
    machine._pending_insert = machine._pending.append
    machine._pending_records = lambda: list(machine._pending)
    machine._pending_forget = lambda tx_hash: machine._pending.__setitem__(
        slice(None), [r for r in machine._pending if r['hash'] != tx_hash])

    # network / database backed calls
    machine.soroban_online = lambda: 'stubbed'
    machine.update_xlm_balance = lambda: None
    machine.update_opus_balance = lambda: None
    machine._load_stellar_keypair = lambda: None
    machine.get_customization = lambda: {'themes': ['default', 'dark', 'light'], 'current_theme': 0, 'bg_img': None}
    machine.get_dashboard_data = lambda: {
        'authorized': True,
        'nonce': machine.auth_nonce,
        'expires': str(machine.session_ends),
    }
    return machine


class Client:
    """What the browser does: a P-256 key pair and macaroons keyed by ECDH."""

    def __init__(self):
        self.priv = ec.generate_private_key(ec.SECP256R1())
        der = self.priv.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.pub = base64.b64encode(der).decode('utf-8')

    def _secret(self, server_pub):
        pem = server_pub.replace('\\n', '\n').encode('utf-8')
        shared = self.priv.exchange(ec.ECDH(), serialization.load_pem_public_key(pem))
        return base64.b64encode(shared).decode('utf-8')

    # Like the browser: every token is numbered, and a number is used once.
    _numbers = itertools.count(int(time.time() * 1000000))

    def session_token(self, machine, number=None):
        mac = Macaroon(location='test', identifier='PINTHEON_SESSION', key=self._secret(machine.session_pub))
        mac.add_first_party_caveat('time < ' + str(machine.session_ends))
        mac.add_first_party_caveat('seq = ' + str(next(Client._numbers) if number is None else number))
        return mac.serialize()

    def restore_token(self, machine, nonce):
        mac = Macaroon(location='test', identifier='PINTHEON_AUTH', key=self._secret(machine.session_pub))
        mac.add_first_party_caveat('nonce == ' + nonce)
        mac.add_first_party_caveat('time < ' + str(machine.session_ends))
        return mac.serialize()

    def keystore_proof(self, machine):
        """Only the owner's key yields a proof the node accepts."""
        mac = Macaroon(location='', identifier='PINTHEON_GENERATOR', key=self._secret(machine.node_pub))
        mac.add_first_party_caveat('nonce == ' + machine.session_nonce)
        return mac.serialize()

    def vault_key(self, machine):
        """What the browser derives from the keystore to unlock the node."""
        digest = hashlib.sha256(('pintheon-vault-v1|' + self._secret(machine.node_pub)).encode('utf-8')).digest()
        return base64.b64encode(digest).decode('utf-8')

    def form(self, machine, **extra):
        return {'token': self.session_token(machine), 'client_pub': self.pub, **extra}


@pytest.fixture(scope='module')
def app_module():
    machine = _build_machine()
    pintheonMachine.PintheonMachine = lambda **kwargs: machine
    try:
        import pintheon
    finally:
        pintheonMachine.PintheonMachine = RealMachine
    pintheon.limiter.enabled = False
    pintheon.app.config['TESTING'] = True
    return pintheon


@pytest.fixture
def machine(app_module):
    _reset(app_module.PINTHEON)
    return app_module.PINTHEON


@pytest.fixture
def new_browser(app_module):
    return lambda: app_module.app.test_client()


def login(browser, machine, session_client, keystore=None):
    """Load the admin page, then authorize with a keystore proof."""
    keystore = keystore or machine.owner
    assert browser.get('/admin').status_code == 200
    body = {
        'token': session_client.session_token(machine),
        'client_pub': session_client.pub,
        'auth_token': keystore.keystore_proof(machine),
        'generator_pub': keystore.pub,
        'vault_key': keystore.vault_key(machine),
    }
    return browser.post('/authorize', json=body), body


def shown_page(response):
    """Which screen the admin page tells the browser to show."""
    import json, re
    html = response.get_data(as_text=True)
    return json.loads(re.search(r'<script id="boot" type="application/json">(.*?)</script>', html, re.S).group(1))['page']
