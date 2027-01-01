"""Finite state machine for node."""

__version__ = "0.01"
import os
import io
import uuid
import json
import base64
import subprocess
from base64 import b64encode, b64decode
from flask import jsonify
import requests
import subprocess
from transitions import Machine, State
from cryptography.fernet import Fernet, InvalidToken
from tinydb import *
import tinydb_encrypted_jsonstorage as tae
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.backends import default_backend
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
from Crypto.Util import Counter
from Crypto.Hash import SHA256, HMAC, SHA1
from pymacaroons import Macaroon, Verifier
import hashlib
import hashlib, binascii
import hmac
import shutil
import threading
from datetime import datetime, timedelta, timezone
from platformdirs import *
import re
import tempfile
import qrcode
from qrcode.image.styledpil import StyledPilImage
from qrcode.image.styles.moduledrawers.pil import RoundedModuleDrawer
from qrcode.image.styles.colormasks import SolidFillColorMask
from qrcode.image.styles.colormasks import RadialGradiantColorMask
from PIL import Image, ImageDraw
import toml
from stellar_sdk import Asset, Keypair, Network, Server, SorobanServer, TransactionBuilder, soroban_rpc, scval
from stellar_sdk import xdr as stellar_xdr
from stellar_sdk.exceptions import NotFoundError
from .hvym_collective_bindings import Client as Collective
from .opus_bindings import Client as Opus
from .ipfs_token_bindings import Client as IPFS_Token
from .pinning_service_bindings import Client as PinService
from .hvym_registry_bindings import Client as RegistryClient, Network as RegistryNetwork, NetworkKind
import json
import requests
import time
from hvym_stellar import *
import py7zr
from pathlib import Path
import configparser
import traceback
import mimetypes
from urllib3.fields import RequestField

HVYM_BG_RGB = (152, 49, 74)
HVYM_FG_RGB = (175, 232, 197)
OPUS_BG_RGB = (134, 10, 188)
OPUS_FG_RGB = (202, 132, 2)
STELLAR_BG_RGB = (255, 255, 255)
STELLAR_FG_RGB = (0, 0, 0)

DEBUG_NODE_CONTRACT = "CBYP223JS7VYBIIFYUJ6ZQLAOOYXCIFZGMOHKIASMWKCZGFULVPNPV3H"
DEBUG_URL_HOST = 'http://127.0.0.1:5000'
FAKE_IPFS_HOST = 'https://sapphire-giant-butterfly-891.mypinata.cloud'
FAKE_IPFS_FILE1 = str(uuid.uuid4())
FAKE_IPFS_FILE2 = str(uuid.uuid4())
FAKE_IPFS_FILE3 = str(uuid.uuid4())
FAKE_IPFS_FILES = [FAKE_IPFS_FILE1, FAKE_IPFS_FILE2, FAKE_IPFS_FILE3]

TESTNET_SOROBAN_SERVER = 'https://soroban-testnet.stellar.org'
TESTNET_HORIZON_SERVER = 'https://horizon-testnet.stellar.org'

MAINNET_SOROBAN_SERVER = 'https://mainnet.sorobanrpc.com'
MAINNET_HORIZON_SERVER = 'https://horizon.stellar.org'

# Registry contract lives on mainnet only — stores contract IDs for both networks
REGISTRY_CONTRACT = 'CABA6PSIFRW6AANXRLMMGDXRYQPAX3KDFJ7AK5ZLOE7W3KJF5ZZRVTUD'

# Default timeout for IPFS API requests (in seconds)
IPFS_API_TIMEOUT = 60
IPFS_UPLOAD_TIMEOUT = 300  # Longer timeout for file uploads
UPLOAD_CHUNK = 1024 * 1024  # how much of an upload is in memory at a time
IPFS_GC_TIMEOUT = 600

# How long to wait for a submitted Soroban transaction to be confirmed
TX_POLL_ATTEMPTS = 20
TX_POLL_INTERVAL = 3
# A submitted transaction is only valid for a few minutes; one the network
# still does not know after this long will never land.
PENDING_TX_MAX_AGE = 900


VAULT_KEY_CONTEXT = 'pintheon-vault-v1|'


class NodeLockedError(Exception):
    """The node's secrets are sealed and the owner has not unlocked them since
    this process started."""


class NodeSetupError(Exception):
    """A step of establishing the node failed; the message is safe to show."""


class PintheonMachine(object):

    states = ['spawned', 'initialized', 'establishing', 'idle', 'handling_file', 'redeeming']

    # What an account must hold before the node does anything on the network.
    XLM_REQUIRED_START_BALANCE = 10

    # Not part of this release. Both stay in the code, switched off, until a
    # later release turns them on: nothing is read from or sent to the OPUS
    # token or the pinning service, and neither is shown to the owner.
    OPUS_ENABLED = False
    PINNING_ENABLED = False

    def __init__(self, static_path, db_path, ipfs_daemon='http://127.0.0.1:5001', toml_gen = None, testnet = False, debug = False, fake_ipfs=True, toml_path=None):
        self.config = configparser.ConfigParser()
        self.config_path = Path(db_path).parent / 'pintheon.ini'
        if not os.path.isfile(self.config_path):
            self.config['Init'] = {
                'uid': str(uuid.uuid4()),
                'master_key': base64.b64encode(Fernet.generate_key()).decode('utf-8'),
                'testnet_soroban_server': TESTNET_SOROBAN_SERVER,
                'testnet_horizon_server': TESTNET_HORIZON_SERVER,
                'mainnet_soroban_server': MAINNET_SOROBAN_SERVER,
                'mainnet_horizon_server': MAINNET_HORIZON_SERVER
                }
            # Holds the key to the database: readable by the node's own user only.
            descriptor = os.open(self.config_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(descriptor, 'w') as configfile:
                self.config.write(configfile)
        else:
            self.config.read(self.config_path)
        self._keep_private(self.config_path)
        self._keep_private(Path(db_path).parent, 0o700)

        self.uid = self.config.get('Init', 'uid')
        self.version = "0.0.1"
        self.use_testnet = testnet
        self.master_key = self.config.get('Init', 'master_key')
        self.session_active = False
        self.session_started = None
        self.session_ends = None
        self.session_nonce = None
        self.session_hours = 1
        self.auth_nonce = None
        self.auth_token = None
        self.logged_in = False
        # Opaque id handed to the browser that authorized, so /admin can tell
        # the session owner apart from other visitors (UI hint only, not auth).
        self.session_client_id = None
        self.root_token = None
        self.is_established = False
        self.static_path = static_path
        # Where the node's own stellar.toml lives. It is node data, so it belongs
        # in the data directory, not next to the code where an upgrade replaces it.
        self.toml_dir = toml_path or static_path
        self.logo_url = None
        self.node_contract = None
        self.node_name = None
        self.node_descriptor = None
        self.node_meta_data = None
        self.url_host = None
        self.gateway_host = None
        self.port = 9999
        self.gateway_port = 9998

        #-------DB--------
        self.db_path = db_path
        self.db = None
        self.state_data = None
        self.node_data = None
        self.customization = None
        self.file_book = None
        self.peer_book = None
        self.stellar_book = None
        self.namespaces = None
        self.token_book = None

        #-------IPFS--------
        # Use environment variable for IPFS path if available
        self.ipfs_path = os.environ.get('PINTHEON_IPFS_PATH', '/home/pintheon/data/ipfs')
        self.ipfs_daemon = ipfs_daemon
        self.ipfs_endpoint = self.ipfs_daemon+'/api/v0'

        #-------VIEWS--------
        self.view_template = 'admin.html'
        self.view_components = 'new_node'
        self.active_page = 'new_node'
        self.shared_dialogs = 'shared_dialogs'

        #--CUSTOMIZATION----
        self.theme = 0
        self.themes = ['default', 'dark', 'light']
        self.bg_img = None
        self.homepage_type = 0
        self.homepage_types = ['none', 'ipfs-hash', 'upload']
        self.homepage_hash = 'none'

        #-------KEYS--------
        self.session_priv = None
        self.session_pub = None
        self.node_priv = None
        self.node_pub = None

        #-------STELLAR--------
        self.block_explorer = "https://stellar.expert/explorer"
        self.testnet_transaction = "/testnet/tx/"
        self.mainnet_transaction = "/public/tx/"
        self.transaction_path = self.testnet_transaction if self.use_testnet else self.mainnet_transaction
        self.stellar_initializing_keypair = Keypair.random()
        self.stellar_initializing_25519_keypair = Stellar25519KeyPair(self.stellar_initializing_keypair)
        self.XLM_REQUIRED_START_BALANCE = 10
        if self.use_testnet:
            self.soroban_rpc_url = self.config['Init']['testnet_soroban_server']
            self.stellar_server = Server(self.config['Init']['testnet_horizon_server'])
            self.NETWORK_PASSPHRASE = Network.TESTNET_NETWORK_PASSPHRASE
        else:
            self.soroban_rpc_url = self.config['Init']['mainnet_soroban_server']
            self.stellar_server = Server(self.config['Init']['mainnet_horizon_server'])
            self.NETWORK_PASSPHRASE = Network.PUBLIC_NETWORK_PASSPHRASE
        self.soroban_server = SorobanServer(self.soroban_rpc_url)
        self.BASE_FEE = self.stellar_server.fetch_base_fee()

        # XLM SAC address — derived from the network passphrase
        self.XLM_ID = Asset.native().contract_id(self.NETWORK_PASSPHRASE)

        # Contract IDs from on-chain registry (mainnet)
        registry = self._load_contract_ids_from_registry()
        if not registry:
            raise RuntimeError("Failed to load contract IDs from registry — cannot start without them")
        missing = [name for name in ('hvym_collective', 'opus_token') if name not in registry]
        if missing:
            network_name = 'testnet' if self.use_testnet else 'mainnet'
            raise RuntimeError(f"The contract registry has no {' or '.join(missing)} entry for {network_name} — cannot start without them")
        self.COLLECTIVE_ID = registry['hvym_collective']
        self.OPUS_ID = registry['opus_token']
        # The pinning service may be absent from the registry: it is then
        # simply not available, whatever PINNING_ENABLED says.
        self.PINNING_ID = registry.get('hvym_pin_service')

        self.stellar_account = None
        self.stellar_keypair = None
        self.stellar_25519_keypair = None
        self.hvym_collective = Collective(self.COLLECTIVE_ID, self.soroban_rpc_url, self.NETWORK_PASSPHRASE)
        self.opus = Opus(self.OPUS_ID, self.soroban_rpc_url, self.NETWORK_PASSPHRASE)
        self.pin_service = PinService(self.PINNING_ID, self.soroban_rpc_url, self.NETWORK_PASSPHRASE) if self.PINNING_ID else None
        self.stellar_logo_img = None
        self.stellar_wallet_qr = None
        self.stellar_logo_light = None
        self.stellar_logo_dark = None
        self.stellar_logo = None
        self.opus_logo = None
        self.boros_logo = None
        self.TOML_GEN = toml_gen
        self.stellar_toml = None
        
         #-------PRIVATE VARS--------
        self._generator_token = None
        self._BLOCK_SIZE = 16

        #--------DEBUG--------------
        self.DEBUG = debug
        self.FAKE_IPFS = fake_ipfs

        self._client_node_pub = None
        self._client_session_pub = None
        self._client_generator_pub = None
        self._seed = None
        # True while a node is being set up on an account it generated itself:
        # nothing is done on the network until the owner turns that on.
        self._defer_network = False
        # Key that opens the sealed secrets (Stellar secret, node key). It is
        # derived from the owner's keystore, never written to disk, and only
        # held in memory once the owner has logged in.
        self._vault_key = None

        # Use platformdirs for additional data storage if needed
        self._dirs = PlatformDirs('PINTHEON', 'HVYM Network', ensure_exists=True)

        # Initialize the state machine
        self.machine = Machine(model=self, states=PintheonMachine.states, initial='spawned')

        self.machine.add_transition(trigger='initialize', source='spawned', dest='initialized', conditions=['do_initialize'])

        # Allow resume_state from any state to idle
        self.machine.add_transition(trigger='resume_state', source='*', dest='idle', conditions=['on_resume_state'])

        self.machine.add_transition(trigger='new', source='initialized', dest='establishing', conditions=['create_new_node'])

        self.machine.add_transition(trigger='init_reset', source='establishing', dest='initialized', conditions=['reset_init'])

        self.machine.add_transition(trigger='established', source='establishing', dest='idle', conditions=['on_established'], after=['activated'])

        self.machine.add_transition(trigger='handle_file', source='idle', dest='handling_file', conditions=['do_handle_file'])

        self.machine.add_transition(trigger='handled_file', source='handling_file', dest='idle', conditions=['on_file_handled'])

        self.machine.add_transition(trigger='redeem', source='idle', dest='redeeming', conditions=['do_redeem'])

        self.machine.add_transition(trigger='redeemed', source='redeeming', dest='idle', conditions=['on_redeemed'])

        self._initialize_db()
        print('@@@@@@@@@@@@----------------------------------------------------------------')
        print(self.uid)
        print(f"Data Directory: {os.environ.get('PINTHEON_DATA_DIR', '/home/pintheon/data')}")
        print(f"IPFS Path: {self.ipfs_path}")
        print(f"DB Path: {self.db_path}")
        print(self._dirs.user_data_dir)
        print(self._dirs.user_config_dir)
        print(self._get_saved_state())
        print('@@@@@@@@@@@@----------------------------------------------------------------')
        if self._get_saved_established_state():
            self.resume_state()

    def soroban_online(self):
        result = None
        try:
            ledger = self.soroban_server.get_latest_ledger()
            result = "Soroban Online, "+str(ledger.sequence)
        except Exception as e:
            result = "Can't connect to Soroban: "+str(e)
        return result
    
    def set_client_node_pub(self, client_pub):
        self._client_node_pub = client_pub
        self._open_db()
        token = Query()
        self.node_keys.update({'client_pub': self._client_node_pub}, token.id == 'NODE_KEYS')
        self.db.close()

    def get_client_node_pub(self):
        return self._client_node_pub

    def set_client_session_pub(self, client_pub):
        self.session_active = True
        self._client_session_pub = client_pub

    def get_client_session_pub(self):
        return self._client_session_pub
    
    def _load_contract_ids_from_registry(self):
        """Load contract IDs from the on-chain registry (mainnet only).
        Uses the Network enum to select testnet or mainnet entries."""
        try:
            registry = RegistryClient(
                REGISTRY_CONTRACT,
                MAINNET_SOROBAN_SERVER,
                Network.PUBLIC_NETWORK_PASSPHRASE
            )
            network_kind = NetworkKind.Testnet if self.use_testnet else NetworkKind.Mainnet
            network = RegistryNetwork(kind=network_kind)
            entries = registry.get_all_contracts(network).result()

            contracts = {}
            for entry in entries:
                name = entry.name.decode('utf-8') if isinstance(entry.name, bytes) else entry.name
                cid = entry.contract_id
                contracts[name] = cid.address if hasattr(cid, 'address') else str(cid)

            print(f"Registry: loaded {len(contracts)} contracts — {list(contracts.keys())}")
            return contracts
        except Exception as e:
            print(f"Warning: registry lookup failed ({e}), using fallback contract IDs")
            return None

    def _derive_gateway_host(self):
        """Derive the gateway host from url_host.
        Local: replace admin port (9999) with gateway port (9998).
        Custom domain: use as-is (tunnel handles routing)."""
        if self.url_host:
            self.gateway_host = self.url_host.replace(
                ':' + str(self.port), ':' + str(self.gateway_port)
            )
        else:
            self.gateway_host = None

    def set_seed(self, seed):
        self._seed = seed

    @property
    def network_features(self):
        """'on' once the node has its record on the network, 'off' before.
        A node set up without a launch token starts 'off' and stays fully
        usable: only what is paid from its account needs this."""
        return 'on' if getattr(self, 'node_contract', None) else 'off'

    def _join_network(self, name, descriptor):
        """Join the collective and deploy the node's token. Each step is
        checked, and skipped if an earlier attempt (or someone enrolling the
        account from outside) already completed it, so a failure can simply
        be retried."""
        try:
            already_member = self.is_member()
        except Exception as e:
            raise NodeSetupError(f'Could not check collective membership: {e}')
        if not already_member:
            joined = self.join_collective()
            if not joined['success']:
                raise NodeSetupError(f"Could not join the collective: {joined['error']}")
        self._update_token_book_balance(self.XLM_ID, self.stellar_xlm_balance())
        if not isinstance(self.node_contract, str) or not self.node_contract:
            # An earlier attempt may have timed out and landed since.
            self.reconcile_pending_transactions()
        if not isinstance(self.node_contract, str) or not self.node_contract:
            waiting = self.pending_transaction('node_token_deploy')
            if waiting:
                raise NodeSetupError(self._pending_notice(waiting, 'The node token deployment'))
            deployed = self.deploy_node_token(name, descriptor)
            if not deployed['success']:
                raise NodeSetupError(f"Could not deploy the node token: {deployed['error']}")
            self.node_contract = deployed['address']

    def activate_network(self):
        """Turn network features on for a node that was set up without them.
        Where the account's funds and membership come from is not this
        method's business: it only checks that they are there, then does the
        steps setup left out. Returns a warning to show, or None."""
        if self.network_features == 'on':
            return None
        try:
            balance = self.stellar_xlm_balance()
        except Exception as e:
            raise NodeSetupError(f'Could not reach the Stellar network: {e}')
        if balance < self.XLM_REQUIRED_START_BALANCE:
            raise NodeSetupError(
                f"The node's account holds {balance} XLM. It needs at least "
                f"{self.XLM_REQUIRED_START_BALANCE} XLM before network features can be turned on.")

        self._join_network(self.node_name, self.node_descriptor)
        self._defer_network = False
        self._update_node_data(self.logo_url, self.node_name, self.node_descriptor, self.node_contract)

        # From here on the node is active; what follows can be redone later.
        warning = None
        if self.url_host:
            recorded = self.stellar_set_home_domain(self.url_host)
            if not recorded.get('success'):
                warning = 'Network features are on, but the public address could not be recorded on the network. Save it again under Settings.'
        try:
            self.stellar_toml = self.load_stellar_toml()
        except Exception as e:
            print(f'Could not refresh stellar.toml: {e}')
        self.refresh_balances()
        return warning

    @property
    def opus_available(self):
        return bool(self.OPUS_ENABLED)

    @property
    def pinning_available(self):
        return bool(self.PINNING_ENABLED) and getattr(self, 'pin_service', None) is not None

    def refresh_balances(self):
        """Bring the stored balances up to date. The network being out of
        reach must not stop the owner from using the node."""
        try:
            self.update_xlm_balance()
        except Exception as e:
            print(f'XLM balance refresh failed: {e}')
        if self.network_features == 'on' and self.opus_available:
            try:
                self.update_opus_balance()
            except Exception as e:
                print(f'OPUS balance refresh failed: {e}')

    def set_node_data(self, name, descriptor, metadata, host):
        self.node_name = name
        self.node_descriptor = descriptor
        self.node_meta_data = metadata

        # Only set url_host if it is not already set to a non-empty value
        if not self.url_host and host:
            self.url_host = host

        if not self.url_host and self.FAKE_IPFS:
            self.url_host = FAKE_IPFS_HOST

        if self.DEBUG and not self.url_host:
            self.url_host = DEBUG_URL_HOST

        if getattr(self, '_defer_network', False):
            # Set up without a launch token: the network waits for the owner.
            pass
        elif self.DEBUG:
            self.node_contract = DEBUG_NODE_CONTRACT
        else:
            self._join_network(name, descriptor)

        self._derive_gateway_host()

        self.stellar_toml = self.load_stellar_toml()

        self._update_node_data(self.logo_url, self.node_name, self.node_descriptor, self.node_contract)

    def ab2hexstring(b):
        return ''.join('{:02x}'.format(c) for c in b)
    
    def check_time(self, caveat):
        result = True
        if caveat.startswith('time < '):
            try:
                now = datetime.now()
                when = datetime.strptime(caveat[7:], '%Y-%m-%d %H:%M:%S.%f')

                result = now < when
            
            except:
                result = False
        
        return result
                
    def token_not_expired(self, b64_pub, client_token):
        # Anything that is not a token, or not a key, is simply not valid.
        try:
            v = Verifier()
            client_mac = Macaroon.deserialize(client_token)
            v.satisfy_general(self.check_time)
            return v.verify(client_mac, self.generate_shared_session_secret(b64_pub))
        except Exception:
            return False
    
    def is_session_client(self, b64_pub):
        """True if b64_pub may act for the current session.

        Before a client has been authorized there is nothing to bind to, so
        any key may take part in the handshake. Once a session is active only
        the key that authorized it is accepted.
        """
        if not self.session_active:
            return True
        if not self._client_session_pub or not b64_pub:
            return False
        return hmac.compare_digest(str(b64_pub), str(self._client_session_pub))

    # A session token is made afresh for every request and carries the
    # request's number as a second caveat, 'seq = N'. The caveat is part of
    # what is signed, so the number cannot be changed, and the node accepts
    # each number once: a request that was seen in transit cannot be sent
    # again. Numbers come from the browser's clock (microseconds), so they
    # rise without the browser having to remember anything. They are not
    # compared with the node's clock, and not required to arrive in order:
    # requests run side by side, and an upload signed minutes ago is checked
    # only when its body has arrived. So the node simply remembers every
    # number of the session (a few thousand integers) and forgets them when
    # the session ends, is replaced, or the node restarts, which ends the
    # session too.
    REQUEST_NUMBER = re.compile(r'^seq = ([0-9]{1,18})$')
    REQUEST_NUMBERS_KEPT = 200000
    _replay_lock = threading.Lock()

    def _session_token_number(self, b64_pub, client_token):
        """Check the session macaroon's signature. Returns (valid, number):
        number is the request number the token carries, or None if it has
        none. Never raises."""
        try:
            client_mac = Macaroon.deserialize(client_token)
            caveats = [c.caveat_id.decode('utf-8') if isinstance(c.caveat_id, bytes) else c.caveat_id for c in client_mac.caveats]
            number = None
            if len(caveats) == 2:
                found = self.REQUEST_NUMBER.match(caveats[1])
                if not found:
                    return False, None
                number = int(found.group(1))
            elif len(caveats) != 1:
                return False, None
            mac = Macaroon(
                location=client_mac.location,
                identifier='PINTHEON_SESSION',
                key=self.generate_shared_session_secret(b64_pub)
            )
            mac.add_first_party_caveat('time < '+ str(self.session_ends))
            if number is not None:
                mac.add_first_party_caveat(caveats[1])
            return hmac.compare_digest(mac.signature, client_mac.signature), number
        except Exception:
            # Not a macaroon, or not a key: refuse it like any other bad token.
            return False, None

    def verify_session_token(self, b64_pub, client_token):
        """Check the session macaroon signature only: no client binding and
        no single use. For the login itself, which has its own nonce."""
        return self._session_token_number(b64_pub, client_token)[0]

    def _forget_request_numbers(self):
        with self._replay_lock:
            self._request_floor = -1
            self._request_seen = set()

    def _take_request_number(self, number):
        """True the first time a number is presented, False ever after."""
        with self._replay_lock:
            seen = self.__dict__.setdefault('_request_seen', set())
            floor = self.__dict__.get('_request_floor', -1)
            if number in seen or number <= floor:
                return False
            seen.add(number)
            if len(seen) > self.REQUEST_NUMBERS_KEPT:
                # Far more than a session produces. Keep the newer half; the
                # older half is refused from now on, which is still safe.
                kept = sorted(seen)[len(seen) // 2:]
                self._request_floor = kept[0] - 1
                self._request_seen = set(kept)
            return True

    def verify_request(self, b64_pub, client_token):
        # The token is keyed by ECDH with whatever public key the caller
        # supplies, so on its own it proves nothing about who is calling.
        # It only authenticates once the key is tied to the authorized client.
        if not self.is_session_client(b64_pub):
            return False

        valid, number = self._session_token_number(b64_pub, client_token)
        # The number is only counted once the signature has been checked, so
        # nobody without the session key can use numbers up.
        return valid and number is not None and self._take_request_number(number)

    def verify_generator(self, client_generator_pub, client_root_token):
        try:
            server_mac = Macaroon.deserialize(self.root_token)
            client_mac = Macaroon.deserialize(client_root_token)
            server_mac.add_first_party_caveat('nonce == '+self.session_nonce)
            return client_generator_pub == self._client_node_pub and hmac.compare_digest(server_mac.signature, client_mac.signature)
        except Exception:
            return False
    
    def verify_authorization(self, b64_pub, client_token):
        result = False

        if not self.is_session_client(b64_pub) or self.auth_nonce is None:
            return False

        try:
            client_mac = Macaroon.deserialize(client_token)
            mac = Macaroon(
                location=client_mac.location,
                identifier=client_mac.identifier,
                key=self.generate_shared_session_secret(b64_pub)
            )
            mac.add_first_party_caveat('nonce == '+self.auth_nonce)
            mac.add_first_party_caveat('time < '+ str(self.session_ends))
            result = hmac.compare_digest(mac.signature, client_mac.signature)
        except Exception:
            result = False

        return result
    
    def hash_key(self, key):
        return hashlib.sha256(key.encode('utf-8')).hexdigest()
    
    def pad_key(self, key):
        key_bytes = key.encode('utf-8')
        if len(key_bytes) > 32:
            return key_bytes[:32]  # Trim if the key is too long
        elif len(key_bytes) < 32:
            return key_bytes.ljust(32, b'\0')  # Pad with null bytes if too short
        return key_bytes
    
    def new_session(self):
        keypair = self._new_keypair()
        self.session_priv = keypair['priv']
        self.session_pub = keypair['pub']
        self.session_started = datetime.now()
        self.session_ends = self.session_started + timedelta(hours=self.session_hours)
        self.session_nonce = str(uuid.uuid4())
        self._forget_request_numbers()

        return self.session_pub
    
    def pending_session_fresh(self, minutes=30):
        """True while a session handed to a login form is recent enough to
        keep. Replacing it on every page load would let anyone who can load
        the page break a login that is under way."""
        if not self.session_pub or self.session_started is None or self.session_ends is None:
            return False
        return datetime.now() - self.session_started < timedelta(minutes=minutes)

    def end_session(self):
        self.session_active = False
        self.logged_in = False
        self._client_session_pub = None
        self.session_client_id = None
        self.session_started = None
        self.session_ends = None
        self.session_nonce = None
        self._forget_request_numbers()

    def session_expired(self):
        return self.session_ends is not None and datetime.now() >= self.session_ends

    def expire_session(self):
        """Tear down a timed-out session, whatever stage it had reached."""
        if self.state == 'establishing':
            self.init_reset()
        elif self.logged_in:
            self.deauthorized()
        self.end_session()

    def bind_session_client(self, client_pub):
        """Tie the session to the client that just proved ownership.

        The login nonce is single use: rotating it means a captured
        /authorize request cannot be replayed to take the session over.
        """
        self.set_client_session_pub(client_pub)
        self.session_nonce = str(uuid.uuid4())
        self.session_client_id = str(uuid.uuid4())
        self._forget_request_numbers()
        return self.session_client_id

    def authorized(self):
        if self.stellar_keypair == None:
             self._load_stellar_keypair()

        self.refresh_balances()
        self.auth_nonce = str(uuid.uuid4())
        self.auth_token = self._create_auth_token()
        self.logged_in = True
        self.session_active = True
        self.active_page = 'dashboard'

    def deauthorized(self):
        self.auth_nonce = None
        self.auth_token = None
        self.stellar_account = None
        self.stellar_keypair = None
        self.logged_in = False
        self.session_active = False
        self.active_page = 'authorize'

    def launch_token_verifier(self, launch_key, launch_token):
        lock_keys = Keypair.from_secret(launch_key.strip())
        lock_kp = Stellar25519KeyPair(lock_keys)
        caveats = {
        'network' : 'testnet' if self.use_testnet else 'mainnet'
        }

        return StellarSharedKeyTokenVerifier(lock_kp, launch_token.strip(), token_type=TokenType.SECRET, caveats=caveats)

    
    def new_node(self):
        keypair = self._new_keypair()
        self.node_priv = keypair['priv']
        self.node_pub = keypair['pub']
        # The private key is only written once it can be sealed (_create_root_token).
        data = {'id': 'NODE_KEYS', 'pub': self.node_pub, 'priv_sealed': None, 'client_pub': None, 'root_token' : None}
        self._open_db()
        self._update_table_doc(self.node_keys, data)
        self.db.close()
        return self.session_pub
    
    def generate_shared_session_secret(self, b64_pub):
        return self._create_shared_secret(b64_pub, self.session_priv)

    def generate_shared_node_secret(self):
        return self._create_shared_secret(self._client_node_pub, self.node_priv)

    # -------- SEALED SECRETS --------
    # The Stellar secret and the node's private key are stored encrypted with
    # a key derived from the ECDH secret between the node key and the owner's
    # keystore key. The node can only compute that secret while it holds its
    # private key, which is itself sealed, so what is on disk cannot be opened
    # without the keystore. The browser derives the same key at login.

    @staticmethod
    def _vault_key_from_shared_secret(shared_secret_b64):
        digest = hashlib.sha256((VAULT_KEY_CONTEXT + shared_secret_b64).encode('utf-8')).digest()
        return base64.urlsafe_b64encode(digest)

    def _seal(self, text):
        if self._vault_key is None:
            raise NodeLockedError('The node is locked')
        return Fernet(self._vault_key).encrypt(text.encode('utf-8')).decode('utf-8')

    def _unseal(self, sealed, key=None):
        key = key or self._vault_key
        if key is None:
            raise NodeLockedError('The node is locked')
        return Fernet(key).decrypt(sealed.encode('utf-8')).decode('utf-8')

    def _stellar_record(self):
        self._open_db()
        record = self.stellar_book.get(doc_id=1)
        self.db.close()
        return record

    def is_sealed(self):
        record = self._stellar_record()
        return bool(record and record.get('priv_sealed'))

    def is_unlocked(self):
        return self._vault_key is not None

    def unlock(self, client_key_b64):
        """Open the sealed secrets with the key the owner's browser derived.
        Returns False if the key is wrong."""
        try:
            key = base64.urlsafe_b64encode(base64.b64decode(client_key_b64, validate=True))
        except Exception:
            return False
        if self._vault_key is not None:
            return hmac.compare_digest(key, self._vault_key)
        record = self._stellar_record()
        if not record or not record.get('priv_sealed'):
            return False
        try:
            self._unseal(record['priv_sealed'], key)
        except Exception:
            return False
        self._vault_key = key
        return True

    def _open_vault_with_node_key(self):
        """Derive the vault key on the node. Only possible while the node's
        private key is in memory, which is during setup."""
        self._vault_key = self._vault_key_from_shared_secret(self.generate_shared_node_secret())

    def _seal_node_key(self):
        sealed = self._seal(self.serialize_private_key(self.node_priv))
        self._open_db()
        self.node_keys.update({'priv_sealed': sealed}, Query().id == 'NODE_KEYS')
        self.db.close()

    def pem_format(self, base64_string, type='PUBLIC KEY'):
        header = f"-----BEGIN {type}-----"
        footer = f"-----END {type}-----"

        lines = [base64_string[i:i+64] for i in range(0, len(base64_string), 64)]
        
        return "\n".join([header] + lines + [footer])
    
    def decrypt_aes(self, data, key):
        padded = self.pad_key(key)

        data = base64.b64decode(data.encode('utf-8'))

        iv = data[:self._BLOCK_SIZE]
        encrypted_data = data[self._BLOCK_SIZE:]

        cipher = AES.new(padded, AES.MODE_CBC, iv)

        decrypted_data = cipher.decrypt(encrypted_data)
        unpadded_data = decrypted_data.rstrip(b'\0')
        unpadded_data = unpad(unpadded_data, AES.block_size)
        decrypted_data = unpadded_data.decode('utf-8')
        arr = decrypted_data.split('"')

        return arr[1]
    
    def establish_data(self):
        # Nothing secret: this is copied into the keystore file the owner downloads.
        return {'node_id': self.uid, 'node_pub': self.node_pub}
    
    def token_send(self, token_id, recieving_address, amount):
        token = Opus(token_id, self.soroban_rpc_url, self.NETWORK_PASSPHRASE)
        logo = self.opus_logo if token_id == self.OPUS_ID else self.stellar_logo
        transaction = self._token_send(token, recieving_address, amount, logo)

        # Refresh the balance of the token that was actually sent.
        try:
            if token_id == self.OPUS_ID:
                self.update_opus_balance()
            elif token_id == self.XLM_ID:
                self.update_xlm_balance()
        except Exception as e:
            print(f'Balance refresh failed: {e}')

        return transaction

    def opus_symbol(self):
        return self._token_symbol(self.opus)

    def opus_balance(self):
        raw = self._token_balance(self.opus)
        if raw is not None:
            return self.stroops_to_xlm(raw)
        return 0
    
    def update_opus_balance(self):
        balance = self.opus_balance()
        if balance != None:
            self._update_token_book_balance(self.OPUS_ID, balance)
    
    def opus_send(self, recieving_address, amount):
         tx = self._token_send(self.opus, recieving_address, amount, self.opus_logo)
         self.update_opus_balance()

         return tx
    
    def collective_symbol(self):
        tx = self.hvym_collective.symbol(
            source=self.stellar_keypair.public_key,
            signer=self.stellar_keypair
        )
        return tx.result()

    def _to_bytes(self, value):
        """Convert a string to bytes, or return as-is if already bytes."""
        if value is None:
            return None
        return value.encode('utf-8') if isinstance(value, str) else value

    def _safe_contract_call(self, func, *args, **kwargs):
        try:
            result = func(*args, **kwargs)
            return {'success': True, 'result': result}
        except Exception as e:
            print(f'Contract call failed: {e}')
            return {'success': False, 'error': str(e)}

    # -------- CONTRACT TRANSACTIONS --------
    # Every state-changing contract call goes through _contract_tx so that
    # signing, submission, waiting and error reporting happen in one place.

    def _submit_and_wait(self, tx):
        """Sign and submit an assembled contract transaction, then wait for it.

        Returns {'status', 'hash', 'error'} where status is:
          'success' - confirmed on the ledger
          'failed'  - rejected, or confirmed as failed
          'pending' - accepted but not confirmed within the wait. It may still
                      land, so callers must not treat this as "did not happen".
        """
        tx.sign()
        sent = self.soroban_server.send_transaction(tx)
        outcome = {'status': 'pending', 'hash': sent.hash, 'error': None}

        if sent.status in (soroban_rpc.SendTransactionStatus.ERROR, soroban_rpc.SendTransactionStatus.TRY_AGAIN_LATER):
            outcome['status'] = 'failed'
            outcome['error'] = f"Transaction was not accepted by the network ({sent.status.value})"
            return outcome

        for _ in range(TX_POLL_ATTEMPTS):
            status = self.soroban_server.get_transaction(sent.hash).status
            if status == soroban_rpc.GetTransactionStatus.SUCCESS:
                outcome['status'] = 'success'
                return outcome
            if status != soroban_rpc.GetTransactionStatus.NOT_FOUND:
                outcome['status'] = 'failed'
                outcome['error'] = f"Transaction status: {status}"
                return outcome
            time.sleep(TX_POLL_INTERVAL)

        outcome['error'] = (
            f"Transaction {sent.hash} was submitted but not confirmed after "
            f"{TX_POLL_ATTEMPTS * TX_POLL_INTERVAL} seconds. It may still complete: "
            "check the block explorer before trying again."
        )
        return outcome

    # What a contract says when it refuses, and what the owner is told.
    CONTRACT_REFUSALS = (
        ('members only', 'Only members of the Heavymeta Collective can do this, and this node\'s account is not a member.'),
        ('publisher slot limit reached', 'This node already has as many pin requests open as the pinning service allows. Cancel one, or wait for one to finish.'),
    )

    def _plain_contract_error(self, error):
        text = str(error)
        for marker, plain in self.CONTRACT_REFUSALS:
            if marker in text:
                return plain
        return error

    def _contract_tx(self, func, *args, **kwargs):
        """Simulate, sign, submit and wait for one contract call.

        Returns (outcome, tx). tx is None if the call failed before submission.
        """
        call_result = self._safe_contract_call(func, *args, **kwargs)
        if not call_result['success']:
            return {'status': 'failed', 'hash': None, 'error': self._plain_contract_error(call_result['error'])}, None

        tx = call_result['result']
        try:
            return self._submit_and_wait(tx), tx
        except Exception as e:
            return {'status': 'failed', 'hash': None, 'error': str(e)}, tx

    def _transaction_record(self, outcome, logo):
        """The transaction summary the dashboard displays."""
        record = {
            'hash': outcome['hash'],
            'successful': outcome['status'] == 'success',
            'pending': outcome['status'] == 'pending',
            'transaction_url': None,
            'logo': logo,
        }
        if outcome['hash']:
            record['transaction_url'] = self.block_explorer + self.transaction_path + outcome['hash']
        if not record['successful']:
            record['error'] = outcome['error']
        return record

    def _call_failure(self, outcome):
        return {'success': False, 'error': outcome['error'], 'pending': outcome['status'] == 'pending', 'hash': outcome['hash']}

    # -------- PENDING TRANSACTIONS --------
    # A transaction that was accepted but not confirmed while we waited may
    # still land. What it was for is written down so the node's records can be
    # completed (or the attempt forgotten) once the network has decided.

    def _pending_insert(self, record):
        self._open_db()
        self.pending_tx.insert(record)
        self.db.close()

    def _pending_records(self):
        self._open_db()
        records = self.pending_tx.all()
        self.db.close()
        return records

    def _pending_forget(self, tx_hash):
        self._open_db()
        self.pending_tx.remove(Query().hash == tx_hash)
        self.db.close()

    def _remember_pending(self, kind, tx_hash, **context):
        if not tx_hash:
            return
        try:
            self._pending_insert({'hash': tx_hash, 'kind': kind, 'context': context, 'submitted': time.time()})
        except Exception as e:
            print(f'Could not record pending transaction {tx_hash}: {e}')

    def pending_transaction(self, kind, **context):
        """The unresolved transaction of this kind (and context), if any."""
        for record in self._pending_records():
            if record['kind'] == kind and all(record['context'].get(k) == v for k, v in context.items()):
                return record
        return None

    def _pending_notice(self, record, what):
        return (f"{what} was already submitted in transaction {record['hash']} and is still "
                "being confirmed. Wait a minute and try again.")

    def _transaction_return_value(self, response):
        meta = stellar_xdr.TransactionMeta.from_xdr(response.result_meta_xdr)
        body = meta.v4 or meta.v3
        return body.soroban_meta.return_value

    def _apply_confirmed(self, record, response):
        kind, context = record['kind'], record['context']
        if kind == 'pin_create':
            slot_id = scval.to_native(self._transaction_return_value(response))
            self._record_pin(context['cid'], slot_id, context['pin_qty'], context['offer_price'])
        elif kind == 'pin_cancel':
            self._clear_pin(context['cid'])
        elif kind == 'file_token_deploy':
            address = scval.from_address(self._transaction_return_value(response)).address
            self.update_file_contract_id(context['cid'], address, mint_pending=True)
            self.add_file_token_to_toml(context['name'], context['cid'])
        elif kind == 'file_token_mint':
            self.file_mint_landed(context['cid'], context['token_id'])
        elif kind == 'node_token_deploy':
            self.node_contract = scval.from_address(self._transaction_return_value(response)).address

    def reconcile_pending_transactions(self):
        """Ask the network about every transaction we lost track of and finish
        (or drop) its bookkeeping. Returns the records still unresolved."""
        try:
            records = self._pending_records()
        except Exception as e:
            print(f'Could not read pending transactions: {e}')
            return []

        unresolved = []
        for record in records:
            try:
                response = self.soroban_server.get_transaction(record['hash'])
            except Exception as e:
                print(f"Could not check transaction {record['hash']}: {e}")
                unresolved.append(record)
                continue

            resolved = False
            if response.status == soroban_rpc.GetTransactionStatus.SUCCESS:
                try:
                    self._apply_confirmed(record, response)
                    resolved = True
                except Exception as e:
                    print(f"Could not apply confirmed transaction {record['hash']}: {e}")
            elif response.status != soroban_rpc.GetTransactionStatus.NOT_FOUND:
                resolved = True

            if resolved or time.time() - record['submitted'] > PENDING_TX_MAX_AGE:
                self._pending_forget(record['hash'])
            else:
                unresolved.append(record)
        return unresolved

    def join_collective(self):
        outcome, tx = self._contract_tx(
            self.hvym_collective.join,
            caller=self.stellar_keypair.public_key,
            source=self.stellar_keypair.public_key,
            signer=self.stellar_keypair
        )
        if outcome['status'] != 'success':
            return self._call_failure(outcome)

        try:
            return {'success': True, 'result': tx.result()}
        except Exception:
            return {'success': True, 'result': None}

    def is_member(self):
        tx = self.hvym_collective.is_member(self.stellar_keypair.public_key)
        return tx.result()
    
    def deploy_node_token(self, name, descriptor):
        outcome, tx = self._contract_tx(
            self.hvym_collective.deploy_node_token,
            caller=self.stellar_keypair.public_key,
            name=self._to_bytes(name),
            descriptor=self._to_bytes(descriptor),
            source=self.stellar_keypair.public_key,
            signer=self.stellar_keypair
        )
        if outcome['status'] == 'pending':
            self._remember_pending('node_token_deploy', outcome['hash'])
        if outcome['status'] != 'success':
            return self._call_failure(outcome)

        return self._deployed_address(tx, outcome)

    def _deployed_address(self, tx, outcome):
        # A transaction hash is not a contract address: never store one as such.
        try:
            return {'success': True, 'address': tx.result().address}
        except Exception as e:
            return {'success': False, 'hash': outcome['hash'], 'error': f"Contract deployed in transaction {outcome['hash']} but its address could not be read: {e}"}

    def deploy_ipfs_token(self, name, ipfs_hash, file_type, gateways, ipns_hash=None):
        # Handle ipns_hash - convert to bytes or None (treat "NONE" as None)
        ipns_hash_val = self._to_bytes(ipns_hash) if ipns_hash and ipns_hash != "NONE" else None

        outcome, tx = self._contract_tx(
            self.hvym_collective.deploy_ipfs_token,
            caller=self.stellar_keypair.public_key,
            name=self._to_bytes(name),
            ipfs_hash=self._to_bytes(ipfs_hash),
            file_type=self._to_bytes(file_type),
            gateways=self._to_bytes(gateways),
            ipns_hash=ipns_hash_val,
            source=self.stellar_keypair.public_key,
            signer=self.stellar_keypair
        )
        if outcome['status'] == 'pending':
            self._remember_pending('file_token_deploy', outcome['hash'], cid=ipfs_hash, name=name)
        if outcome['status'] != 'success':
            return self._call_failure(outcome)

        # Bookkeeping must not turn a confirmed deployment into a reported failure.
        try:
            if self.opus_available:
                self.update_opus_balance()
            self.add_file_token_to_toml(name, ipfs_hash)
        except Exception as e:
            print(f'Post-deploy bookkeeping failed: {e}')

        return self._deployed_address(tx, outcome)

    def publish_file(self, ipfs_hash):
        outcome, tx = self._contract_tx(
            self.hvym_collective.publish_file,
            caller=self.stellar_keypair.public_key,
            publisher=self._to_bytes(self.stellar_25519_keypair.public_key()),
            ipfs_hash=self._to_bytes(ipfs_hash),
            source=self.stellar_keypair.public_key,
            signer=self.stellar_keypair
        )
        return self._transaction_record(outcome, self.stellar_logo)

    def publish_encrypted_file(self, recipient, ipfs_hash):
        outcome, tx = self._contract_tx(
            self.hvym_collective.publish_encrypted_share,
            caller=self.stellar_keypair.public_key,
            publisher=self._to_bytes(self.stellar_25519_keypair.public_key()),
            recipient=self._to_bytes(recipient),
            ipfs_hash=self._to_bytes(ipfs_hash),
            source=self.stellar_keypair.public_key,
            signer=self.stellar_keypair
        )
        return self._transaction_record(outcome, self.stellar_logo)

    # -------- PIN SERVICE METHODS --------

    def get_pin_service_info(self):
        try:
            pin_fee = self.pin_service.pin_fee().result()
            min_offer = self.pin_service.min_offer_price().result()
            min_qty = self.pin_service.min_pin_qty().result()
            max_cyc = self.pin_service.max_cycles().result()
            available = self.pin_service.has_available_slots().result()
            epoch = self.pin_service.current_epoch().result()
            return {
                'success': True,
                'pin_fee': pin_fee, 'min_offer_price': min_offer,
                'min_pin_qty': min_qty, 'max_cycles': max_cyc,
                'has_available_slots': available, 'current_epoch': epoch
            }
        except Exception as e:
            return {'success': False, 'error': str(e)}

    def create_pin_request(self, cid, filename, offer_price, pin_qty):
        transaction = {'hash': None, 'successful': False, 'transaction_url': None, 'logo': self.stellar_logo}

        # A request that timed out earlier may have landed: paying twice for
        # the same pin is worse than asking the owner to wait.
        self.reconcile_pending_transactions()
        waiting = self.pending_transaction('pin_create', cid=cid)
        if waiting:
            transaction['error'] = self._pending_notice(waiting, 'A pin request for this file')
            return transaction
        if self._file_is_pinned(cid):
            transaction['error'] = 'This file already has an active pin request.'
            return transaction

        # Pre-check XLM balance
        try:
            info = self.get_pin_service_info()
            if not info['success']:
                transaction['error'] = info['error']
                return transaction
            pin_fee = info['pin_fee']
            total_cost = (offer_price * pin_qty) + pin_fee
            balance_stroops = self.xlm_to_stroops(self.stellar_xlm_balance())
            if balance_stroops < total_cost:
                transaction['error'] = f'Insufficient XLM balance. Need {self.stroops_to_xlm(total_cost):.2f} XLM.'
                return transaction
        except Exception as e:
            transaction['error'] = f'Balance check failed: {str(e)}'
            return transaction

        outcome, tx = self._contract_tx(
            self.pin_service.create_pin,
            caller=self.stellar_keypair.public_key,
            cid=self._to_bytes(cid),
            filename=self._to_bytes(filename),
            gateway=self._to_bytes(self.gateway_host or self.url_host),
            offer_price=offer_price,
            pin_qty=pin_qty,
            source=self.stellar_keypair.public_key,
            signer=self.stellar_keypair
        )
        transaction = self._transaction_record(outcome, self.stellar_logo)
        if transaction['pending']:
            self._remember_pending('pin_create', outcome['hash'], cid=cid, pin_qty=pin_qty, offer_price=offer_price)
        if not transaction['successful']:
            return transaction

        try:
            slot_id = tx.result()
        except Exception:
            slot_id = None

        self._record_pin(cid, slot_id, pin_qty, offer_price)
        transaction['slot_id'] = slot_id
        return transaction

    def _file_is_pinned(self, cid):
        self._open_db()
        record = self.file_book.get(Query().CID == cid)
        self.db.close()
        return bool(record and record.get('Pinned') and record.get('PinSlotId') is not None)

    def _record_pin(self, cid, slot_id, pin_qty, offer_price):
        self._open_db()
        file = Query()
        self.file_book.update({
            'Pinned': True, 'PinSlotId': slot_id,
            'PinQty': pin_qty, 'PinsRemaining': pin_qty,
            'PinOfferPrice': offer_price
        }, file.CID == cid)
        self.db.close()

    def _clear_pin(self, cid):
        self._open_db()
        file = Query()
        self.file_book.update({
            'Pinned': False, 'PinSlotId': None,
            'PinQty': 0, 'PinsRemaining': 0,
            'PinOfferPrice': 0
        }, file.CID == cid)
        self.db.close()

    def cancel_pin_request(self, cid):
        transaction = {'hash': None, 'successful': False, 'transaction_url': None, 'logo': self.stellar_logo}

        # Look up PinSlotId from file_book
        self._open_db()
        file = Query()
        file_data = self.file_book.get(file.CID == cid)
        self.db.close()

        # Slot ids start at 0, so only a missing id means "no request".
        if not file_data or file_data.get('PinSlotId') is None:
            transaction['error'] = 'No active pin request found for this file.'
            return transaction

        slot_id = file_data['PinSlotId']

        outcome, tx = self._contract_tx(
            self.pin_service.cancel_pin,
            caller=self.stellar_keypair.public_key,
            slot_id=slot_id,
            source=self.stellar_keypair.public_key,
            signer=self.stellar_keypair
        )
        transaction = self._transaction_record(outcome, self.stellar_logo)
        if transaction['pending']:
            self._remember_pending('pin_cancel', outcome['hash'], cid=cid)
        if not transaction['successful']:
            return transaction

        self._clear_pin(cid)
        return transaction

    def refresh_pin_status(self, cid):
        self._open_db()
        file = Query()
        file_data = self.file_book.get(file.CID == cid)
        self.db.close()

        if not file_data or file_data.get('PinSlotId') is None:
            return file_data

        slot_id = file_data['PinSlotId']

        try:
            slot_data = self.pin_service.get_slot(slot_id).result()
            pins_remaining = slot_data.pins_remaining if hasattr(slot_data, 'pins_remaining') else slot_data.get('pins_remaining', 0)
            self._open_db()
            file = Query()
            self.file_book.update({
                'PinsRemaining': pins_remaining
            }, file.CID == cid)
            file_data = self.file_book.get(file.CID == cid)
            self.db.close()
        except Exception as e:
            print(f'Pin status refresh for {cid}: {e}')
            # Slot no longer exists on-chain
            if file_data.get('PinsRemaining', 0) > 0:
                # Expired or force-cleared - reset pin fields
                self._open_db()
                file = Query()
                self.file_book.update({
                    'Pinned': False, 'PinSlotId': None,
                    'PinQty': 0, 'PinsRemaining': 0,
                    'PinOfferPrice': 0
                }, file.CID == cid)
                file_data = self.file_book.get(file.CID == cid)
                self.db.close()
            # else: PinsRemaining == 0 means fully claimed, keep Pinned=True

        return file_data

    def refresh_all_pin_statuses(self):
        if not self.pinning_available:
            return
        self._open_db()
        file = Query()
        pinned_files = self.file_book.search((file.Pinned == True) & (file.PinSlotId != None))
        self.db.close()

        for f in pinned_files:
            self.refresh_pin_status(f['CID'])

    # -------- END PIN SERVICE METHODS --------

    def add_file_token_to_toml(self, name, cid):
        token_img = os.path.join(self.url_host, 'static', 'file_token.png')
        self.stellar_toml.new_currency(code=f'HVYMFILE_{name}', name=name, issuer=self.stellar_keypair.public_key, display_decimals=0, desc=cid, image=token_img, conditions='This file is owned by the issuer.')
    
    def ipfs_token_balance(self, token_id):
         token = self._bind_ipfs_token(token_id)
         return self._token_balance(token) / 10

    def _file_token_result(self, cid, token, transaction):
        """Wrap a file-token transaction and refresh the file's balance if it landed."""
        if not transaction['successful']:
            return {'success': False, 'tx': transaction, 'error': transaction.get('error')}

        current_balance = self._token_balance(token)
        if current_balance is not None:
            self.update_file_balance(cid, current_balance)
        return {'success': True, 'tx': transaction}

    def ipfs_token_mint(self, cid, token_id, recieving_address, amount):
        token = self._bind_ipfs_token(token_id)
        transaction = self._token_mint(token, recieving_address, amount, self.stellar_logo, True)
        if transaction['pending']:
            self._remember_pending('file_token_mint', transaction['hash'], cid=cid, token_id=token_id)
        return self._file_token_result(cid, token, transaction)

    def file_mint_landed(self, cid, token_id):
        """True if an earlier, unconfirmed mint for this file did reach the ledger.

        Lets tokenizing be retried after a timeout without minting twice.
        """
        token = self._bind_ipfs_token(token_id)
        current_balance = self._token_balance(token)
        if not current_balance:
            return False
        self.update_file_balance(cid, current_balance)
        self.set_file_mint_pending(cid, False)
        return True

    def ipfs_custodial_mint(self, cid, token_id, amount):
        return self.ipfs_token_mint(cid, token_id, self.stellar_keypair.public_key, amount)
    
    def ipfs_token_send(self, cid, token_id, recieving_address, amount):
        token = self._bind_ipfs_token(token_id)
        transaction = self._token_send(token, recieving_address, amount, self.stellar_logo, False)
        return self._file_token_result(cid, token, transaction)

    def _bind_ipfs_token(self, token_id):
         return IPFS_Token(token_id, self.soroban_rpc_url, self.NETWORK_PASSPHRASE)
    
    def _token_balance(self, token):
        call_result = self._safe_contract_call(
            token.balance,
            id=self.stellar_keypair.public_key,
            source=self.stellar_keypair.public_key,
            signer=self.stellar_keypair
        )
        if not call_result['success']:
            print(f"Error in _token_balance: {call_result['error']}")
            return None
        try:
            tx = call_result['result']
            return tx.result()
        except Exception as e:
            print(f'Error in _token_balance tx: {e}')
            return None
    
    def _token_send(self, token, recieving_address, amount, logo, convert_to_stroops=True):
        if convert_to_stroops:
            amount = amount * 10**7

        outcome, tx = self._contract_tx(
            token.transfer,
            from_=self.stellar_keypair.public_key,
            to_muxed=recieving_address,
            amount=amount,
            source=self.stellar_keypair.public_key,
            signer=self.stellar_keypair
        )
        return self._transaction_record(outcome, logo)

    def _token_mint(self, token, recieving_address, amount, logo, file_token= False):
        if not file_token:
            amount = amount * 10**7

        outcome, tx = self._contract_tx(
            token.mint,
            recieving_address,
            amount,
            source=self.stellar_keypair.public_key,
            signer=self.stellar_keypair
        )
        return self._transaction_record(outcome, logo)

    def _token_symbol(self, token):
        call_result = self._safe_contract_call(
            token.symbol,
            source=self.stellar_keypair.public_key,
            signer=self.stellar_keypair
        )
        if not call_result['success']:
            print(f"Error in _token_symbol: {call_result['error']}")
            return None
        try:
            tx = call_result['result']
            return tx.result()
        except Exception as e:
            print(f'Error in _token_symbol tx: {e}')
            return None
    
    def _initialize_token_book_data(self, read_balances=True):
        xlm_balance = self.stellar_xlm_balance() if read_balances else 0
        opus_balance = self.opus_balance() if read_balances and self.opus_available else 0

        xlm_data = {'Name': 'xlm', 'TokenId': self.XLM_ID, 'Balance': xlm_balance, 'Logo': self.stellar_logo}
        opus_data = {'Name': 'opus', 'TokenId': self.OPUS_ID, 'Balance': opus_balance, 'Logo': self.opus_logo}
        self._open_db()
        self.token_book.insert(xlm_data)
        self.token_book.insert(opus_data)
        self.db.close()
    
    def _shown_tokens(self, tokens):
        """The balances the owner is shown: OPUS only while it is in use."""
        if self.opus_available:
            return tokens
        return [t for t in tokens if t.get('TokenId') != self.OPUS_ID and t.get('Name') != 'opus']

    def _update_token_book_balance(self, token_id, balance):
        self._open_db()
        token = Query()
        self.token_book.update({'Balance': balance}, token.TokenId == token_id)
        all_token_info = self.token_book.all()
        self.db.close()

        return all_token_info
    
    def _get_token_book_balance(self, token_id):
        balance = None
        self._open_db()
        token = Query()
        data = self.token_book.get(token.TokenId == token_id)
        if data != None:
            balance = data['Balance']
        self.db.close()

        return balance
    
    def _custom_qr_code(self, data, cntrImg, out_url, back_color=HVYM_BG_RGB, front_color=HVYM_FG_RGB):
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_H,
            box_size=10,
            border=4,
        )
        qr.add_data(data)
        qr.make(fit=True)
        img = qr.make_image(image_factory=StyledPilImage, 
            module_drawer=RoundedModuleDrawer(),
            color_mask=SolidFillColorMask(back_color=back_color, front_color=front_color),
            embeded_image_path=cntrImg)
        # Ensure directory exists before saving the image
        if not os.path.exists(os.path.dirname(out_url)):
            try:
                os.makedirs(os.path.dirname(out_url))
            except OSError as exc:  # Guard against race condition
                raise
        
        img.save(out_url)
        
        return out_url
    
    def _wallet_qr_files(self):
        return [
            ('stellar_logo.png', 'stellar_wallet_qr.png', STELLAR_BG_RGB, STELLAR_FG_RGB),
            ('opus.png', 'opus_wallet_qr.png', OPUS_BG_RGB, OPUS_FG_RGB),
        ]

    def _write_wallet_qr_codes(self):
        for logo, out, back, front in self._wallet_qr_files():
            self._custom_qr_code(
                self.stellar_keypair.public_key,
                os.path.join(self.static_path, logo),
                os.path.join(self.static_path, out),
                back, front)

    def _ensure_wallet_qr_codes(self):
        """The QR images are generated files; an upgrade that replaces the
        code directory removes them, so recreate any that are missing."""
        try:
            if any(not os.path.exists(os.path.join(self.static_path, out)) for _, out, _, _ in self._wallet_qr_files()):
                self._write_wallet_qr_codes()
        except Exception as e:
            print(f'Could not write wallet QR codes: {e}')

    def stellar_toml_file(self):
        return os.path.join(self.toml_dir, 'stellar.toml')

    def _stellar_public_key(self):
        if self.stellar_keypair is not None:
            return self.stellar_keypair.public_key
        try:
            self._open_db()
            record = self.stellar_book.get(doc_id=1)
            self.db.close()
        except Exception:
            return None
        return record['pub'] if record else None

    def public_url(self):
        """Where the public reaches this node, or None while it only has a
        local address. Never the admin address."""
        host = getattr(self, 'gateway_host', None) or self.url_host
        if not host:
            return None
        host = str(host).split('://')[-1].strip('/')
        name = host.rsplit(':', 1)[0] if host.count(':') == 1 else host
        if name in ('localhost', '127.0.0.1', '0.0.0.0', '[::1]', '::1'):
            return None
        return 'https://' + host

    def load_stellar_toml(self, stale_org_urls=()):
        """Open (or create) this node's stellar.toml and bring the parts the
        node is the authority on up to date: network, account, and the
        organisation block while it is still unset."""
        os.makedirs(self.toml_dir, exist_ok=True)
        account = self._stellar_public_key()
        accounts = [account] if account else []
        documentation = {
            'ORG_NAME': self.node_name,
            'ORG_DBA': 'Pintheon Node',
            'ORG_URL': self.public_url(),
            'ORG_OFFICIAL_EMAIL': 'hi@pintheon.com',
            'ORG_SUPPORT_EMAIL': 'support@pintheon.com',
            'ORG_TWITTER': '@pintheon',
            'ORG_DESCRIPTION': self.node_descriptor,
        }
        generator = self.TOML_GEN(file_path=self.toml_dir)
        generator.sync(documentation, self.version, self.NETWORK_PASSPHRASE, accounts, stale_org_urls)
        return generator

    def _create_shared_secret(self, b64_pub, server_priv):
        pem_string = self.pem_format(b64_pub)
        pub_key = serialization.load_pem_public_key(pem_string.encode('utf-8'), default_backend())
        shared_secret = server_priv.exchange(ec.ECDH(), pub_key)
        return base64.b64encode(shared_secret).decode('utf-8')
    
    def _create_root_token(self):
        self.root_token = Macaroon(
            location='',
            identifier='PINTHEON_GENERATOR',
            key=self.generate_shared_node_secret()
        ).serialize()
        self._open_db()
        token = Query()
        self.node_keys.update({'root_token': self.root_token}, token.id == 'NODE_KEYS')
        self.db.close()
        self._seal_node_key()

    def _create_auth_token(self):
        mac = Macaroon(
            location='',
            identifier='PINTHEON_AUTH',
            key=self.generate_shared_session_secret(self._client_session_pub)
        )
        mac.add_first_party_caveat('nonce == '+self.auth_nonce)
        mac.add_first_party_caveat('time < '+ str(self.session_ends))

        self.auth_token  = mac.serialize()

    def _create_stellar_keypair_from_seed(self, seed, look_up=True):
         print('create stellar keypair')
         self.stellar_keypair = Keypair.from_secret(seed)
         self.stellar_25519_keypair = Stellar25519KeyPair(self.stellar_keypair)

         keypair = { 'name': self.node_name, 'pub': self.stellar_keypair.public_key, 'priv_sealed': self._seal(self.stellar_keypair.secret), '25519_pub' : self.stellar_25519_keypair.public_key() }
         self._open_db()
         # One node, one account: a retried setup replaces the earlier attempt.
         self.stellar_book.truncate()
         self.stellar_book.insert(keypair)
         self.db.close()

         if not look_up:
            # An account the node has just made up is not on the network yet.
            self.stellar_account = None
            return

         try:
            self.stellar_account = self.stellar_server.accounts().account_id(self.stellar_keypair.public_key).call()
            for balance in self.stellar_account['balances']:
                print(f"Type: {balance['asset_type']}, Balance: {balance['balance']}")
         except Exception as e:
            print("Insufficient balance: "+str(e))
         

    def _load_stellar_keypair(self):
         print('load stellar keypair')
         self._open_db()
         keypair = self.stellar_book.get(doc_id=1)
         self.db.close()
         self.stellar_keypair = Keypair.from_secret(self._unseal(keypair['priv_sealed']))
         self.stellar_25519_keypair = Stellar25519KeyPair(self.stellar_keypair)
         self._ensure_wallet_qr_codes()
         
         try:
            self.stellar_account = self.stellar_server.accounts().account_id(self.stellar_keypair.public_key).call()
            for balance in self.stellar_account['balances']:
                print(f"Type: {balance['asset_type']}, Balance: {balance['balance']}")
         except Exception as e:
            print("Insufficient balance: "+str(e))

    def stellar_set_home_domain(self, domain):
        try:
            # Load the issuer account from Horizon
            account = self.stellar_server.load_account(account_id=self.stellar_keypair.public_key)

            # Build the transaction to set home_domain
            transaction = (
                TransactionBuilder(
                    source_account=account,
                    network_passphrase=self.NETWORK_PASSPHRASE,
                    base_fee=self.BASE_FEE,
                )
                .append_set_options_op(home_domain=domain)
                .set_timeout(60)
                .build()
            )

            # Sign with the issuer account
            transaction.sign(self.stellar_keypair)

            # Submit to the network
            response = self.stellar_server.submit_transaction(transaction)
            return {'success': True, 'result': response}
            
        except Exception as e:
            error_info = {
                'error': str(e),
                'type': type(e).__name__,
                'account': self.stellar_keypair.public_key,
                'domain': domain
            }
            return {'success': False, 'error': error_info}
        

    def stellar_xlm_balance(self):
        xlm_balance = 0
        try:
            self.stellar_account = self.stellar_server.accounts().account_id(self.stellar_keypair.public_key).call()
        except NotFoundError:
            # An account that has never been funded does not exist on the network.
            self.stellar_account = None
            return 0
        for balance in self.stellar_account['balances']:
            if balance['asset_type'] == 'native':
                xlm_balance = balance['balance']
                xlm_balance = float("{:.2f}".format(float(xlm_balance)))

        return xlm_balance

    def stellar_account_balances(self):
        self.stellar_account = self.stellar_server.accounts().account_id(self.stellar_keypair.public_key).call()
        return self.stellar_account['balances']
    
    def update_xlm_balance(self):
        balance = self.stellar_xlm_balance()
        if balance != None:
            self._update_token_book_balance(self.XLM_ID, balance)
    
    def stellar_set_logos(self, light_logo, dark_logo):
        self.stellar_logo_light = light_logo
        self.stellar_logo_dark = dark_logo
        self.stellar_logo = self.stellar_logo_light
        self._update_customization()

    def xlm_to_stroops(self, xlm_amount):
        return int(xlm_amount * 10_000_000)

    def stroops_to_xlm(self, stroops):
        return stroops / 10_000_000.0
    
    def stellar_shared_archive(self, file, receiver_pub, work_dir):
        """Seal an uploaded file for one receiver, in work_dir, and return the
        archive's path. The file goes from disk to disk: it is never held in
        memory whole."""
        # The name comes from the uploader: keep only its last component so
        # it cannot point outside the directory.
        safe_name = os.path.basename(file.filename.replace('\\', '/')) or 'file'
        original_path = os.path.join(work_dir, safe_name)
        encrypted_path = os.path.join(work_dir, f"{safe_name}.7z")
        sharedKey = StellarSharedKey(self.stellar_25519_keypair, receiver_pub)

        file.save(original_path)
        with py7zr.SevenZipFile(encrypted_path, 'w', password=sharedKey.hash_of_shared_secret()) as archive:
            archive.write(original_path, os.path.basename(original_path))
        os.remove(original_path)

        return encrypted_path

    @property
    def do_initialize(self):
        self._update_node_data(None, self._dirs.appname, self._dirs.appauthor, self.node_contract)
        self._update_state_data()
        self._update_customization()
        return True

    @property
    def create_new_node(self):
        print('creating new node...')
        self._open_vault_with_node_key()
        # Without a launch token the node makes its own account. It holds
        # nothing yet, so nothing is asked of the network until the owner
        # funds it and turns network features on.
        self._defer_network = self._seed is None
        seed = Keypair.random().secret if self._defer_network else self._seed
        self._create_stellar_keypair_from_seed(seed, look_up=not self._defer_network)

        if self._defer_network or (self.stellar_account != None and self.stellar_xlm_balance() >= self.XLM_REQUIRED_START_BALANCE):
            self._create_root_token()
            self._update_state_data()
            self._initialize_token_book_data(read_balances=not self._defer_network)
            self._update_customization()
            self.active_page = 'establish'
            self.logged_in = True
            self._write_wallet_qr_codes()
            return True
        else:
            self._write_wallet_qr_codes()
            return False
    
    @property
    def reset_init(self):
        print('resetting node...')
        self.active_page = 'new_node'
        return True
        
    @property
    def on_established(self):
        print('established!!')
        self.view_components = 'dashboard'
        self.active_page = 'authorize'
        self.is_established = True
        self._update_state_data()
        self._update_customization()
        self.stellar_toml.add_account(public_key=self.stellar_keypair.public_key)
        return True
    
    @property
    def activated(self):
        print('activated!!')
        self._update_state_data()
        return True
    
    @property
    def on_resume_state(self):
        print('state_resumed!!')
        self.view_components = 'dashboard'
        self.active_page = 'authorize'
        node_keys = self._get_node_keys()
        node_data = self._get_node_data()
        customization = self._get_customization()
        self.node_pub = node_keys['pub']
        # The node key stays sealed; it is not needed again after setup.
        self.node_priv = None
        self.root_token = node_keys['root_token']
        self._client_node_pub = node_keys['client_pub']
        self.node_name = node_data['node_name']
        self.logo_url = node_data['logo_url']
        self.node_descriptor = node_data['node_descriptor']
        self.node_contract = node_data['node_contract']
        self.url_host = node_data['url_host']
        if self.DEBUG:
            self.url_host = DEBUG_URL_HOST
        self._derive_gateway_host()
        self.node_contract = node_data['node_contract']
        self.root_token = node_data['root_token']
        self.theme = customization['current_theme']
        self.bg_img = customization['bg_img']
        self.stellar_logo = customization['logo']
        self.opus_logo = customization['opus_logo']
        self.boros_logo = customization['boros_logo']
        self.homepage_type = customization['homepage_type']
        self.homepage_hash = customization['homepage_hash']
        self._update_state_data()
        self._update_customization()
        self._update_node_data(self.logo_url, self.node_name, self.node_descriptor, self.node_contract)
        # Ensure stellar_toml is reinitialized on resume
        if self.TOML_GEN is not None:
            self.stellar_toml = self.load_stellar_toml()
        return True

    def do_redeem(self):
        print('redeem')

    def on_redeemed(self):
        print('redeemed')

    @property
    def do_handle_file(self):
        print('handle file!!')
            
    @property
    def on_file_handled(self):
        print('file handled!!')

    def update_node_data(self):
        print('Update node data...')
        self._open_db()
        data = { 'id': 'NODE_DATA', 'node_name':self.node_name, 'logo_url':self.logo_url, 'node_descriptor':self.node_descriptor, 'url_host':self.url_host, 'node_contract':self.node_contract, 'master_key':self.master_key, 'root_token': self.root_token }
        self._update_table_doc(self.node_data, data)
        #print(self.node_data.all())
        self.db.close()
        return data

    def _new_keypair(self):
        priv = ec.generate_private_key(ec.SECP256R1(), default_backend())
        bytes = priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        pub = bytes.decode('utf-8').replace('\n', '\\n')
        
        return { 'pub': pub, 'priv': priv }
    
    def serialize_private_key(self, private_key):
        return private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ).decode('utf-8')
    
    def deserialize_private_key(self, serialized_key):
        return serialization.load_pem_private_key(
            serialized_key.encode('utf-8'),
            password=None,
            backend=default_backend()
        )
    
    def _update_state_data(self):
        self._open_db()
        data = { 'id': 'SAVED_STATE', 'current_state':str(self.state), 'established': self.is_established }
        self._update_table_doc(self.state_data, data)
        self.db.close()

    def _update_customization(self):
        self._open_db()
        if self.theme == 2:
            self.stellar_logo = self.stellar_logo_dark
        else:
            self.stellar_logo = self.stellar_logo_light

        data = { 'id': 'CUSTOMIZATION', 'current_theme': self.theme, 'themes': self.themes, 'homepage_type': self.homepage_type, 'homepage_types': self.homepage_types, 'homepage_hash': self.homepage_hash, 'bg_img': self.bg_img, 'logo': self.stellar_logo, 'opus_logo': self.opus_logo, 'boros_logo': self.boros_logo }
        self._update_table_doc(self.customization, data)
        self.db.close()

    def _get_customization(self):
        result = None
        self._open_db()
        file = Query()
        record = self.customization.get(file.id == 'CUSTOMIZATION')
        if record != None:
            result = record
        self.db.close()
        return result

    def _update_node_data(self, logo_url, name, descriptor, node_contract):
        self.logo_url = logo_url
        self.node_name = name
        self.node_descriptor = descriptor
        self.node_contract = node_contract
        self.update_node_data()

    def _initialize_db(self):
        self._open_db()
        self.db.close()

    def _update_table_doc(self, table, data, id=1):
        if not table.contains(doc_id=id):
            table.insert(data)
        else:
            table.update(data)

    @staticmethod
    def _keep_private(path, mode=0o600):
        """Close a file or directory to other users. Best effort: a path the
        node does not own (or a platform without these modes) is left as is."""
        try:
            if os.path.exists(path):
                os.chmod(path, mode)
        except OSError:
            pass

    def _open_db(self):
        created = not os.path.exists(self.db_path)
        self.db = TinyDB(encryption_key=self.master_key, path=self.db_path, storage=tae.EncryptedJSONStorage)
        if created:
            self._keep_private(self.db_path)
        self.state_data = self.db.table('state_data')
        self.node_data = self.db.table('node_data')
        self.node_keys = self.db.table('node_keys')
        self.customization = self.db.table('customization')
        self.file_book= self.db.table('file_book')
        self.peer_book= self.db.table('peer_book')
        self.stellar_book= self.db.table('stellar_book')
        self.token_book= self.db.table('token_book')
        self.namespaces= self.db.table('namespaces')
        self.pending_tx = self.db.table('pending_tx')

    def _get_node_data(self):
        result = None
        self._open_db()
        file = Query()
        record = self.node_data.get(file.id == 'NODE_DATA')
        if record != None:
            result = record
        self.db.close()
        return result

    def _get_node_keys(self):
        result = None
        self._open_db()
        file = Query()
        record = self.node_keys.get(file.id == 'NODE_KEYS')
        if record != None:
            result = record
        self.db.close()
        return result

    def _get_saved_state(self):
        result = None
        self._open_db()
        file = Query()
        record = self.state_data.get(file.id == 'SAVED_STATE')
        if record != None:
            self.is_established = record['established']
            result = record['current_state']
        self.db.close()
        return result
    
    def _get_saved_established_state(self):
        result = False
        if os.path.isfile(self.db_path):
            self._open_db()
            file = Query()
            record = self.state_data.get(file.id == 'SAVED_STATE')
            if record != None:
                result = record['established']
            self.db.close()
        self.is_established = result
        return result

    def get_customization(self):
        result = None
        self._open_db()
        result = self.customization.all()[0]
        self.db.close()

        return result
    
    def update_customization(self):
        self._update_customization()

    def _open_wallet(self):
        print('open wallet')

    def _safe_ipns_key(self, key):
        # Remove any characters that are not lowercase letters, digits or hyphens/periods
        key = re.sub('[^a-z0-9.-]', '', key)
        
        # If the string starts with a period or hyphen, remove it
        if key[0] in '-.':
            key = key[1:]
            
        # Truncate the string to max allowed length (253 - 1 for '.')
        return key[:253-1] + '.' if len(key) > 253 else key

    def _ipfs_post(self, url, **kwargs):
        """POST to the Kubo RPC API; None if the daemon cannot be reached."""
        try:
            return requests.post(url, timeout=IPFS_API_TIMEOUT, **kwargs)
        except requests.exceptions.RequestException as e:
            print(f'IPFS daemon unreachable: {e}')
            return None

    def get_stats(self, stat_type):
        url = f'{self.ipfs_endpoint}/stats/{stat_type}?'
        response = self._ipfs_post(url)

        #return requests.post(url)
        # print('stat res : ',response.json())
        # print(response.text)
        if response is not None and response.status_code == 200:
                return response
        else:
                return None
        
    def get_peer_id(self):
        url = f'{self.ipfs_endpoint}/config?arg=Identity.PeerID'
        response = self._ipfs_post(url)

        #return requests.post(url)
        # print(response)
        # print(response.text)
        if response is not None and response.status_code == 200:
                return response
        else:
                return None
        
    def pin_cid_to_ipfs(self, cid):
        # print('pin_cid_to_ipfs')
        pin_url = f'{self.ipfs_endpoint}/pin/add?arg={cid}'
        # print(pin_url)

        response = requests.post(pin_url, timeout=IPFS_API_TIMEOUT)

        if response.status_code == 200:
                pin_data = response.json()
                # print(pin_data)
                return pin_data['Pins'][0]
                # Handle successful pinning response if necessary
        else:
                # Handle pinning failure if necessary
                print(response.text)
                return None
        
    def _mfs_remove(self, mfs_path):
        response = self._ipfs_post(f'{self.ipfs_endpoint}/files/rm', params={'arg': mfs_path, 'force': 'true'})
        return response is not None and response.status_code == 200

    def _collect_garbage(self):
        try:
            requests.post(f'{self.ipfs_endpoint}/repo/gc', timeout=IPFS_GC_TIMEOUT)
        except requests.exceptions.RequestException as e:
            print(f'IPFS garbage collection did not finish: {e}')

    def _collect_garbage_in_background(self):
        # Collection walks the whole repo and can take minutes; the caller only
        # needs the file gone from the node's records, not the space back yet.
        threading.Thread(target=self._collect_garbage, daemon=True).start()

    def remove_file_from_ipfs(self, cid):
        """Unpin a file, drop it from its directory and from the file list.
        Returns the remaining file records, or None if IPFS refused."""
        self._open_db()
        record = self.file_book.get(Query().CID == cid)
        self.db.close()

        response = self._ipfs_post(f'{self.ipfs_endpoint}/pin/rm', params={'arg': cid, 'recursive': 'true'})
        if response is None:
            return None
        if response.status_code != 200 and 'not pinned' not in response.text:
            return None

        # A copy in a directory keeps the blocks alive and stays published, so
        # take it out and republish the directory without it.
        directory = (record or {}).get('Directory') or '/'
        if record and directory != '/':
            if self._mfs_remove(directory.rstrip('/') + '/' + record['Name']):
                self._auto_publish_directory_to_ipns(directory)

        if cid == self.homepage_hash:
            self.homepage_hash = 'none'
            self.update_customization()

        self._open_db()
        self.file_book.remove(Query().CID == cid)
        all_file_info = self.file_book.all()
        self.db.close()

        self._collect_garbage_in_background()
        return all_file_info

    def get_files(self):
        self._open_db()
        all_file_info = self.file_book.all()
        self.db.close()

        return all_file_info

    def get_pinned_files_data(self):
        """Return pinned file inventory with node metadata.

        Used by CID Hunter (via /api/pinned_files) to discover
        which CIDs to verify on the network.
        """
        address = None
        if self.stellar_keypair is not None:
            address = self.stellar_keypair.public_key

        peer_id = None
        try:
            peer_id_response = self.get_peer_id()
            if peer_id_response is not None:
                peer_id = peer_id_response.json()['Value']
        except Exception:
            pass

        network = 'testnet' if self.use_testnet else 'mainnet'

        self._open_db()
        all_files = self.file_book.all()
        self.db.close()

        pinned = [f for f in all_files if f.get('Pinned', False)]

        files = [
            {
                'cid': f.get('CID', ''),
                'name': f.get('Name', ''),
                'content_type': f.get('Type', ''),
                'size': f.get('Size', 0),
                'pinned': True,
                'slot_id': f.get('PinSlotId'),
                'pin_qty': f.get('PinQty', 0),
                'pins_remaining': f.get('PinsRemaining', 0),
                'offer_price': f.get('PinOfferPrice', 0),
                'encrypted': f.get('Encrypted', False),
                'directory': f.get('Directory', '/'),
                'contract_id': f.get('ContractID', ''),
            }
            for f in pinned
        ]

        return {
            'node_address': address,
            'peer_id': peer_id,
            'gateway': self.gateway_host or self.url_host,
            'network': network,
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'files': files,
        }

    def get_file_list(self):
        url = f'{self.ipfs_endpoint}/files/ls'
        response = self._ipfs_post(url)

        #return requests.post(url)
        if response is not None and response.status_code == 200:
                return response
        else:
                return None

    def create_mfs_directory(self, path):
        """Create an MFS directory at the given path."""
        if not path.startswith('/'):
            path = '/' + path
        url = f'{self.ipfs_endpoint}/files/mkdir'
        params = {'arg': path, 'parents': 'true'}
        response = requests.post(url, params=params, timeout=IPFS_API_TIMEOUT)
        return response.status_code == 200

    # Directories of nodes that were set aside; never listed as this node's own.
    MFS_SET_ASIDE = '/.set-aside'

    def _mfs_move(self, source, target):
        response = self._ipfs_post(f'{self.ipfs_endpoint}/files/mv', params=[('arg', source), ('arg', target)])
        return response is not None and response.status_code == 200

    def set_mfs_aside(self, stamp):
        """Move everything in MFS out of the way of a new node. All or
        nothing: returns False, with MFS as it was, if any of it fails."""
        if self.FAKE_IPFS:
            return True
        response = self._ipfs_post(f'{self.ipfs_endpoint}/files/ls', params={'arg': '/'})
        if response is None or response.status_code != 200:
            return False
        names = [e['Name'] for e in response.json().get('Entries') or [] if '/' + e['Name'] != self.MFS_SET_ASIDE]
        if not names:
            return True
        folder = f'{self.MFS_SET_ASIDE}/{stamp}'
        made = self._ipfs_post(f'{self.ipfs_endpoint}/files/mkdir', params={'arg': folder, 'parents': 'true'})
        if made is None or made.status_code != 200:
            return False
        moved = []
        for name in names:
            if not self._mfs_move('/' + name, f'{folder}/{name}'):
                for done in moved:
                    self._mfs_move(f'{folder}/{done}', '/' + done)
                return False
            moved.append(name)
        return True

    def account_summary(self):
        """The node's address and XLM balance, which are public, for someone
        who is not logged in. The balance is None if it cannot be read."""
        record = self._stellar_record()
        address = record.get('pub') if record else None
        if not address:
            return None, None
        try:
            account = self.stellar_server.accounts().account_id(address).call()
        except NotFoundError:
            return address, 0
        except Exception as e:
            print(f'Balance lookup failed: {e}')
            return address, None
        return address, next((float(b['balance']) for b in account['balances'] if b['asset_type'] == 'native'), 0)

    def list_mfs_directories(self, path='/'):
        """List directories in MFS at the given path."""
        url = f'{self.ipfs_endpoint}/files/ls'
        params = {'arg': path, 'long': 'true'}
        response = requests.post(url, params=params, timeout=IPFS_API_TIMEOUT)
        if response.status_code == 200:
            data = response.json()
            entries = data.get('Entries', []) or []
            dirs = [{'Name': e.get('Name'), 'Path': path.rstrip('/') + '/' + e.get('Name')} for e in entries if e.get('Type') == 1]
            dirs = [d for d in dirs if d['Path'] != self.MFS_SET_ASIDE]
            return dirs
        return []

    def copy_to_mfs(self, cid, mfs_path):
        """Copy an IPFS CID to an MFS path."""
        if not mfs_path.startswith('/'):
            mfs_path = '/' + mfs_path
        url = f'{self.ipfs_endpoint}/files/cp'
        params = [('arg', f'/ipfs/{cid}'), ('arg', mfs_path)]
        response = requests.post(url, params=params, timeout=IPFS_API_TIMEOUT)
        return response.status_code == 200

    def get_mfs_cid(self, path='/'):
        """Get the CID (hash) of an MFS path."""
        if not path.startswith('/'):
            path = '/' + path
        url = f'{self.ipfs_endpoint}/files/stat'
        params = {'arg': path}
        response = requests.post(url, params=params, timeout=IPFS_API_TIMEOUT)
        if response.status_code == 200:
            data = response.json()
            return data.get('Hash')
        return None

    def create_ipns_key(self, name, key_type='ed25519'):
        """
        Create a new IPNS key with the given name.

        Args:
            name: Name for the key (will be sanitized)
            key_type: Key type - 'ed25519' (default) or 'rsa'

        Returns:
            dict with 'Name' and 'Id' (the IPNS hash), or None on failure
        """
        safe_name = self._safe_ipns_key(name.lower())
        url = f'{self.ipfs_endpoint}/key/gen'
        params = {'arg': safe_name, 'type': key_type}
        response = requests.post(url, params=params, timeout=IPFS_API_TIMEOUT)
        if response.status_code == 200:
            return response.json()
        return None

    def list_ipns_keys(self):
        """List all IPNS keys on this node."""
        url = f'{self.ipfs_endpoint}/key/list'
        response = requests.post(url, timeout=IPFS_API_TIMEOUT)
        if response.status_code == 200:
            data = response.json()
            return data.get('Keys', [])
        return []

    def get_ipns_key(self, name):
        """Get an IPNS key by name, returns dict with 'Name' and 'Id' or None."""
        safe_name = self._safe_ipns_key(name.lower())
        keys = self.list_ipns_keys()
        for key in keys:
            if key.get('Name') == safe_name:
                return key
        return None

    def publish_mfs_to_ipns(self, mfs_path='/', key_name=None):
        """
        Publish an MFS directory to IPNS.

        Args:
            mfs_path: The MFS path to publish (default: root)
            key_name: IPNS key name to publish under (default: 'self')

        Returns:
            dict with 'Name' (IPNS hash) and 'Value' (IPFS path), or None on failure
        """
        cid = self.get_mfs_cid(mfs_path)
        if not cid:
            print(f"Failed to get CID for MFS path: {mfs_path}")
            return None

        url = f'{self.ipfs_endpoint}/name/publish'
        params = {'arg': f'/ipfs/{cid}'}
        if key_name:
            params['key'] = self._safe_ipns_key(key_name.lower())
        else:
            params['key'] = 'self'

        response = requests.post(url, params=params, timeout=IPFS_API_TIMEOUT)
        if response.status_code == 200:
            result = response.json()
            # Store in namespaces table
            self._open_db()
            self.namespaces.insert({
                'ipns_name': result.get('Name'),
                'ipfs_path': result.get('Value'),
                'mfs_path': mfs_path,
                'key_name': key_name or 'self',
                'timestamp': datetime.now().isoformat()
            })
            self.db.close()
            return result
        return None

    def _update_subscriber_directory_toml(self, subscriber_pub, ipns_hash):
        """Update stellar.toml with subscriber's IPNS directory mapping.

        Adds or updates the [SUBSCRIBER_DIRECTORIES] section so that
        subscribers can discover their IPNS directory by reading the
        node's public /.well-known/stellar.toml endpoint.

        Args:
            subscriber_pub: Subscriber's Stellar 25519 public key (directory name)
            ipns_hash: IPNS key ID (k51qzi5...)
        """
        toml_path = self.stellar_toml_file()
        try:
            if os.path.exists(toml_path):
                with open(toml_path, 'r') as f:
                    data = toml.load(f)
            else:
                data = {}

            if 'SUBSCRIBER_DIRECTORIES' not in data:
                data['SUBSCRIBER_DIRECTORIES'] = {}

            data['SUBSCRIBER_DIRECTORIES'][subscriber_pub] = ipns_hash

            with open(toml_path, 'w') as f:
                toml.dump(data, f)

            print(f"Updated stellar.toml: {subscriber_pub[:20]}... -> {ipns_hash}")
        except Exception as e:
            print(f"Error updating stellar.toml: {e}")

    def _auto_publish_directory_to_ipns(self, mfs_directory):
        """
        Auto-publish an MFS directory to IPNS.
        Creates an IPNS key named after the directory if it doesn't exist.
        Updates stellar.toml with the subscriber → IPNS mapping.

        Args:
            mfs_directory: The MFS directory path to publish
        """
        # Normalize directory name for use as IPNS key
        key_name = mfs_directory.strip('/').replace('/', '_')
        if not key_name:
            key_name = 'root'

        # Check if key exists, create if not
        existing_key = self.get_ipns_key(key_name)
        if not existing_key:
            print(f"Creating IPNS key for directory: {key_name}")
            created_key = self.create_ipns_key(key_name)
            if not created_key:
                print(f"Failed to create IPNS key: {key_name}")
                return None

        # Publish the directory to IPNS
        result = self.publish_mfs_to_ipns(mfs_directory, key_name)
        if result:
            ipns_hash = result.get('Name')
            print(f"Published {mfs_directory} to IPNS: {ipns_hash}")

            # Update stellar.toml with subscriber directory mapping
            # The MFS directory name IS the subscriber's public key
            subscriber_pub = mfs_directory.strip('/')
            if ipns_hash and subscriber_pub:
                self._update_subscriber_directory_toml(subscriber_pub, ipns_hash)
        else:
            print(f"Failed to publish {mfs_directory} to IPNS")
        return result

    def get_directory_ipns_hash(self, mfs_directory):
        """
        Get the IPNS hash for an MFS directory.

        Args:
            mfs_directory: The MFS directory path

        Returns:
            The IPNS hash (key ID) or None if no key exists for this directory
        """
        key_name = mfs_directory.strip('/').replace('/', '_')
        if not key_name:
            key_name = 'root'
        key = self.get_ipns_key(key_name)
        if key:
            return key.get('Id')
        return None

    def get_ipns_url(self, ipns_hash, file_name=None, gateway=None):
        """
        Construct an IPNS URL for accessing content.

        Args:
            ipns_hash: The IPNS hash (key ID)
            file_name: Optional file name to append to the path
            gateway: The IPFS gateway to use (default: this node's gateway)

        Returns:
            The full IPNS URL
        """
        if not ipns_hash:
            return None
        if not gateway:
            gateway = f'https://{self.gateway_host}' if self.gateway_host else 'https://localhost:9998'
        base_url = f'{gateway}/ipns/{ipns_hash}'
        if file_name:
            return f'{base_url}/{file_name}'
        return base_url

    def get_peer_list(self):
        url = f'{self.ipfs_endpoint}/bootstrap/list'
        response = self._ipfs_post(url)

        if response is not None and response.status_code == 200:
                return response
        else:
                return None

    def file_name_exists(self, file_name, file_type):
        result = False
        self._open_db()
        file = Query()
        record = self.file_book.get(file.Name == file_name)

        if record != None:
            result = True

        self.db.close()

        return result
    
    def file_hash_exists(self, cid, file_type):
        result = False
        self._open_db()
        file = Query()
        record = self.file_book.get((file.CID == cid) & (file.Type == file_type))

        if record != None:
            result = True

        self.db.close()

        return result
    
    def is_html_file(self, cid):
        result = False
        self._open_db()
        file = Query()
        record = self.file_book.get((file.CID == cid) & (file.Type == 'text/html'))

        if record != None :
            result = True

        self.db.close()

        return result

    def update_file_as_logo(self, file_name):
        self._open_db()
        file = Query()
        record = self.file_book.get(file.Name == file_name)

        if record != None and record['IsLogo'] == False:
            self.file_book.update({'IsLogo': False})
            self.file_book.update({'IsLogo': True}, file.Name == file_name)

        all_file_info = self.file_book.all()
        self.db.close()

        return all_file_info
    
    def update_file_as_bg_img(self, file_name):
        self._open_db()
        file = Query()
        record = self.file_book.get(file.Name == file_name)

        if record != None and record['IsBgImg'] == False:
            self.file_book.update({'IsBgImg': False})
            self.file_book.update({'IsBgImg': True}, file.Name == file_name)

        all_file_info = self.file_book.all()
        self.db.close()

        return all_file_info
    
    def remove_file_as_bg_img(self):
        self._open_db()
        self.file_book.update({'IsBgImg': False})
        all_file_info = self.file_book.all()
        self.db.close()

        return all_file_info
    
    def file_data_from_cid(self, cid):
        self._open_db()
        file = Query()
        file_data = self.file_book.get(file.CID==cid)
        self.db.close()

        return file_data
    
    def set_file_mint_pending(self, cid, pending):
        self._open_db()
        file = Query()
        self.file_book.update({'MintPending': pending}, file.CID == cid)
        self.db.close()

    def update_file_contract_id(self, cid, contract_id, mint_pending=False):
        self._open_db()
        file = Query()
        self.file_book.update({'ContractID': contract_id, 'MintPending': mint_pending}, file.CID == cid)
        all_file_info = self.file_book.all()
        self.db.close()

        return all_file_info
    
    def update_file_balance(self, cid, balance):
        self._open_db()
        file = Query()
        self.file_book.update({'Balance': balance}, file.CID == cid)
        all_file_info = self.file_book.all()
        self.db.close()

        return all_file_info

    def update_file_ipns_hashes(self):
        """
        Update IPNSHash for all files based on their directory.
        Useful for backfilling existing files that were uploaded before IPNS tracking was added.
        """
        self._open_db()
        all_files = self.file_book.all()
        self.db.close()

        updated = 0
        for file_record in all_files:
            directory = file_record.get('Directory', '/')
            if directory and directory != '/':
                ipns_hash = self.get_directory_ipns_hash(directory)
                if ipns_hash:
                    self._open_db()
                    file = Query()
                    self.file_book.update({'IPNSHash': ipns_hash}, file.CID == file_record['CID'])
                    self.db.close()
                    updated += 1

        return updated

    def all_file_info(self):
        self._open_db()
        all_file_info = self.file_book.all()
        self.db.close()

        return all_file_info
    
    def read_file(self, cid, limit=2 * 1024 * 1024):
        """The start of a file this node holds, as bytes. None if it cannot be
        read: the node never goes to the network for it."""
        if self.FAKE_IPFS:
            return None
        response = self._ipfs_post(f'{self.ipfs_endpoint}/cat', params={'arg': cid, 'length': limit, 'offline': 'true'})
        if response is None or response.status_code != 200:
            return None
        return response.content

    def ipfs_repo_stats(self):
        url = f'{self.ipfs_endpoint}/repo/stat?size-only=false&human=true'
        response = self._ipfs_post(url)

        if response is not None and response.status_code == 200:
                return response
        else:
                return None

    @staticmethod
    def _multipart(parts):
        """A multipart body for Kubo's /add, produced piece by piece so that a
        large file is passed along as it is read and never held whole.

        parts: (file name, source) pairs, a source being bytes, a Path, or an
        open binary file. Returns (headers, body)."""
        boundary = uuid.uuid4().hex

        def pieces(source):
            if isinstance(source, (bytes, bytearray)):
                yield bytes(source)
            elif isinstance(source, Path):
                with open(source, 'rb') as handle:
                    yield from iter(lambda: handle.read(UPLOAD_CHUNK), b'')
            else:
                yield from iter(lambda: source.read(UPLOAD_CHUNK), b'')

        def body():
            for name, source in parts:
                # The same part headers requests itself would write.
                field = RequestField(name='file', data=b'', filename=name)
                field.make_multipart(content_type='application/octet-stream')
                yield ('--' + boundary + '\r\n' + field.render_headers()).encode('utf-8')
                yield from pieces(source)
                yield b'\r\n'
            yield ('--' + boundary + '--\r\n').encode('ascii')

        return {'Content-Type': 'multipart/form-data; boundary=' + boundary}, body()

    def add_file_to_ipfs(self, file_name, file_type, file_data, is_logo=False, is_bg_img=False, encrypted=False, receiver_pub=None, return_file_info=False, mfs_directory=None, auto_publish_ipns=True):
        if self.FAKE_IPFS:
            return self.create_fake_ipfs_data()
        else:
            url = f'{self.ipfs_endpoint}/add'

            # file_data may be bytes or an open file; either way it is streamed.
            if isinstance(file_data, str):
                file_data = file_data.encode('utf-8')
            headers, body = self._multipart([(file_name, file_data)])

            params = {
                'quiet': 'false',
                'quieter': 'false',
                'silent': 'false',
                'progress': 'false',
                'trickle': 'false',
                'only-hash': 'false',
                'wrap-with-directory': 'false',
                'chunker': 'size-262144',
                'raw-leaves': 'false',
                'nocopy': 'false',
                'fscache': 'false',
                'cid-version': '0',
                'hash': 'sha2-256',
                'inline': 'false',
                'inline-limit': '32',
                'pin': 'true'
            }

            response = requests.post(url, data=body, headers=headers, params=params, timeout=IPFS_UPLOAD_TIMEOUT)

            if response.status_code == 200:
                ipfs_data = response.json()
                # print('ipfs res : ',ipfs_data)
                cid = self.pin_cid_to_ipfs(ipfs_data['Hash'])
                if cid != None:
                    # Copy to MFS directory if specified
                    directory = mfs_directory if mfs_directory else '/'
                    ipns_hash = None
                    if mfs_directory:
                        mfs_file_path = mfs_directory.rstrip('/') + '/' + file_name
                        self.copy_to_mfs(cid, mfs_file_path)

                        # Auto-publish directory to IPNS if enabled
                        if auto_publish_ipns:
                            ipns_result = self._auto_publish_directory_to_ipns(mfs_directory)
                            if ipns_result:
                                ipns_hash = ipns_result.get('Name')
                    file_info = {'Name':ipfs_data['Name'], 'Type': file_type, 'Encrypted': encrypted, 'Hash':ipfs_data['Hash'], 'CID':cid, 'ContractID': "", 'Size':ipfs_data['Size'], 'IsLogo':is_logo, 'IsBgImg': is_bg_img, 'Balance': 0, 'ReceiverPub':receiver_pub, 'Directory': directory, 'IPNSHash': ipns_hash, 'Pinned': False, 'PinSlotId': None, 'PinQty': 0, 'PinsRemaining': 0, 'PinOfferPrice': 0}
                    self._open_db()

                    if is_logo:
                        self.file_book.update({'IsLogo': False})

                    if is_bg_img:
                        self.file_book.update({'IsBgImg': False})

                    file = Query()
                    record = self.file_book.get(file.CID == cid)

                    if record != None:
                        self.file_book.update(file_info, file.CID == cid)
                    else:
                        self.file_book.insert(file_info)

                    all_file_info = self.file_book.all()
                    self.db.close()

                    result = all_file_info
                    if return_file_info == True:
                        result = ipfs_data

                    return result
            else:
                return None
        
    def create_fake_ipfs_data(self):
        names = ['test1.png', 'test2.png', 'test3.png']
        types = ['image/png', 'text/html', 'image/png']
        logo = [False, True, False]
        bg_img = [False, False, False]

        idx = 0
        self._open_db()
        File = Query()
        for hash in FAKE_IPFS_FILES:
            self.file_book.remove(File.CID == hash)
            file_info = {'Name':names[idx], 'Type': types[idx], 'Encrypted': False, 'Hash':hash, 'CID':hash, 'ContractID': "", 'Size':1.0, 'IsLogo':logo[idx], 'IsBgImg': bg_img[idx], 'Balance': 0, 'ReceiverPub':None, 'Directory': '/', 'IPNSHash': None, 'Pinned': False, 'PinSlotId': None, 'PinQty': 0, 'PinsRemaining': 0, 'PinOfferPrice': 0}
            self.file_book.insert(file_info)
            idx+=1
        all_file_info = self.file_book.all()
        self.db.close()

        return all_file_info

    
    def add_cid_to_ipns(self, cid, name=None):
        url = f'{self.ipfs_endpoint}/name/publish?arg={cid}&key=self'
        if name != None:
            url = f'{self.ipfs_endpoint}/name/publish?arg={cid}&key={self._safe_ipns_key(name)}'
        response = requests.post(url, timeout=IPFS_API_TIMEOUT)

        if response.status_code == 200:
            ipns_data = response.json()
            self._open_db()
            self.namespaces.insert(ipns_data)
            all_file_info = self.file_book.all()
            self.db.close()

            return all_file_info
        
        else:
            return None

    
        
    def resolve_ipns(self, name):
        url = f'{self.ipfs_endpoint}/name/resolve?arg={name}'
        response = requests.post(url, timeout=IPFS_API_TIMEOUT)
        if response.status_code == 200:
            return response.json()
        else:
            return None
        
    def upload_folder_to_ipfs(self, folder_path):
        """Add a local folder to IPFS as one wrapped directory.

        Returns {'directory_hash': ..., 'files': [...]} or None on failure.
        """
        if self.FAKE_IPFS:
            fake = self.create_fake_ipfs_data()
            return {'directory_hash': FAKE_IPFS_FILE1, 'files': fake}

        url = f'{self.ipfs_endpoint}/add'
        parts = []
        for root, dirs, file_names in os.walk(folder_path):
            for file_name in file_names:
                file_path = os.path.join(root, file_name)
                rel_path = os.path.relpath(file_path, folder_path).replace(os.sep, '/')
                parts.append((rel_path, Path(file_path)))     # read from disk as it is sent
        if not parts:
            return None

        params = {
            'wrap-with-directory': 'true',
            'chunker': 'size-262144',
            'cid-version': '0',
            'hash': 'sha2-256',
            'pin': 'true'
        }
        try:
            headers, body = self._multipart(parts)
            response = requests.post(url, data=body, headers=headers, params=params, timeout=IPFS_UPLOAD_TIMEOUT)
        except requests.exceptions.RequestException as e:
            print(f'IPFS daemon unreachable: {e}')
            return None
        if response.status_code != 200:
            return None

        # /add answers with one JSON object per line; the wrapping directory
        # is the entry with an empty name.
        entries = [json.loads(line) for line in response.text.splitlines() if line.strip()]
        directory = next((e for e in entries if e.get('Name', '') == ''), None)
        if directory is None:
            return None

        cid = self.pin_cid_to_ipfs(directory['Hash'])
        if cid is None:
            return None

        record = {'Name': os.path.basename(os.path.normpath(folder_path)), 'Type': 'directory', 'Encrypted': False, 'Hash': directory['Hash'], 'CID': cid, 'ContractID': "", 'Size': directory.get('Size', 0), 'IsLogo': False, 'IsBgImg': False, 'Balance': 0, 'ReceiverPub': None, 'Directory': '/', 'IPNSHash': None, 'Pinned': False, 'PinSlotId': None, 'PinQty': 0, 'PinsRemaining': 0, 'PinOfferPrice': 0}
        self._open_db()
        file = Query()
        if self.file_book.get(file.CID == cid) != None:
            self.file_book.update(record, file.CID == cid)
        else:
            self.file_book.insert(record)
        self.db.close()

        return {'directory_hash': cid, 'files': [e for e in entries if e.get('Name', '') != '']}

    def get_dashboard_data(self):
        # Settle anything that timed out earlier before reporting the node's state
        self.reconcile_pending_transactions()

        # Ensure hosts are just hostnames, not full URLs
        def _strip_protocol(h):
            if h and '://' in h:
                from urllib.parse import urlparse
                return urlparse(h).netloc
            return h

        host = _strip_protocol(self.url_host)
        gateway = _strip_protocol(self.gateway_host)

        address = None
        key_25519 = None
        if self.stellar_keypair != None:
            address = self.stellar_keypair.public_key
        if self.stellar_25519_keypair != None:
            key_25519 = self.stellar_25519_keypair.public_key()

        result = {'name': self.node_name, 'descriptor':self.node_descriptor, 'address': address, '25519_pub': key_25519, 'logo': self.logo_url, 'host': host, 'gateway': gateway, 'customization': None, 'token_info': None, 'stats': None, 'repo': None, 'nonce': self.auth_nonce, 'stats':None, 'file_list':None, 'peer_id': None, 'expires': str(self.session_ends), 'authorized': True, 'transaction_data': None, 'version': os.environ.get('PINTHEON_VERSION') or 'unknown'}
        result['network_features'] = self.network_features
        result['xlm_required'] = self.XLM_REQUIRED_START_BALANCE
        result['pinning_available'] = self.pinning_available
        result['opus_available'] = self.opus_available
        # Refresh pin statuses from on-chain state before reading files
        try:
            self.refresh_all_pin_statuses()
        except Exception as e:
            print(f'Pin status refresh failed: {e}')
        if self.FAKE_IPFS:
            #If FAKE IPFS we just create dummy ipfs data
            stats = {'RateIn': 1000, 'RateOut':1000, 'TotalIn': 1000, 'TotalOut': 1000}
            repo = {'RepoSize': "0.1", 'StorageMax':"9000", 'usedPercentage': 0.01}
            self._open_db()
            files_list = self.file_book.all()
            customization = self.customization.all()
            token_info = self.token_book.all()
            self.db.close()
            result['customization'] = customization[0]
            result['token_info'] = self._shown_tokens(token_info)
            result['repo'] = repo
            result['file_list'] = files_list
            result['peer_id'] = 'FAKE-PEER-ID'
            result['directory_list'] = []
        else:
            self._open_db()
            repo_response = self.ipfs_repo_stats()
            files_list = self.file_book.all()
            customization = self.customization.all()
            token_info = self.token_book.all()
            peer_id_response = self.get_peer_id()
            self.db.close()


            if repo_response is not None:
                repo = repo_response.json()
                repo['RepoSize'] = repo['RepoSize'] / (1024 * 1024)
                repo['StorageMax'] = repo['StorageMax'] / (1024 * 1024)
                repo['usedPercentage'] = (repo['RepoSize'] / repo['StorageMax']) * 100
                repo['RepoSize'] = f"{repo['RepoSize']:.2f}"
                repo['StorageMax'] = f"{repo['StorageMax']:.2f}"
                
                del repo['RepoPath']
                del repo['Version']
                result['repo'] = repo
            else:
                # IPFS daemon unreachable: keep the dashboard usable
                result['repo'] = {'RepoSize': "0.00", 'StorageMax': "0.00", 'usedPercentage': 0}


            if customization != None:
                result['customization'] = customization[0]

            if token_info != None:
                result['token_info'] = self._shown_tokens(token_info)

            if files_list != None:
                result['file_list'] = files_list

            if peer_id_response is not None:
                result['peer_id'] = peer_id_response.json()['Value']

            # Build directory list with IPNS info
            try:
                directories = self.list_mfs_directories('/')
                dir_list = []
                for d in directories:
                    ipns_hash = self.get_directory_ipns_hash(d['Name'])
                    dir_cid = self.get_mfs_cid(d['Path'])
                    file_count = len([f for f in files_list if f.get('Directory', '/').strip('/') == d['Name']]) if files_list else 0
                    dir_list.append({
                        'name': d['Name'],
                        'path': d['Path'],
                        'ipns_hash': ipns_hash,
                        'cid': dir_cid,
                        'file_count': file_count,
                    })
                result['directory_list'] = dir_list
            except Exception as e:
                print(f'Directory list fetch failed: {e}')
                result['directory_list'] = []

        return result

    def get_settings_data(self):
        result = {'peer_id':None, 'peer_list':None}
        self._open_db()
        peer_id_response = self.get_peer_id()
        peers = self.peer_book.all()
        self.db.close()

        if peer_id_response is not None:
                result['peer_id'] = peer_id_response.json()['Value']

        result['peer_list'] = peers

        return result