"""The node's secrets are sealed with a key only the keystore holder can derive."""

import base64
import json

import pytest
from cryptography.fernet import Fernet
from stellar_sdk import Keypair

import pintheonMachine
from conftest import Client, RealMachine, login


def _blank(tmp_path):
    machine = RealMachine.__new__(RealMachine)
    machine.master_key = base64.b64encode(Fernet.generate_key()).decode('utf-8')
    machine.db_path = str(tmp_path / 'enc_db.json')
    machine._vault_key = None
    machine.node_priv = None
    machine.node_pub = None
    machine.session_pub = None
    machine._client_node_pub = None
    machine.stellar_keypair = None
    machine.stellar_25519_keypair = None
    machine.stellar_account = None
    machine.stellar_server = None
    machine.node_name = 'node'
    machine.static_path = str(tmp_path)
    return machine


def _set_up_node(tmp_path, owner, seed):
    """The parts of /new_node that create and store secrets."""
    machine = _blank(tmp_path)
    machine.new_node()
    machine.set_client_node_pub(owner.pub)
    machine._open_vault_with_node_key()
    machine._create_stellar_keypair_from_seed(seed)
    machine._create_root_token()
    return machine


def _restart(tmp_path, before):
    machine = _blank(tmp_path)
    machine.master_key = before.master_key
    machine.node_pub = before.node_pub
    return machine


def _everything_on_disk(machine):
    machine._open_db()
    dump = json.dumps({name: machine.db.table(name).all() for name in machine.db.tables()})
    machine.db.close()
    return dump


def test_secrets_are_not_readable_from_the_database(tmp_path):
    owner, seed = Client(), Keypair.random().secret
    machine = _set_up_node(tmp_path, owner, seed)

    stored = _everything_on_disk(machine)

    assert seed not in stored
    assert 'PRIVATE KEY' not in stored
    assert '"priv"' not in stored
    assert machine.is_sealed()


def test_restarted_node_is_locked_until_the_keystore_key_is_presented(tmp_path):
    owner, seed = Client(), Keypair.random().secret
    machine = _restart(tmp_path, _set_up_node(tmp_path, owner, seed))

    assert not machine.is_unlocked()
    with pytest.raises(pintheonMachine.NodeLockedError):
        machine._load_stellar_keypair()

    assert not machine.unlock(Client().vault_key(machine))       # someone else's keystore
    assert not machine.unlock('not base64!')
    assert not machine.is_unlocked()

    assert machine.unlock(owner.vault_key(machine))
    machine._load_stellar_keypair()
    assert machine.stellar_keypair.secret == seed


def test_unlocked_node_still_rejects_a_wrong_key(tmp_path):
    owner, seed = Client(), Keypair.random().secret
    machine = _restart(tmp_path, _set_up_node(tmp_path, owner, seed))
    assert machine.unlock(owner.vault_key(machine))

    assert not machine.unlock(Client().vault_key(machine))
    assert machine.unlock(owner.vault_key(machine))


def test_retried_setup_replaces_the_stored_account(tmp_path):
    owner = Client()
    machine = _set_up_node(tmp_path, owner, Keypair.random().secret)
    second = Keypair.random().secret

    machine._create_stellar_keypair_from_seed(second)
    restarted = _restart(tmp_path, machine)
    restarted.unlock(owner.vault_key(restarted))
    restarted._load_stellar_keypair()

    assert restarted.stellar_keypair.secret == second


def test_login_needs_the_vault_key_as_well_as_the_proof(app_module, machine, new_browser):
    browser, session = new_browser(), Client()
    response, body = login(browser, machine, session)
    assert response.status_code == 200 and machine.is_unlocked()

    machine.deauthorized()
    machine.end_session()
    machine._vault_key = None
    browser, session = new_browser(), Client()
    assert browser.get('/admin').status_code == 200
    body = {
        'token': session.session_token(machine),
        'client_pub': session.pub,
        'auth_token': machine.owner.keystore_proof(machine),
        'generator_pub': machine.owner.pub,
    }
    assert browser.post('/authorize', json=body).status_code == 400          # field missing
    body['vault_key'] = Client().vault_key(machine)
    assert browser.post('/authorize', json=body).status_code == 401          # wrong key
    assert not machine.logged_in and not machine.is_unlocked()
