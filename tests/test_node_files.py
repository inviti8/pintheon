"""The node's generated files (stellar.toml, wallet QR codes) and file removal."""

import os

import toml
from stellar_sdk import Keypair, Network

from StellarTomlGenerator import StellarTomlGenerator


TEMPLATE = '''VERSION = "0.0.1"
NETWORK_PASSPHRASE = "Test SDF Network ; September 2015"
ACCOUNTS = []

[DOCUMENTATION]
ORG_NAME = "Undefined"
ORG_URL = "https://pintheon.cloud"
'''


def _node(machine, tmp_path, network=Network.PUBLIC_NETWORK_PASSPHRASE):
    static = tmp_path / 'static'
    static.mkdir()
    machine.static_path = str(static)
    machine.toml_dir = str(tmp_path / 'data' / 'well-known')
    machine.TOML_GEN = StellarTomlGenerator
    machine.NETWORK_PASSPHRASE = network
    machine.version = '0.0.1'
    machine.node_name = 'My Node'
    machine.node_descriptor = 'A node'
    machine.url_host = 'https://node.example'
    machine.stellar_keypair = Keypair.random()
    return static


def _toml(machine):
    return toml.load(machine.stellar_toml_file())


def test_new_node_gets_its_own_details_not_the_shipped_template(machine, tmp_path):
    static = _node(machine, tmp_path)
    (static / 'stellar.toml').write_text(TEMPLATE)

    machine.load_stellar_toml()

    data = _toml(machine)
    assert data['NETWORK_PASSPHRASE'] == Network.PUBLIC_NETWORK_PASSPHRASE
    assert data['ACCOUNTS'] == [machine.stellar_keypair.public_key]
    assert data['DOCUMENTATION']['ORG_NAME'] == 'My Node'
    assert toml.loads(TEMPLATE) == toml.load(static / 'stellar.toml')   # code dir untouched


def test_reload_keeps_an_owner_supplied_organisation_block(machine, tmp_path):
    _node(machine, tmp_path)
    machine.load_stellar_toml()
    data = _toml(machine)
    data['DOCUMENTATION'] = {'ORG_NAME': 'Custom Org', 'ORG_URL': 'https://custom.example'}
    data['SUBSCRIBER_DIRECTORIES'] = {'SUB': 'k51xyz'}
    with open(machine.stellar_toml_file(), 'w') as f:
        toml.dump(data, f)

    machine.load_stellar_toml()

    data = _toml(machine)
    assert data['DOCUMENTATION'] == {'ORG_NAME': 'Custom Org', 'ORG_URL': 'https://custom.example'}
    assert data['SUBSCRIBER_DIRECTORIES'] == {'SUB': 'k51xyz'}


def test_subscriber_mapping_and_public_route_use_the_data_directory(app_module, machine, tmp_path):
    static = _node(machine, tmp_path)
    machine.stellar_toml = machine.load_stellar_toml()

    machine._update_subscriber_directory_toml('SUBPUB', 'k51new')

    assert not (static / 'stellar.toml').exists()
    response = app_module.app.test_client().get('/.well-known/stellar.toml')
    assert response.status_code == 200
    assert toml.loads(response.get_data(as_text=True))['SUBSCRIBER_DIRECTORIES'] == {'SUBPUB': 'k51new'}


def test_missing_wallet_qr_codes_are_recreated(machine, tmp_path):
    static = _node(machine, tmp_path)
    written = []
    machine._custom_qr_code = lambda data, logo, out, back, front: written.append((data, logo, out))

    machine._ensure_wallet_qr_codes()
    assert [os.path.basename(out) for _, _, out in written] == ['stellar_wallet_qr.png', 'opus_wallet_qr.png']
    assert all(os.path.dirname(out) == str(static) for _, _, out in written)

    for name in ('stellar_wallet_qr.png', 'opus_wallet_qr.png'):
        (static / name).write_bytes(b'png')
    written.clear()
    machine._ensure_wallet_qr_codes()
    assert written == []


class FakeResponse:
    def __init__(self, status_code=200, text='{}'):
        self.status_code = status_code
        self.text = text


class FakeBook:
    def __init__(self, records):
        self.records = records

    def get(self, cond):
        return next((r for r in self.records if cond(r)), None)

    def remove(self, cond):
        self.records[:] = [r for r in self.records if not cond(r)]

    def all(self):
        return list(self.records)


def _removal(machine, records, pin_rm=None):
    calls = []

    def post(url, **kwargs):
        op = url.split('/api/v0/')[-1]
        calls.append((op, (kwargs.get('params') or {}).get('arg')))
        if op == 'pin/rm' and pin_rm is not None:
            return pin_rm
        return FakeResponse()

    class Db:
        def close(self):
            pass

    machine.ipfs_endpoint = 'http://ipfs.test/api/v0'
    machine._ipfs_post = post
    machine.file_book = FakeBook(records)
    machine._open_db = lambda: None
    machine.db = Db()
    machine.homepage_hash = 'none'
    machine.update_customization = lambda: calls.append(('customization', None))
    machine._auto_publish_directory_to_ipns = lambda d: calls.append(('republish', d))
    machine._collect_garbage_in_background = lambda: calls.append(('gc', None))
    return calls


def test_remove_unpins_drops_the_directory_copy_and_republishes(machine):
    records = [
        {'CID': 'cid1', 'Name': 'a.txt', 'Directory': '/SUBPUB'},
        {'CID': 'cid2', 'Name': 'b.txt', 'Directory': '/'},
    ]
    calls = _removal(machine, records)

    remaining = machine.remove_file_from_ipfs('cid1')

    assert [r['CID'] for r in remaining] == ['cid2']
    assert calls == [('pin/rm', 'cid1'), ('files/rm', '/SUBPUB/a.txt'), ('republish', '/SUBPUB'), ('gc', None)]


def test_remove_root_file_does_not_touch_directories_and_clears_homepage(machine):
    calls = _removal(machine, [{'CID': 'cid2', 'Name': 'b.html', 'Directory': '/'}])
    machine.homepage_hash = 'cid2'

    assert machine.remove_file_from_ipfs('cid2') == []
    assert machine.homepage_hash == 'none'
    assert calls == [('pin/rm', 'cid2'), ('customization', None), ('gc', None)]


def test_remove_still_clears_the_record_when_ipfs_says_not_pinned(machine):
    calls = _removal(machine, [{'CID': 'cid3', 'Name': 'c.txt', 'Directory': '/'}],
                     pin_rm=FakeResponse(500, '{"Message":"not pinned or pinned indirectly"}'))

    assert machine.remove_file_from_ipfs('cid3') == []
    assert ('gc', None) in calls


def test_remove_keeps_the_record_when_ipfs_refuses(machine):
    records = [{'CID': 'cid4', 'Name': 'd.txt', 'Directory': '/'}]
    calls = _removal(machine, records, pin_rm=FakeResponse(500, '{"Message":"internal error"}'))

    assert machine.remove_file_from_ipfs('cid4') is None
    assert records and ('gc', None) not in calls


def test_published_address_is_public_never_the_admin_one(machine, tmp_path):
    _node(machine, tmp_path)

    # A node that only has a local address publishes none.
    machine.url_host, machine.gateway_host = '127.0.0.1:9999', '127.0.0.1:9998'
    machine.load_stellar_toml()
    assert 'ORG_URL' not in _toml(machine)['DOCUMENTATION']

    # A bare host written by an earlier version is corrected, not kept.
    data = _toml(machine)
    data['DOCUMENTATION']['ORG_URL'] = '127.0.0.1:9999'
    with open(machine.stellar_toml_file(), 'w') as f:
        toml.dump(data, f)
    machine.url_host = machine.gateway_host = 'node.example.org'
    machine.load_stellar_toml()
    assert _toml(machine)['DOCUMENTATION']['ORG_URL'] == 'https://node.example.org'

    # Moving to a new address updates it; an owner's own URL is left alone.
    machine.url_host = machine.gateway_host = 'new.example.org'
    machine.load_stellar_toml(stale_org_urls=['https://node.example.org'])
    assert _toml(machine)['DOCUMENTATION']['ORG_URL'] == 'https://new.example.org'

    data = _toml(machine)
    data['DOCUMENTATION']['ORG_URL'] = 'https://my-own-site.example'
    with open(machine.stellar_toml_file(), 'w') as f:
        toml.dump(data, f)
    machine.url_host = machine.gateway_host = 'third.example.org'
    machine.load_stellar_toml(stale_org_urls=['https://new.example.org'])
    assert _toml(machine)['DOCUMENTATION']['ORG_URL'] == 'https://my-own-site.example'
