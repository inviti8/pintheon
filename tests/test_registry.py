import os
from datetime import datetime, timedelta, timezone

import pytest

from nodedata import DataError
from nodedata import registry as reg
from nodedata.registry import Registry, allows_database, allows_files, clean_permissions

DB = '0123456789abcdef'
OTHER = 'fedcba9876543210'
CID = 'QmQmcxKsuTaSsdNn5eH86vWp8ajat3my5EdYwsemB1ii8f'


@pytest.fixture
def registry(tmp_path):
    return Registry(str(tmp_path / 'databases' / 'registry.sqlite'))


def test_a_key_is_shown_once_and_stored_only_as_a_hash(registry):
    record, secret = registry.create_key('Glasswing', {'files': 'write'})
    assert secret.startswith('pk_') and len(secret) == 46
    assert record['hint'] == secret[:7] and 'hash' not in record
    with open(registry.path, 'rb') as stored:
        assert secret.encode() not in stored.read()
    assert registry.check(secret)['name'] == 'Glasswing'
    assert registry.keys()[0]['last_used']
    _, second = registry.create_key('Agent', {})
    assert second != secret


def test_wrong_keys_are_refused(registry):
    _, secret = registry.create_key('App', {'files': 'read'})
    for bad in (None, '', 5, 'pk_', secret[:-1], secret + 'x', secret[:-1] + ('A' if secret[-1] != 'A' else 'B'), "pk_' OR 1=1 --"):
        assert registry.check(bad) is None


def test_an_expired_key_stops_working(registry, monkeypatch):
    _, secret = registry.create_key('Short', {'files': 'read'}, expires_hours=1)
    assert registry.check(secret)
    later = datetime.now(timezone.utc) + timedelta(hours=2)
    monkeypatch.setattr(reg, '_now', lambda: later)
    assert registry.check(secret) is None
    for bad in ('soon', -1, 10 ** 9):
        with pytest.raises(DataError):
            registry.create_key('x', {}, expires_hours=bad)


def test_a_removed_key_stops_working(registry):
    record, secret = registry.create_key('App', {'files': 'read'})
    registry.remove_key(record['id'])
    assert registry.check(secret) is None and registry.keys() == []
    with pytest.raises(DataError):
        registry.remove_key(record['id'])


def test_permissions_default_to_nothing_and_reject_nonsense():
    assert clean_permissions(None) == {'files': 'none', 'databases': 'none', 'only': {}, 'create_databases': False, 'homepage': False}
    assert clean_permissions({'create_databases': 'yes'})['create_databases'] is False
    for bad in ({'files': 'all'}, {'databases': 'admin'}, {'only': {'../x': 'read'}}, {'only': {DB: 'owner'}}, {'only': [DB]}):
        with pytest.raises(DataError):
            clean_permissions(bad)


def test_levels(registry):
    key, _ = registry.create_key('Agent', {'files': 'read', 'databases': 'read', 'only': {DB: 'structure', OTHER: 'none'}})
    assert allows_files(key, 'read') and not allows_files(key, 'write')
    assert allows_database(key, DB, 'structure')
    assert not allows_database(key, OTHER, 'read')
    assert allows_database(key, 'a' * 16, 'read') and not allows_database(key, 'a' * 16, 'write')


def test_names_are_unique_and_grant_adds_one_database(registry):
    key, secret = registry.create_key('Agent', {})
    with pytest.raises(DataError):
        registry.create_key('agent', {})
    registry.grant(key['id'], DB, 'structure')
    assert allows_database(registry.check(secret), DB, 'structure')
    assert not allows_database(registry.check(secret), OTHER, 'read')


def test_links(registry):
    assert registry.links() == []
    registry.link('homepage', DB)
    registry.link(CID, DB)
    registry.link('homepage', OTHER)
    assert {(l['page'], l['database']) for l in registry.links()} == {('homepage', OTHER), (CID, DB)}
    assert [l['page'] for l in registry.links(DB)] == [CID]
    for bad in ('index.html', '../x', '', None, 'Qm123'):
        with pytest.raises(DataError):
            registry.link(bad, DB)
    with pytest.raises(DataError):
        registry.link('homepage', 'nope')
    registry.unlink(CID)
    with pytest.raises(DataError):
        registry.unlink(CID)


def test_deleting_a_database_drops_its_links_and_grants(registry):
    key, secret = registry.create_key('Agent', {'only': {DB: 'write', OTHER: 'read'}})
    registry.link('homepage', DB)
    registry.forget_database(DB)
    assert registry.links() == []
    assert registry.check(secret)['permissions']['only'] == {OTHER: 'read'}


def test_visitors_may_do_nothing_until_told(registry):
    registry.link('homepage', DB)
    assert registry.policies('homepage') == {}
    registry.set_policy('homepage', 3, see=True, add=True, see_columns=[5, '6', 5], add_columns=[7])
    assert registry.policies('homepage') == {3: {'see': True, 'add': True, 'see_columns': [5, 6], 'add_columns': [7]}}
    # Seeing or adding with no columns ticked is nothing.
    registry.set_policy('homepage', 3, see=True, add=True, see_columns=[], add_columns=[7])
    assert registry.policies('homepage')[3] == {'see': False, 'add': True, 'see_columns': [], 'add_columns': [7]}
    registry.set_policy('homepage', 3, see='yes', add=1, see_columns=[5], add_columns=[7])
    assert registry.policies('homepage') == {}
    for bad in ({'see_columns': 'all'}, {'see_columns': ['x']}, {'add_columns': {'a': 1}}):
        with pytest.raises(DataError):
            registry.set_policy('homepage', 3, see=True, add=True, **bad)
    with pytest.raises(DataError):
        registry.set_policy(CID, 3, see=True, see_columns=[1])


def test_policies_follow_the_link(registry):
    registry.link('homepage', DB)
    registry.link(CID, DB)
    registry.set_policy('homepage', 3, see=True, see_columns=[5])
    registry.set_policy(CID, 3, add=True, add_columns=[5])
    registry.link('homepage', DB)
    assert registry.policies('homepage')            # linking again to the same database keeps it
    registry.link('homepage', OTHER)
    assert registry.policies('homepage') == {}      # another database: start from nothing
    registry.move_link(CID, 'QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG')
    assert registry.policies(CID) == {} and registry.linked_database(CID) is None
    assert registry.policies('QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG')[3]['add'] is True
    registry.unlink('QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG')
    assert registry.policies('QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG') == {}
    registry.link(CID, DB)
    registry.set_policy(CID, 3, see=True, see_columns=[5])
    registry.forget_database(DB)
    assert registry.policies(CID) == {}


@pytest.mark.skipif(os.name == 'nt', reason='POSIX permissions')
def test_the_registry_file_is_private(registry):
    registry.create_key('App', {})
    assert os.stat(registry.path).st_mode & 0o777 == 0o600
