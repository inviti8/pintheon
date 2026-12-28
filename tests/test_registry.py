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
    assert clean_permissions(None) == {'files': 'none', 'databases': 'none', 'only': {}, 'create_databases': False}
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


@pytest.mark.skipif(os.name == 'nt', reason='POSIX permissions')
def test_the_registry_file_is_private(registry):
    registry.create_key('App', {})
    assert os.stat(registry.path).st_mode & 0o777 == 0o600
