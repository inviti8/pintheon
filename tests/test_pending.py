"""Transactions that time out are remembered and settled later."""

import time
from types import SimpleNamespace

import pytest
from stellar_sdk import Keypair, StrKey, scval, soroban_rpc
from stellar_sdk import xdr

import pintheonMachine
from test_transactions import FakeTx, chain, Get  # noqa: F401

CONTRACT = StrKey.encode_contract(bytes(range(32)))


def _meta(return_value):
    """A getTransaction result_meta_xdr carrying a contract return value."""
    meta = xdr.TransactionMeta(
        v=3,
        v3=xdr.TransactionMetaV3(
            ext=xdr.ExtensionPoint(0),
            tx_changes_before=xdr.LedgerEntryChanges([]),
            operations=[],
            tx_changes_after=xdr.LedgerEntryChanges([]),
            soroban_meta=xdr.SorobanTransactionMeta(
                ext=xdr.SorobanTransactionMetaExt(0),
                events=[],
                return_value=return_value,
                diagnostic_events=[],
            ),
        ),
    )
    return meta.to_xdr()


class Ledger:
    """get_transaction answers by hash."""

    def __init__(self):
        self.answers = {}
        self.sent = []

    def land(self, tx_hash, return_value=None, status=Get.SUCCESS):
        self.answers[tx_hash] = SimpleNamespace(
            status=status, result_meta_xdr=_meta(return_value) if return_value is not None else None)

    def get_transaction(self, tx_hash):
        return self.answers.get(tx_hash, SimpleNamespace(status=Get.NOT_FOUND, result_meta_xdr=None))

    def send_transaction(self, tx):
        self.sent.append(tx)
        return SimpleNamespace(hash='HASH%d' % len(self.sent), status=soroban_rpc.SendTransactionStatus.PENDING)


@pytest.fixture
def ledger(machine, chain):
    chain([Get.NOT_FOUND])
    machine.soroban_server = Ledger()
    machine.pin_updates = []
    machine._record_pin = lambda cid, slot, qty, price: machine.pin_updates.append((cid, slot, qty, price))
    machine._clear_pin = lambda cid: machine.pin_updates.append((cid, None))
    machine._file_is_pinned = lambda cid: False
    machine.get_pin_service_info = lambda: {'success': True, 'pin_fee': 1}
    machine.stellar_xlm_balance = lambda: 100.0
    machine.gateway_host = 'gw'
    machine.pin_service = SimpleNamespace(
        create_pin=lambda **kw: FakeTx(7), cancel_pin=lambda **kw: FakeTx(None))
    yield machine.soroban_server
    for name in ('_record_pin', '_clear_pin', '_file_is_pinned', 'get_pin_service_info', 'stellar_xlm_balance'):
        delattr(machine, name)


def test_timed_out_pin_is_recorded_once_it_lands(machine, ledger):
    result = machine.create_pin_request('cid1', 'a.txt', 10, 3)
    assert result['pending'] and not result['successful']
    assert machine.pin_updates == []
    assert machine.pending_transaction('pin_create', cid='cid1')['hash'] == 'HASH1'

    assert [r['hash'] for r in machine.reconcile_pending_transactions()] == ['HASH1']   # not yet

    ledger.land('HASH1', scval.to_uint32(42))
    assert machine.reconcile_pending_transactions() == []
    assert machine.pin_updates == [('cid1', 42, 3, 10)]
    assert machine.pending_transaction('pin_create', cid='cid1') is None


def test_no_second_pin_request_while_the_first_is_unresolved(machine, ledger):
    machine.create_pin_request('cid1', 'a.txt', 10, 3)

    again = machine.create_pin_request('cid1', 'a.txt', 10, 3)

    assert 'still' in again['error'] and 'HASH1' in again['error']
    assert len(ledger.sent) == 1


def test_failed_or_expired_transactions_are_forgotten_without_side_effects(machine, ledger):
    machine.create_pin_request('cid1', 'a.txt', 10, 3)
    machine.create_pin_request('cid2', 'b.txt', 10, 3)
    ledger.land('HASH1', status=Get.FAILED)
    machine._pending[1]['submitted'] = time.time() - pintheonMachine.PENDING_TX_MAX_AGE - 1

    assert machine.reconcile_pending_transactions() == []
    assert machine._pending == [] and machine.pin_updates == []


def test_unreachable_network_keeps_the_record(machine, ledger):
    machine.create_pin_request('cid1', 'a.txt', 10, 3)

    def down(tx_hash):
        raise ConnectionError('rpc down')
    ledger.get_transaction = down

    assert len(machine.reconcile_pending_transactions()) == 1
    assert len(machine._pending) == 1


def test_timed_out_cancel_clears_the_pin_once_it_lands(machine, ledger):
    machine._open_db = lambda: None
    machine.db = SimpleNamespace(close=lambda: None)
    machine.file_book = SimpleNamespace(get=lambda cond: {'CID': 'cid1', 'PinSlotId': 42})
    try:
        result = machine.cancel_pin_request('cid1')
    finally:
        del machine._open_db
    assert result['pending']

    ledger.land('HASH1', scval.to_void())
    machine.reconcile_pending_transactions()
    assert machine.pin_updates == [('cid1', None)]


def test_timed_out_file_token_deployment_is_adopted_not_repeated(machine, ledger):
    recorded = []
    machine.update_file_contract_id = lambda cid, address, mint_pending=False: recorded.append((cid, address, mint_pending))
    machine.add_file_token_to_toml = lambda name, cid: recorded.append(('toml', name, cid))
    machine.hvym_collective = SimpleNamespace(deploy_ipfs_token=lambda **kw: FakeTx(None))
    try:
        result = machine.deploy_ipfs_token('a.txt', 'cid1', 'a.txt', 'gw')
        assert result['pending'] and not result['success']

        ledger.land('HASH1', scval.to_address(CONTRACT))
        machine.reconcile_pending_transactions()
    finally:
        del machine.update_file_contract_id, machine.add_file_token_to_toml

    assert recorded == [('cid1', CONTRACT, True), ('toml', 'a.txt', 'cid1')]


def test_establish_adopts_a_node_token_that_landed_after_a_timeout(machine, ledger):
    machine.DEBUG = False
    machine.FAKE_IPFS = False
    machine.url_host = None
    machine.node_contract = None
    machine.port, machine.gateway_port = 9999, 9998
    machine.gateway_host = None
    machine.XLM_ID = 'CXLM'
    deploys = []
    stubs = {
        'is_member': lambda: True,
        '_update_token_book_balance': lambda token_id, balance: None,
        '_update_node_data': lambda *a: None,
        'load_stellar_toml': lambda: object(),
    }
    for name, stub in stubs.items():
        setattr(machine, name, stub)
    machine.hvym_collective = SimpleNamespace(deploy_node_token=lambda **kw: deploys.append(1) or FakeTx(None))
    try:
        with pytest.raises(pintheonMachine.NodeSetupError, match='not confirmed'):
            machine.set_node_data('node', 'desc', '{}', 'host:9999')
        with pytest.raises(pintheonMachine.NodeSetupError, match='still being confirmed'):
            machine.set_node_data('node', 'desc', '{}', 'host:9999')

        ledger.land('HASH1', scval.to_address(CONTRACT))
        machine.set_node_data('node', 'desc', '{}', 'host:9999')
    finally:
        for name in stubs:
            delattr(machine, name)

    assert machine.node_contract == CONTRACT
    assert len(deploys) == 1


def test_pin_request_in_the_first_slot_can_be_cancelled(machine, ledger):
    # Slot ids start at 0; a falsy id must not read as "no request".
    machine.soroban_server = None
    machine._open_db = lambda: None
    machine.db = SimpleNamespace(close=lambda: None)
    machine.file_book = SimpleNamespace(get=lambda cond: {'CID': 'cid1', 'PinSlotId': 0})
    cancelled = []
    machine.pin_service = SimpleNamespace(cancel_pin=lambda **kw: cancelled.append(kw['slot_id']) or FakeTx(None))
    try:
        result = machine.cancel_pin_request('cid1')
    finally:
        del machine._open_db
    assert cancelled == [0]
    assert result.get('error') != 'No active pin request found for this file.'
