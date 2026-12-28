"""Contract transaction handling: one submit path, honest outcomes, and
setup / tokenize flows that can be retried after a partial failure."""

from types import SimpleNamespace

import pytest
from stellar_sdk import soroban_rpc

import pintheonMachine
from conftest import Client, login

Send = soroban_rpc.SendTransactionStatus
Get = soroban_rpc.GetTransactionStatus


class FakeTx:
    def __init__(self, result=None):
        self.signed = False
        self._result = result

    def sign(self):
        self.signed = True

    def result(self):
        if isinstance(self._result, Exception):
            raise self._result
        return self._result


class FakeSoroban:
    """Replays a scripted sequence of get_transaction statuses."""

    def __init__(self, statuses, send_status=Send.PENDING):
        self.statuses = list(statuses)
        self.send_status = send_status
        self.sent = []

    def send_transaction(self, tx):
        self.sent.append(tx)
        return SimpleNamespace(hash='HASH%d' % len(self.sent), status=self.send_status)

    def get_transaction(self, tx_hash):
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        return SimpleNamespace(status=status)


@pytest.fixture
def chain(machine, monkeypatch):
    monkeypatch.setattr(pintheonMachine, 'TX_POLL_INTERVAL', 0)
    monkeypatch.setattr(pintheonMachine, 'TX_POLL_ATTEMPTS', 3)
    machine.block_explorer = 'https://stellar.expert/explorer'
    machine.transaction_path = '/public/tx/'
    machine.stellar_logo = 'logo.png'
    machine.stellar_keypair = SimpleNamespace(public_key='GNODE')

    def use(statuses, send_status=Send.PENDING):
        machine.soroban_server = FakeSoroban(statuses, send_status)
        return machine.soroban_server

    return use


def test_confirmed_transaction(machine, chain):
    soroban = chain([Get.NOT_FOUND, Get.SUCCESS])
    tx = FakeTx()
    outcome, returned = machine._contract_tx(lambda: tx)

    assert outcome == {'status': 'success', 'hash': 'HASH1', 'error': None}
    assert returned is tx and tx.signed and soroban.sent == [tx]

    record = machine._transaction_record(outcome, 'logo.png')
    assert record['successful'] and not record['pending']
    assert record['transaction_url'] == 'https://stellar.expert/explorer/public/tx/HASH1'


def test_failed_transaction(machine, chain):
    chain([Get.FAILED])
    outcome, _ = machine._contract_tx(lambda: FakeTx())
    record = machine._transaction_record(outcome, None)
    assert outcome['status'] == 'failed'
    assert not record['successful'] and not record['pending'] and 'FAILED' in record['error']


def test_unconfirmed_transaction_is_pending_not_failed(machine, chain):
    chain([Get.NOT_FOUND])
    outcome, _ = machine._contract_tx(lambda: FakeTx())
    record = machine._transaction_record(outcome, None)

    assert outcome['status'] == 'pending'
    assert not record['successful'] and record['pending']
    assert 'may still complete' in record['error']
    # the hash is still reported so the operator can look it up
    assert record['transaction_url'].endswith('/HASH1')


def test_rejected_submission_fails_without_waiting(machine, chain):
    soroban = chain([Get.NOT_FOUND], send_status=Send.ERROR)
    outcome, _ = machine._contract_tx(lambda: FakeTx())
    assert outcome['status'] == 'failed'
    assert soroban.statuses == [Get.NOT_FOUND]  # never polled


def test_simulation_error_is_reported(machine, chain):
    soroban = chain([Get.SUCCESS])

    def build():
        raise RuntimeError('simulation failed: insufficient balance')

    outcome, tx = machine._contract_tx(build)
    assert outcome == {'status': 'failed', 'hash': None, 'error': 'simulation failed: insufficient balance'}
    assert tx is None and soroban.sent == []


def test_deploy_never_stores_a_transaction_hash_as_the_contract(machine, chain):
    chain([Get.SUCCESS])
    machine.hvym_collective = SimpleNamespace(deploy_node_token=lambda **kw: FakeTx(RuntimeError('no result')))
    result = machine.deploy_node_token('node', 'desc')
    assert result['success'] is False and 'address' not in result

    chain([Get.SUCCESS])
    machine.hvym_collective = SimpleNamespace(deploy_node_token=lambda **kw: FakeTx(SimpleNamespace(address='CCONTRACT')))
    assert machine.deploy_node_token('node', 'desc') == {'success': True, 'address': 'CCONTRACT'}


def test_file_token_result_reflects_the_transaction(machine, chain):
    chain([Get.FAILED])
    token = SimpleNamespace(mint=lambda *a, **kw: FakeTx())
    machine._bind_ipfs_token = lambda token_id: token
    try:
        result = machine.ipfs_token_mint('CID', 'CTOKEN', 'GDEST', 5)
    finally:
        del machine._bind_ipfs_token
    assert result['success'] is False
    assert result['tx']['successful'] is False and result['error']


# ---- establishing a node ----

@pytest.fixture
def setup_node(machine, chain):
    calls = []
    machine.DEBUG = False
    machine.FAKE_IPFS = False
    machine.url_host = None
    machine.node_contract = None
    machine.static_path = '.'
    machine.version = 'test'
    machine.NETWORK_PASSPHRASE = 'Test'
    machine.gateway_host = None
    machine.port, machine.gateway_port = 9999, 9998
    machine.XLM_ID = 'CXLM'
    stubs = {
        'stellar_xlm_balance': lambda: 20.0,
        '_update_token_book_balance': lambda token_id, balance: None,
        '_update_node_data': lambda *a: calls.append('saved'),
        'load_stellar_toml': lambda: calls.append('toml') or object(),
    }
    for name, stub in stubs.items():
        setattr(machine, name, stub)
    yield calls
    for name in stubs:
        delattr(machine, name)
    for name in ('is_member', 'join_collective', 'deploy_node_token'):
        machine.__dict__.pop(name, None)


def test_establish_stops_when_joining_fails(machine, setup_node):
    machine.is_member = lambda: False
    machine.join_collective = lambda: {'success': False, 'error': 'insufficient balance'}
    machine.deploy_node_token = lambda name, descriptor: pytest.fail('must not deploy')

    with pytest.raises(pintheonMachine.NodeSetupError, match='insufficient balance'):
        machine.set_node_data('node', 'desc', '{}', 'host:9999')
    assert setup_node == []
    assert machine.node_contract is None


def test_establish_can_be_retried_without_repeating_finished_steps(machine, setup_node):
    steps = []
    machine.is_member = lambda: 'join' in steps
    machine.join_collective = lambda: steps.append('join') or {'success': True, 'result': None}
    attempts = iter([{'success': False, 'error': 'timeout'}, {'success': True, 'address': 'CNODE'}])
    machine.deploy_node_token = lambda name, descriptor: steps.append('deploy') or next(attempts)

    with pytest.raises(pintheonMachine.NodeSetupError, match='timeout'):
        machine.set_node_data('node', 'desc', '{}', 'host:9999')
    machine.set_node_data('node', 'desc', '{}', 'host:9999')

    assert steps == ['join', 'deploy', 'deploy']  # joined once
    assert machine.node_contract == 'CNODE'
    assert setup_node == ['toml', 'saved']


def test_establish_route_reports_the_failure_and_stays_retryable(machine, new_browser):
    browser, owner = new_browser(), Client()
    assert browser.get('/admin').status_code == 200
    machine.state = 'establishing'
    machine.set_client_session_pub(owner.pub)

    def fail(*args):
        raise pintheonMachine.NodeSetupError('Could not join the collective: insufficient balance')

    machine.set_node_data = fail
    machine.established = lambda: pytest.fail('must not be established')
    try:
        body = owner.form(machine, name='n', descriptor='d', meta_data='{}', host='h')
        response = browser.post('/establish', json=body)
    finally:
        del machine.set_node_data, machine.established

    assert response.status_code == 400
    assert 'insufficient balance' in response.get_json()['error']
    assert machine.state == 'establishing'


# ---- tokenizing a file ----

@pytest.fixture
def tokenizing(machine, new_browser):
    files = {'CID': {'Name': 'a.png', 'CID': 'CID', 'ContractID': '', 'Balance': 0}}
    log = []

    def update_contract(cid, contract_id, mint_pending=False):
        files[cid].update(ContractID=contract_id, MintPending=mint_pending)

    stubs = {
        'file_data_from_cid': lambda cid: files.get(cid),
        'update_file_contract_id': update_contract,
        'set_file_mint_pending': lambda cid, pending: files[cid].update(MintPending=pending),
        'deploy_ipfs_token': lambda *a: log.append('deploy') or {'success': True, 'address': 'CTOKEN'},
        'file_mint_landed': lambda cid, contract_id: False,
    }
    for name, stub in stubs.items():
        setattr(machine, name, stub)
    browser, owner = new_browser(), Client()
    login(browser, machine, owner)

    def tokenize(allocation='10'):
        return browser.post('/tokenize_file', data=owner.form(machine, cid='CID', allocation=allocation))

    yield SimpleNamespace(files=files, log=log, tokenize=tokenize, machine=machine)
    for name in list(stubs) + ['ipfs_custodial_mint']:
        machine.__dict__.pop(name, None)


def _mint(successful, **extra):
    record = {'hash': 'H', 'successful': successful, 'pending': False, 'transaction_url': 'u', 'logo': None, **extra}
    if not successful:
        record.setdefault('error', 'mint failed')
        return {'success': False, 'tx': record, 'error': record['error']}
    return {'success': True, 'tx': record}


def test_tokenize_success(tokenizing):
    tokenizing.machine.ipfs_custodial_mint = lambda cid, contract_id, amount: tokenizing.log.append('mint') or _mint(True)
    response = tokenizing.tokenize()

    assert response.status_code == 200 and response.get_json()['success'] is True
    assert tokenizing.files['CID'] == {'Name': 'a.png', 'CID': 'CID', 'ContractID': 'CTOKEN', 'Balance': 0, 'MintPending': False}
    assert tokenizing.tokenize().status_code == 400  # already tokenized


def test_failed_mint_can_be_retried_on_the_same_contract(tokenizing):
    outcomes = iter([_mint(False), _mint(True)])
    tokenizing.machine.ipfs_custodial_mint = lambda cid, contract_id, amount: tokenizing.log.append('mint:' + contract_id) or next(outcomes)

    first = tokenizing.tokenize()
    assert first.status_code == 400
    assert first.get_json()['success'] is False and first.get_json()['error'] == 'mint failed'
    assert tokenizing.files['CID']['MintPending'] is True

    second = tokenizing.tokenize()
    assert second.status_code == 200
    assert tokenizing.log == ['deploy', 'mint:CTOKEN', 'mint:CTOKEN']  # one contract
    assert tokenizing.files['CID']['MintPending'] is False


def test_retry_does_not_mint_twice_when_the_first_mint_landed(tokenizing):
    pending = _mint(False, pending=True, error='submitted but not confirmed')
    tokenizing.machine.ipfs_custodial_mint = lambda cid, contract_id, amount: tokenizing.log.append('mint') or pending
    assert tokenizing.tokenize().status_code == 400

    tokenizing.machine.file_mint_landed = lambda cid, contract_id: True
    response = tokenizing.tokenize()
    assert response.status_code == 200 and response.get_json()['success'] is True
    assert tokenizing.log == ['deploy', 'mint']


def test_failed_transfer_is_not_reported_as_success(machine, new_browser):
    browser, owner = new_browser(), Client()
    login(browser, machine, owner)
    machine.token_send = lambda token_id, to, amount: {'hash': 'H', 'successful': False, 'pending': False, 'transaction_url': 'u', 'logo': None, 'error': 'Transaction status: FAILED'}
    try:
        form = owner.form(machine, name='opus', token_id='COPUS', amount='5', to_address='GDEST')
        response = browser.post('/send_token', data=form)
    finally:
        del machine.token_send
    body = response.get_json()
    assert response.status_code == 400
    assert body['success'] is False and body['error'] == 'Transaction status: FAILED'
