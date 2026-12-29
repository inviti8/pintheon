"""OPUS and the pinning service are not part of this release. The code stays,
switched off: nothing of either is shown, read or sent."""

import pytest

from conftest import Client, RealMachine, login


def _logged_in(machine, new_browser):
    browser, session = new_browser(), Client()
    response, _ = login(browser, machine, session)
    assert response.status_code == 200
    return browser, session


def test_both_are_off_in_the_release():
    assert RealMachine.OPUS_ENABLED is False
    assert RealMachine.PINNING_ENABLED is False
    machine = RealMachine.__new__(RealMachine)
    machine.pin_service = object()
    assert machine.opus_available is False and machine.pinning_available is False


def test_pinning_needs_the_service_to_be_registered_too():
    machine = RealMachine.__new__(RealMachine)
    machine.PINNING_ENABLED = True
    machine.pin_service = None
    assert machine.pinning_available is False
    machine.pin_service = object()
    assert machine.pinning_available is True


PIN_POSTS = {
    '/create_pin': {'cid': 'CID', 'filename': 'a', 'offer_price': '1', 'pin_qty': '1'},
    '/cancel_pin': {'cid': 'CID'},
    '/refresh_pin_status': {'cid': 'CID'},
}


@pytest.mark.parametrize('route', sorted(PIN_POSTS))
def test_pin_routes_refuse_while_pinning_is_off(machine, new_browser, route):
    browser, session = _logged_in(machine, new_browser)
    machine.PINNING_ENABLED = False
    for name in ('create_pin_request', 'cancel_pin_request', 'refresh_pin_status'):
        setattr(machine, name, lambda *a, **kw: pytest.fail('must not reach the pinning service'))
    try:
        response = browser.post(route, data=session.form(machine, **PIN_POSTS[route]))
    finally:
        for name in ('create_pin_request', 'cancel_pin_request', 'refresh_pin_status'):
            delattr(machine, name)

    assert response.status_code == 409
    assert response.get_json()['code'] == 'pinning_off'


def test_pin_terms_are_not_read_while_pinning_is_off(machine, new_browser):
    browser = new_browser()
    machine.PINNING_ENABLED = False
    machine.get_pin_service_info = lambda: pytest.fail('must not reach the pinning service')
    try:
        response = browser.get('/pin_service_info')
    finally:
        del machine.get_pin_service_info
    assert response.status_code == 409 and response.get_json()['code'] == 'pinning_off'


def test_pin_routes_refuse_when_the_service_is_not_registered(machine, new_browser):
    browser, session = _logged_in(machine, new_browser)
    machine.pin_service = None
    response = browser.post('/cancel_pin', data=session.form(machine, cid='CID'))
    assert response.status_code == 409 and response.get_json()['code'] == 'pinning_off'


def test_pin_statuses_are_not_refreshed_while_pinning_is_off():
    machine = RealMachine.__new__(RealMachine)
    machine.pin_service = object()
    machine._open_db = lambda: pytest.fail('nothing to refresh')
    assert machine.refresh_all_pin_statuses() is None


def test_opus_cannot_be_sent_while_off_but_xlm_can(machine, new_browser):
    browser, session = _logged_in(machine, new_browser)
    machine.OPUS_ENABLED = False
    sent = []
    machine.token_send = lambda token_id, to, amount: sent.append(token_id) or {
        'hash': 'H', 'successful': True, 'pending': False, 'transaction_url': 'u', 'logo': None}
    machine.get_dashboard_data = lambda: {'authorized': True, 'nonce': machine.auth_nonce, 'expires': str(machine.session_ends)}
    try:
        opus = browser.post('/send_token', data=session.form(machine, name='opus', token_id='COPUS', amount='5', to_address='GDEST'))
        xlm = browser.post('/send_token', data=session.form(machine, name='xlm', token_id='CXLM', amount='5', to_address='GDEST'))
    finally:
        del machine.token_send
    assert opus.status_code == 409 and opus.get_json()['code'] == 'opus_off'
    assert xlm.status_code == 200 and sent == ['CXLM']


def test_opus_is_not_shown_or_read_while_off():
    machine = RealMachine.__new__(RealMachine)
    machine.OPUS_ID = 'COPUS'
    machine.node_contract = 'CNODE'
    tokens = [{'Name': 'xlm', 'TokenId': 'CXLM', 'Balance': 4}, {'Name': 'opus', 'TokenId': 'COPUS', 'Balance': 0}]
    assert machine._shown_tokens(tokens) == tokens[:1]

    read = []
    machine.update_xlm_balance = lambda: read.append('xlm')
    machine.update_opus_balance = lambda: pytest.fail('OPUS must not be read')
    machine.refresh_balances()
    assert read == ['xlm']

    machine.OPUS_ENABLED = True
    assert machine._shown_tokens(tokens) == tokens


def test_a_contract_refusal_is_told_plainly():
    machine = RealMachine.__new__(RealMachine)
    raw = 'HostError: Error(WasmVm, InvalidAction) ... data:["unauthorized: members only"] ...'
    machine._safe_contract_call = lambda func, *a, **kw: {'success': False, 'error': raw}
    outcome, tx = machine._contract_tx(lambda: None)
    assert tx is None and outcome['status'] == 'failed'
    assert 'members of the Heavymeta Collective' in outcome['error'] and 'HostError' not in outcome['error']

    machine._safe_contract_call = lambda func, *a, **kw: {'success': False, 'error': 'something else'}
    assert machine._contract_tx(lambda: None)[0]['error'] == 'something else'
