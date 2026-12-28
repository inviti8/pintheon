"""A session token is good for one request: a copy of a request that was
seen on its way is refused."""

import pytest
from pymacaroons import Macaroon

from conftest import Client, login


@pytest.fixture
def session(machine, new_browser):
    browser, client = new_browser(), Client()
    assert login(browser, machine, client)[0].status_code == 200
    return browser, client


def test_each_request_carries_its_own_token(machine, session):
    browser, client = session
    assert client.session_token(machine) != client.session_token(machine)
    for _ in range(3):
        assert browser.post('/dashboard_data', data=client.form(machine)).status_code == 200


def test_a_captured_request_cannot_be_sent_again(machine, session, new_browser):
    browser, client = session
    captured = client.form(machine)
    assert browser.post('/dashboard_data', data=captured).status_code == 200
    assert browser.post('/dashboard_data', data=captured).status_code == 401
    assert new_browser().post('/dashboard_data', data=captured).status_code == 401
    # nor on another route, as form or as JSON
    assert new_browser().post('/data/databases', json=captured).status_code == 401
    assert new_browser().post('/deauthorize', json=captured).status_code == 401
    assert machine.session_active
    # the owner is not locked out by the attempt
    assert browser.post('/dashboard_data', data=client.form(machine)).status_code == 200


def test_a_token_without_a_number_is_refused(machine, session):
    browser, client = session
    mac = Macaroon(location='test', identifier='PINTHEON_SESSION', key=client._secret(machine.session_pub))
    mac.add_first_party_caveat('time < ' + str(machine.session_ends))
    form = {'token': mac.serialize(), 'client_pub': client.pub}
    assert browser.post('/dashboard_data', data=form).status_code == 401


def test_the_number_cannot_be_changed(machine, session):
    """The number is signed: a copied token with another number on it is not
    the owner's token any more."""
    browser, client = session
    theirs = Client()
    forged = Macaroon(location='test', identifier='PINTHEON_SESSION', key=theirs._secret(machine.session_pub))
    forged.add_first_party_caveat('time < ' + str(machine.session_ends))
    forged.add_first_party_caveat('seq = 99999999999999999')
    assert browser.post('/dashboard_data', data={'token': forged.serialize(), 'client_pub': client.pub}).status_code == 401
    for odd in ('seq = -1', 'seq = 1.5', 'seq = 1 ', 'seq == 1', 'nonce = 1', 'seq = ' + '9' * 19):
        mac = Macaroon(location='test', identifier='PINTHEON_SESSION', key=client._secret(machine.session_pub))
        mac.add_first_party_caveat('time < ' + str(machine.session_ends))
        mac.add_first_party_caveat(odd)
        assert browser.post('/dashboard_data', data={'token': mac.serialize(), 'client_pub': client.pub}).status_code == 401, odd
    extra = Macaroon(location='test', identifier='PINTHEON_SESSION', key=client._secret(machine.session_pub))
    for caveat in ('time < ' + str(machine.session_ends), 'seq = 5', 'seq = 6'):
        extra.add_first_party_caveat(caveat)
    assert browser.post('/dashboard_data', data={'token': extra.serialize(), 'client_pub': client.pub}).status_code == 401


def test_requests_may_arrive_in_any_order(machine, session):
    """Requests run side by side, and an upload signed long ago is checked
    when its body has arrived. Neither the order nor the node's clock matters."""
    browser, client = session
    early = {'token': client.session_token(machine, number=1000), 'client_pub': client.pub}       # a clock far behind
    first, second, third = client.form(machine), client.form(machine), client.form(machine)
    for form in (third, first, second, early):
        assert browser.post('/dashboard_data', data=form).status_code == 200
    for form in (third, first, second, early):
        assert browser.post('/dashboard_data', data=form).status_code == 401


def test_a_guess_does_not_use_up_a_number(machine, session):
    """Only a token with a valid signature counts: someone without the session
    key cannot burn the numbers the owner is about to use."""
    browser, client = session
    number = 5000000000000000
    stranger = Client()
    guess = {'token': stranger.session_token(machine, number=number), 'client_pub': client.pub}
    assert browser.post('/dashboard_data', data=guess).status_code == 401
    mine = {'token': client.session_token(machine, number=number), 'client_pub': client.pub}
    assert browser.post('/dashboard_data', data=mine).status_code == 200


def test_restoring_after_a_reload_cannot_be_replayed(machine, session, new_browser):
    browser, client = session
    body = {'token': client.session_token(machine), 'client_pub': client.pub,
            'auth_token': client.restore_token(machine, machine.auth_nonce)}
    assert browser.post('/authorized', json=body).status_code == 200
    assert new_browser().post('/authorized', json=body).status_code == 401
    fresh = dict(body, token=client.session_token(machine))
    assert browser.post('/authorized', json=fresh).status_code == 200


def test_a_new_login_starts_the_numbers_again(machine, session, new_browser):
    browser, client = session
    used = client.session_token(machine, number=42)
    assert browser.post('/dashboard_data', data={'token': used, 'client_pub': client.pub}).status_code == 200
    again, other = new_browser(), Client()
    assert login(again, machine, other)[0].status_code == 200
    assert again.post('/dashboard_data', data={'token': other.session_token(machine, number=42), 'client_pub': other.pub}).status_code == 200
    # the earlier browser's requests are dead with its session
    assert browser.post('/dashboard_data', data=client.form(machine)).status_code == 401


def test_numbers_are_bounded(machine, session, monkeypatch):
    browser, client = session
    monkeypatch.setattr(type(machine), 'REQUEST_NUMBERS_KEPT', 10)
    forms = [client.form(machine) for _ in range(30)]
    for form in forms:
        assert browser.post('/dashboard_data', data=form).status_code == 200
    assert len(machine._request_seen) <= 11
    for form in forms:
        assert browser.post('/dashboard_data', data=form).status_code == 401
    assert browser.post('/dashboard_data', data=client.form(machine)).status_code == 200
