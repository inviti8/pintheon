"""The admin page: what it is served with, and what it hands the browser."""

import json
import re

import requests

from conftest import Client, login


def _boot(html):
    return json.loads(re.search(r'<script id="boot" type="application/json">(.*?)</script>', html, re.S).group(1))


def test_admin_page_is_served_with_a_strict_policy(machine, new_browser):
    response = new_browser().get('/admin')
    assert response.status_code == 200

    policy = response.headers['Content-Security-Policy']
    assert "script-src 'self'" in policy
    assert 'unsafe-inline' not in policy and 'unsafe-eval' not in policy
    assert "frame-ancestors 'none'" in policy
    assert response.headers['Cache-Control'] == 'no-store'

    html = response.get_data(as_text=True)
    # Every script is a file of ours or inert data: nothing inline to run.
    for attributes, body in re.findall(r'<script([^>]*)>(.*?)</script>', html, re.S):
        assert 'src=' in attributes or 'type="application/json"' in attributes
        assert 'src=' not in attributes or body.strip() == ''
    assert ' onclick=' not in html.lower() and 'style=' not in html.lower()


def test_admin_page_gives_the_browser_what_login_needs(machine, new_browser):
    boot = _boot(new_browser().get('/admin').get_data(as_text=True))
    assert set(boot['session']) == {'pub', 'generator_pub', 'time', 'nonce'}
    assert boot['session']['nonce'] == machine.session_nonce
    assert boot['page'] and boot['network']


def test_admin_page_reveals_no_secrets(machine, new_browser):
    html = new_browser().get('/admin').get_data(as_text=True)
    for secret in (machine._vault_key, getattr(machine, 'root_token', None), getattr(machine, 'master_key', None)):
        if secret:
            text = secret.decode() if isinstance(secret, bytes) else str(secret)
            assert text not in html


def test_unreachable_ipfs_daemon_is_reported_readably(machine, new_browser):
    browser, owner = new_browser(), Client()
    login(browser, machine, owner)

    def refuse(name):
        raise requests.exceptions.ConnectionError('connection refused')
    machine.create_mfs_directory = refuse
    try:
        response = browser.post('/create_directory', data=dict(owner.form(machine), name='photos'))
    finally:
        del machine.create_mfs_directory
    assert response.status_code == 503
    assert 'not responding' in response.get_json()['error']
