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


def test_preview_is_not_served_unless_asked_for_on_the_command_line(machine, new_browser, app_module):
    assert new_browser().get('/preview').status_code == 404

    app_module.config.PREVIEW = True
    try:
        browser, owner = new_browser(), Client()
        login(browser, machine, owner)
        session = (machine.session_pub, machine.session_ends, machine.session_nonce)

        response = browser.get('/preview?view=login')
        boot = _boot(response.get_data(as_text=True))
        assert response.status_code == 200 and boot['preview'] is True and boot['page'] == 'authorize'
        # It hands out nothing of the node's, and leaves the live session alone.
        assert not any(boot['session'].values())
        assert (machine.session_pub, machine.session_ends, machine.session_nonce) == session
    finally:
        app_module.config.PREVIEW = False


def test_debug_mode_does_not_switch_off_session_checks(machine, new_browser):
    browser, owner = new_browser(), Client()
    login(browser, machine, owner)
    machine.DEBUG = True
    try:
        forged = dict(owner.form(machine), token='not-a-token')
        assert browser.post('/dashboard_data', data=forged).status_code in (401, 403)
    finally:
        machine.DEBUG = False


def test_theme_is_chosen_from_the_known_list_and_applied_to_the_page(machine, new_browser):
    browser, owner = new_browser(), Client()
    login(browser, machine, owner)
    machine.themes, machine.theme = ['default', 'dark', 'light'], 0
    saved = []
    machine.update_customization = lambda: saved.append(machine.theme)
    try:
        for bad in (7, -1, 'dark', True, None):
            assert browser.post('/update_theme', json=dict(owner.form(machine), theme=bad)).status_code == 400
        assert saved == [] and machine.theme == 0

        assert browser.post('/update_theme', json=dict(owner.form(machine), theme=2)).status_code == 200
        assert saved == [2]
        assert '<html lang="en" data-theme="light">' in browser.get('/admin').get_data(as_text=True)
    finally:
        del machine.update_customization
        machine.theme = 0


def test_admin_page_keeps_a_chosen_logo_and_replaces_a_file_path(machine, new_browser):
    browser = new_browser()
    try:
        machine.logo_url = '/home/pintheon/static/hvym_logo.png'
        browser.get('/admin')
        assert machine.logo_url.startswith('/static/')

        machine.logo_url = 'https://node.example.org/ipfs/QmLogo'
        browser.get('/admin')
        assert machine.logo_url == 'https://node.example.org/ipfs/QmLogo'
    finally:
        machine.logo_url = None
