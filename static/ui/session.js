// The browser's side of an admin session: an ephemeral key pair, the tokens
// derived from it, and what is kept in localStorage to survive a reload.

import * as crypto from './crypto.js';
import { getJson, postJson, postForm, postBlob } from './api.js';

const STORE = 'pintheon.session.v2';

export const boot = JSON.parse(document.getElementById('boot').textContent);

const state = {
    serverKey: null,       // the node's session public key
    keys: null,            // this browser's session key pair
    publicKey: null,       // ...its public half, as the node expects it
    expires: boot.session.time,
};

// In a preview the page answers its own requests from sample data.
let sample = null;

export const start = async () => {
    if (boot.preview) {
        sample = await import('./preview.js');
        return;
    }
    state.serverKey = await crypto.importServerKey(boot.session.pub);
    state.keys = await crypto.generateKeys();
    state.publicKey = await crypto.exportPublic(state.keys.publicKey);
};

const sessionToken = () =>
    crypto.macaroon(state.serverKey, state.keys.privateKey, 'PINTHEON_SESSION', ['time < ' + state.expires]);

// Fields every session request carries.
export const credentials = async () => ({ token: await sessionToken(), client_pub: state.publicKey });

export const call = async (url, fields = {}) =>
    sample ? sample.request(url, fields) : postForm(url, { ...(await credentials()), ...fields });

export const callJson = async (url, fields = {}) =>
    sample ? sample.request(url, fields) : postJson(url, { ...(await credentials()), ...fields });

export const callBlob = async (url, fields = {}) =>
    sample ? sample.request(url, fields) : postBlob(url, { ...(await credentials()), ...fields });

export const get = (url) => (sample ? sample.request(url, {}) : getJson(url));

const remember = async (dash) => {
    localStorage.setItem(STORE, JSON.stringify({
        privateKey: await crypto.exportJwk(state.keys.privateKey),
        publicKey: await crypto.exportJwk(state.keys.publicKey),
        nonce: dash.nonce,
        expires: dash.expires,
    }));
};

export const forget = () => localStorage.removeItem(STORE);

// Log in with an opened keystore. Returns the dashboard data.
export const login = async (keystore) => {
    if (sample) return sample.request('/authorize', {});
    const generator = await crypto.importKeyPair(keystore.generator_priv, keystore.generator_pub);
    const nodeKey = await crypto.importServerKey(boot.session.generator_pub);
    const dash = await callJson('/authorize', {
        auth_token: await crypto.macaroon(nodeKey, generator.privateKey, 'PINTHEON_GENERATOR', ['nonce == ' + boot.session.nonce]),
        generator_pub: await crypto.exportPublic(generator.publicKey),
        vault_key: await crypto.vaultKey(nodeKey, generator.privateKey),
    });
    state.expires = dash.expires;
    await remember(dash);
    return dash;
};

// After a reload: pick the session up again with the stored key pair.
// Returns the dashboard data, or null if there is nothing usable stored.
export const restore = async () => {
    if (sample) return boot.page === 'dashboard' ? sample.request('/dashboard_data', {}) : null;
    let stored = null;
    try {
        stored = JSON.parse(localStorage.getItem(STORE));
    } catch (e) {
        stored = null;
    }
    if (!stored) return null;
    try {
        state.keys = await crypto.importKeyPair(stored.privateKey, stored.publicKey);
        state.publicKey = await crypto.exportPublic(state.keys.publicKey);
        state.expires = stored.expires;
        const dash = await postJson('/authorized', {
            ...(await credentials()),
            auth_token: await crypto.macaroon(state.serverKey, state.keys.privateKey, 'PINTHEON_AUTH',
                ['nonce == ' + stored.nonce, 'time < ' + stored.expires]),
        });
        await remember(dash);
        return dash;
    } catch (e) {
        forget();
        // The stored keys are dead; go back to a fresh pair for the login form.
        state.expires = boot.session.time;
        state.keys = await crypto.generateKeys();
        state.publicKey = await crypto.exportPublic(state.keys.publicKey);
        return null;
    }
};

export const logout = async () => {
    if (sample) return sample.request('/deauthorize', {});
    try {
        await callJson('/deauthorize');
    } finally {
        forget();
    }
};
