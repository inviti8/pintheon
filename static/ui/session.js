// The browser's side of an admin session: an ephemeral key pair, the tokens
// derived from it, and what is kept in the browser to survive a reload.

import * as crypto from './crypto.js';
import { getJson, postJson, postForm, postBlob } from './api.js';

const OLD_STORE = 'pintheon.session.v2';
const STORE = 'pintheon-session';

// The session keys are kept as key objects in IndexedDB, which can hold a
// private key without ever giving its bytes to a script.
const kept = (mode, run) => new Promise((resolve, reject) => {
    const open = indexedDB.open(STORE, 1);
    open.onupgradeneeded = () => open.result.createObjectStore('session');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
        const db = open.result;
        const tx = db.transaction('session', mode);
        const request = run(tx.objectStore('session'));
        tx.oncomplete = () => { db.close(); resolve(request.result); };
        tx.onerror = tx.onabort = () => { db.close(); reject(tx.error); };
    };
});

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
    state.keys = await crypto.generateSessionKeys();
    state.publicKey = await crypto.exportPublic(state.keys.publicKey);
};

// Every request gets a token of its own, numbered, and the node accepts each
// number once: a request that someone saw on its way cannot be sent again.
// The numbers come from the clock, in microseconds, so they keep rising
// across a reload without anything being stored.
let lastNumber = 0;
const requestNumber = () => {
    lastNumber = Math.max(Date.now() * 1000 + Math.floor(Math.random() * 1000), lastNumber + 1);
    return lastNumber;
};

const sessionToken = () =>
    crypto.macaroon(state.serverKey, state.keys.privateKey, 'PINTHEON_SESSION',
        ['time < ' + state.expires, 'seq = ' + requestNumber()]);

// Fields every session request carries.
export const credentials = async () => ({ token: await sessionToken(), client_pub: state.publicKey });

export const call = async (url, fields = {}) =>
    sample ? sample.request(url, fields) : postForm(url, { ...(await credentials()), ...fields });

export const callJson = async (url, fields = {}) =>
    sample ? sample.request(url, fields) : postJson(url, { ...(await credentials()), ...fields });

export const callBlob = async (url, fields = {}) =>
    sample ? sample.request(url, fields) : postBlob(url, { ...(await credentials()), ...fields });

export const get = (url) => (sample ? sample.request(url, {}) : getJson(url));

// Without a place to keep it the session still works; it just ends on reload.
const remember = (dash) =>
    kept('readwrite', (store) => store.put({ keys: state.keys, nonce: dash.nonce, expires: dash.expires }, 'current')).catch(() => {});

export const forget = () => {
    localStorage.removeItem(OLD_STORE);
    return kept('readwrite', (store) => store.delete('current')).catch(() => {});
};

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
    localStorage.removeItem(OLD_STORE);
    const stored = await kept('readonly', (store) => store.get('current')).catch(() => null);
    if (!stored) return null;
    try {
        state.keys = stored.keys;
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
        await forget();
        // The stored keys are dead; go back to a fresh pair for the login form.
        state.expires = boot.session.time;
        state.keys = await crypto.generateSessionKeys();
        state.publicKey = await crypto.exportPublic(state.keys.publicKey);
        return null;
    }
};

export const logout = async () => {
    if (sample) return sample.request('/deauthorize', {});
    try {
        await callJson('/deauthorize');
    } finally {
        await forget();
    }
};
