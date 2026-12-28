// Browser-side cryptography for the admin UI. Everything here uses WebCrypto.
// The macaroon builder comes from macaroons_js_bundle.js (window.MacaroonsBuilder).

const subtle = window.crypto.subtle;
const ECDH = { name: 'ECDH', namedCurve: 'P-256' };
const VAULT_CONTEXT = 'pintheon-vault-v1|';
const KEYSTORE_FORMAT = 'pintheon-keystore';
const KDF_ITERATIONS = 600000;

export const toB64 = (buffer) => {
    const bytes = new Uint8Array(buffer);
    let text = '';
    for (let i = 0; i < bytes.length; i++) text += String.fromCharCode(bytes[i]);
    return btoa(text);
};

export const fromB64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

export const generateKeys = () => subtle.generateKey(ECDH, true, ['deriveKey', 'deriveBits']);

// A session key never leaves the browser's key store: it can be used, and
// kept across a reload, but no script can read it out.
export const generateSessionKeys = () => subtle.generateKey(ECDH, false, ['deriveKey', 'deriveBits']);

export const exportPublic = async (key) => toB64(await subtle.exportKey('spki', key));

export const exportJwk = (key) => subtle.exportKey('jwk', key);

export const importKeyPair = async (jwkPrivate, jwkPublic) => ({
    privateKey: await subtle.importKey('jwk', jwkPrivate, ECDH, true, ['deriveKey', 'deriveBits']),
    publicKey: await subtle.importKey('jwk', jwkPublic, ECDH, true, []),
});

// The server hands out its public keys as PEM text.
export const importServerKey = (pem) => {
    const body = pem.replace(/-----[A-Z ]+-----/g, '').replace(/\\n/g, '').replace(/\s+/g, '');
    return subtle.importKey('spki', fromB64(body), ECDH, true, []);
};

export const sharedSecret = async (serverKey, privateKey) =>
    toB64(await subtle.deriveBits({ name: 'ECDH', public: serverKey }, privateKey, 256));

// The key that opens the node's sealed secrets. The node derives the same
// value once, during setup; afterwards only the keystore holder can.
export const vaultKey = async (serverKey, privateKey) => {
    const secret = await sharedSecret(serverKey, privateKey);
    return toB64(await subtle.digest('SHA-256', new TextEncoder().encode(VAULT_CONTEXT + secret)));
};

export const macaroon = async (serverKey, privateKey, identifier, caveats = []) => {
    let builder = new window.MacaroonsBuilder(window.location.href, await sharedSecret(serverKey, privateKey), identifier);
    for (const caveat of caveats) builder = builder.add_first_party_caveat(caveat);
    return builder.getMacaroon().serialize();
};

// ---- keystore file ----
// The whole keystore is one AES-GCM ciphertext under a key stretched from the
// owner's password, so a wrong password or a modified file is detected.

const passwordKey = async (password, salt, iterations) => {
    const material = await subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    return subtle.deriveKey(
        { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
        material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
};

export const sealKeystore = async (contents, password) => {
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const key = await passwordKey(password, salt, KDF_ITERATIONS);
    const data = await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(contents)));
    return {
        format: KEYSTORE_FORMAT,
        version: 2,
        kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: KDF_ITERATIONS, salt: toB64(salt) },
        cipher: { name: 'AES-GCM', iv: toB64(iv) },
        data: toB64(data),
    };
};

export const openKeystore = async (file, password) => {
    if (!file || file.format !== KEYSTORE_FORMAT || file.version !== 2) {
        throw new Error('That file is not a Pintheon keystore.');
    }
    try {
        const key = await passwordKey(password, fromB64(file.kdf.salt), file.kdf.iterations);
        const plain = await subtle.decrypt({ name: 'AES-GCM', iv: fromB64(file.cipher.iv) }, key, fromB64(file.data));
        return JSON.parse(new TextDecoder().decode(plain));
    } catch (e) {
        throw new Error('Wrong password, or the keystore file is damaged.');
    }
};
