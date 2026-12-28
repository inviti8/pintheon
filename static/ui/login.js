import { html, useState } from './vendor/preact-htm.js';
import * as crypto from './crypto.js';
import * as session from './session.js';
import { Button, Field, Notice } from './widgets.js';

const readJson = (file) => new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
        try {
            resolve(JSON.parse(reader.result));
        } catch (e) {
            reject(new Error('That file is not a Pintheon keystore.'));
        }
    };
    reader.onerror = () => reject(new Error('The file could not be read.'));
    reader.readAsText(file);
});

export const Login = ({ onLoggedIn }) => {
    const [file, setFile] = useState(null);
    const [password, setPassword] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);

    const submit = async (event) => {
        event.preventDefault();
        setBusy(true);
        setError(null);
        try {
            const keystore = session.boot.preview ? null : await crypto.openKeystore(await readJson(file), password);
            onLoggedIn(await session.login(keystore));
        } catch (e) {
            setError(e.status === 401 ? 'This keystore does not belong to this node, or the page is out of date. Reload and try again.' : e.message);
            setBusy(false);
        }
    };

    return html`
        <main class="card narrow">
            <img class="brand" src=${session.boot.logo} alt="" />
            <h1>Log in</h1>
            <p>Choose this node's keystore file and enter its password.</p>
            <form onSubmit=${submit}>
                <${Field} label="Keystore file">
                    <input type="file" accept="application/json,.json" required=${!session.boot.preview} onChange=${(e) => setFile(e.target.files[0] || null)} />
                <//>
                <${Field} label="Password">
                    <input type="password" required=${!session.boot.preview} value=${password} onInput=${(e) => setPassword(e.target.value)} autocomplete="current-password" />
                <//>
                <${Notice}>${error}<//>
                <${Button} type="submit" busy=${busy} disabled=${!file && !session.boot.preview}>Log in<//>
            </form>
        </main>`;
};
