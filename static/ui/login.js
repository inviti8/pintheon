import { html, useState, useEffect } from './vendor/preact-htm.js';
import * as crypto from './crypto.js';
import * as session from './session.js';
import { Button, Dialog, Field, Notice } from './widgets.js';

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

const balanceText = ({ balance }) => {
    if (balance === null) return 'Its balance could not be read just now.';
    return balance > 0 ? 'It holds ' + balance + ' XLM.' : 'It holds no XLM.';
};

// For an owner whose keystore is gone: the old node is set aside, and an
// empty one takes its place.
const LostKeystore = ({ onClose }) => {
    const [node, setNode] = useState(null);
    const [name, setName] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);

    useEffect(() => {
        session.get('/admin/reset').then(setNode, (e) => setError(e.message));
    }, []);

    const reset = async (event) => {
        event.preventDefault();
        setBusy(true);
        setError(null);
        try {
            await session.callJson('/admin/reset', { name: name.trim() });
            await session.forget();
            window.location.reload();
        } catch (e) {
            setError(e.message);
            setBusy(false);
        }
    };

    return html`
        <${Dialog} title="Lost your keystore?" onClose=${onClose}>
            <p>Look for a file called <strong>pintheon-keystore.json</strong> first, in your downloads and backups. Nobody can make you a new one or reset its password.</p>
            <p>Without it you can only start again with an empty node:</p>
            <ul>
                <li>Your file list, homepage, databases, settings and app keys move to a folder called <strong>set-aside</strong>, inside Pintheon's data folder on this computer. Nothing is deleted, so the old node can be put back if the keystore turns up.</li>
                <li>Files you already shared stay public at their links. This does not take them down.</li>
                <li>Apps and agents need new keys.</li>
            </ul>
            ${node ? html`
                <${Notice} kind="warning"><strong>Money in the old node's account cannot be reached without the keystore.</strong> ${balanceText(node)} Account: <code class="address">${node.address}</code><//>
                <form onSubmit=${reset}>
                    <${Field} label=${html`Type the node's name, <strong>${node.name}</strong>, to confirm`}>
                        <input type="text" value=${name} onInput=${(e) => setName(e.target.value)} autocomplete="off" spellcheck=${false} />
                    <//>
                    <${Notice}>${error}<//>
                    <div class="dialog-actions">
                        <${Button} kind="quiet" disabled=${busy} onClick=${onClose}>Cancel<//>
                        <${Button} type="submit" kind="danger" busy=${busy} disabled=${name.trim() !== (node.name || '').trim()}>Start again with an empty node<//>
                    </div>
                </form>` : html`
                <${Notice}>${error}<//>
                <div class="dialog-actions"><${Button} kind="quiet" onClick=${onClose}>Close<//></div>`}
        <//>`;
};

export const Login = ({ onLoggedIn }) => {
    const [file, setFile] = useState(null);
    const [password, setPassword] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const [lost, setLost] = useState(false);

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
            <button type="button" class="text-button" onClick=${() => setLost(true)}>Lost your keystore?</button>
            ${lost ? html`<${LostKeystore} onClose=${() => setLost(false)} />` : null}
        </main>`;
};
