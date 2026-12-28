// Apps that may publish to this node. Each gets its own credential.

import { html, useState } from './vendor/preact-htm.js';
import * as session from './session.js';
import { Button, Field, Notice, Dialog, Confirm, CopyButton } from './widgets.js';

const AddDialog = ({ onDone, onClose }) => {
    const [name, setName] = useState('');
    const [appKey, setAppKey] = useState('');
    const [hours, setHours] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const [token, setToken] = useState(null);

    const submit = async (event) => {
        event.preventDefault();
        setBusy(true);
        setError(null);
        try {
            const expires = hours !== '' && Number(hours) > 0;
            const result = await session.call('/add_access_token', {
                name: name.trim(),
                stellar_25519_pub: appKey.trim(),
                timestamped: expires ? 'true' : 'false',
                timestamp: expires ? String(Math.round(Number(hours) * 3600)) : '0',
            });
            setToken(result.access_token);
            await onDone();
        } catch (e) {
            setError(e.message);
        }
        setBusy(false);
    };

    if (token) {
        return html`
            <${Dialog} title="Access token created" onClose=${onClose}>
                <p>Paste this token into the app. It is shown only once.</p>
                <textarea class="code" rows="5" readonly value=${token}></textarea>
                <div class="dialog-actions">
                    <${CopyButton} text=${token} label="Copy token" />
                    <${Button} onClick=${onClose}>Done<//>
                </div>
            <//>`;
    }

    return html`
        <${Dialog} title="Connect an app" onClose=${onClose}>
            <form onSubmit=${submit}>
                <${Field} label="App name">
                    <input type="text" required maxlength="64" value=${name} onInput=${(e) => setName(e.target.value)} />
                <//>
                <${Field} label="App public key" hint="The app shows this key in its settings.">
                    <input type="text" required value=${appKey} onInput=${(e) => setAppKey(e.target.value)} autocomplete="off" spellcheck=${false} />
                <//>
                <${Field} label="Expires after (hours)" hint="Leave empty for a token that does not expire.">
                    <input type="number" min="1" step="1" value=${hours} onInput=${(e) => setHours(e.target.value)} />
                <//>
                <${Notice}>${error}<//>
                <div class="dialog-actions">
                    <${Button} kind="quiet" disabled=${busy} onClick=${onClose}>Cancel<//>
                    <${Button} type="submit" busy=${busy}>Create token<//>
                </div>
            </form>
        <//>`;
};

export const Apps = ({ dash, refresh }) => {
    const [dialog, setDialog] = useState(null);
    const apps = dash.access_tokens || [];

    const remove = (app) => async () => {
        await session.call('/remove_access_token', { stellar_25519_pub: app.pub });
        await refresh();
    };

    return html`
        <section>
            <header class="section-head">
                <h1>Apps</h1>
                <${Button} onClick=${() => setDialog({ type: 'add' })}>Connect an app<//>
            </header>
            <p class="muted">A connected app can upload files and create directories on this node. Remove an app to cut off its access.</p>
            ${apps.length === 0
                ? html`<p class="empty">No apps are connected.</p>`
                : html`
                <table class="table">
                    <thead><tr><th>Name</th><th>Expires</th><th></th></tr></thead>
                    <tbody>
                        ${apps.map((app) => html`
                            <tr key=${app.pub}>
                                <td>${app.name}</td>
                                <td>${app.timestamped ? 'Yes' : 'Never'}</td>
                                <td class="row-actions">
                                    <${Button} kind="quiet-danger" onClick=${() => setDialog({ type: 'remove', app })}>Remove<//>
                                </td>
                            </tr>`)}
                    </tbody>
                </table>`}
            ${dialog && dialog.type === 'add' ? html`<${AddDialog} onDone=${refresh} onClose=${() => setDialog(null)} />` : null}
            ${dialog && dialog.type === 'remove' ? html`
                <${Confirm} title="Remove this app?" action="Remove"
                    message=${'"' + dialog.app.name + '" will no longer be able to publish to this node.'}
                    onConfirm=${remove(dialog.app)} onClose=${() => setDialog(null)} />` : null}
        </section>`;
};
