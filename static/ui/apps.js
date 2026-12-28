// Apps and agents that may use this node. Each gets its own key, limited to
// what it needs.

import { html, useState, useEffect, useCallback } from './vendor/preact-htm.js';
import * as session from './session.js';
import { Button, Field, Notice, Dialog, Confirm, CopyButton } from './widgets.js';

const FILES = [['none', 'No access'], ['read', 'See files and directories'], ['write', 'See and add files and directories']];
const DATA = [['none', 'No access'], ['read', 'Read'], ['write', 'Read, add and change rows'], ['structure', 'Rows, plus sheets, columns and page links']];
const FILES_SHORT = { read: 'sees files', write: 'adds files' };
const DATA_SHORT = { none: 'no access', read: 'read', write: 'change rows', structure: 'change structure' };

const call = (action, fields) => session.callJson('/data/' + action, fields);

const when = (stamp) => (stamp ? new Date(stamp).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : null);

// What a key may do, in a line.
const summary = (permissions, names) => {
    const parts = [];
    if (permissions.files !== 'none') parts.push(FILES_SHORT[permissions.files]);
    if (permissions.databases !== 'none') parts.push('all databases: ' + DATA_SHORT[permissions.databases]);
    Object.entries(permissions.only).forEach(([id, level]) => parts.push((names[id] || 'a deleted database') + ': ' + DATA_SHORT[level]));
    if (permissions.create_databases) parts.push('creates databases');
    if (permissions.homepage) parts.push('replaces the homepage');
    return parts.length ? parts.join('; ') : 'nothing';
};

const AddDialog = ({ databases, onDone, onClose }) => {
    const [name, setName] = useState('');
    const [files, setFiles] = useState('none');
    const [data, setData] = useState('none');
    const [only, setOnly] = useState({});
    const [create, setCreate] = useState(false);
    const [homepage, setHomepage] = useState(false);
    const [hours, setHours] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const [secret, setSecret] = useState(null);

    const submit = async (event) => {
        event.preventDefault();
        setBusy(true);
        setError(null);
        try {
            const result = await call('create_key', {
                name,
                permissions: { files, databases: data, only: Object.fromEntries(Object.entries(only).filter(([, level]) => level)), create_databases: create, homepage: files === 'write' && homepage },
                expires_hours: hours === '' ? null : Number(hours),
            });
            setSecret(result.secret);
            onDone(result.keys);
        } catch (e) {
            setError(e.message);
        }
        setBusy(false);
    };

    if (secret) {
        return html`
            <${Dialog} title="Key created" onClose=${onClose}>
                <p>Paste this key into the app. It is shown only this once: the node does not keep a copy it can show again.</p>
                <textarea class="code" rows="2" readonly value=${secret}></textarea>
                <div class="dialog-actions">
                    <${CopyButton} text=${secret} label="Copy key" />
                    <${Button} onClick=${onClose}>Done<//>
                </div>
            <//>`;
    }

    return html`
        <${Dialog} title="Connect an app or agent" onClose=${onClose}>
            <form onSubmit=${submit}>
                <${Field} label="Name" hint="For your own reference, such as the app's name.">
                    <input type="text" required maxlength="64" value=${name} onInput=${(e) => setName(e.target.value)} />
                <//>
                <${Field} label="Files">
                    <select value=${files} onChange=${(e) => setFiles(e.target.value)}>
                        ${FILES.map(([id, label]) => html`<option value=${id}>${label}</option>`)}
                    </select>
                <//>
                <${Field} label=${databases.length ? 'Databases, unless set below' : 'Databases'}>
                    <select value=${data} onChange=${(e) => setData(e.target.value)}>
                        ${DATA.map(([id, label]) => html`<option value=${id}>${label}</option>`)}
                    </select>
                <//>
                ${files === 'write' ? html`
                    <label class="check">
                        <input type="checkbox" checked=${homepage} onChange=${(e) => setHomepage(e.target.checked)} />
                        May replace the homepage that every visitor sees
                    </label>` : null}
                ${databases.map((d) => html`
                    <${Field} key=${d.id} label=${'Database: ' + d.name}>
                        <select value=${only[d.id] || ''} onChange=${(e) => setOnly({ ...only, [d.id]: e.target.value })}>
                            <option value="">Same as above</option>
                            ${DATA.map(([id, label]) => html`<option value=${id}>${label}</option>`)}
                        </select>
                    <//>`)}
                <label class="check">
                    <input type="checkbox" checked=${create} onChange=${(e) => setCreate(e.target.checked)} />
                    May create new databases, and manage the ones it creates
                </label>
                <${Field} label="Expires after (hours)" hint="Leave empty for a key that works until you remove it.">
                    <input type="number" min="1" step="1" value=${hours} onInput=${(e) => setHours(e.target.value)} />
                <//>
                <${Notice}>${error}<//>
                <div class="dialog-actions">
                    <${Button} kind="quiet" disabled=${busy} onClick=${onClose}>Cancel<//>
                    <${Button} type="submit" busy=${busy}>Create key<//>
                </div>
            </form>
        <//>`;
};

export const Apps = () => {
    const [keys, setKeys] = useState(null);
    const [databases, setDatabases] = useState([]);
    const [error, setError] = useState(null);
    const [dialog, setDialog] = useState(null);

    const load = useCallback(async () => {
        try {
            const [k, d] = await Promise.all([call('keys'), call('databases')]);
            setKeys(k.keys);
            setDatabases(d.databases);
            setError(null);
        } catch (e) {
            setError(e.message);
        }
    }, []);
    useEffect(() => { load(); }, [load]);

    const names = Object.fromEntries(databases.map((d) => [d.id, d.name]));
    const remove = (key) => async () => setKeys((await call('remove_key', { id: key.id })).keys);

    return html`
        <section>
            <header class="section-head">
                <h1>Apps</h1>
                <${Button} onClick=${() => setDialog({ type: 'add' })}>Connect an app or agent<//>
            </header>
            <p class="muted">An app or agent on this computer uses the node with a key you create here. Each key can do only what you allow, and stops working when you remove it.</p>
            <${Notice}>${error}<//>
            ${keys === null ? (error ? null : html`<p class="muted">Loading</p>`) : keys.length === 0
                ? html`<p class="empty">Nothing is connected.</p>`
                : html`
                <table class="table">
                    <thead><tr><th>Name</th><th>May</th><th>Last used</th><th>Expires</th><th></th></tr></thead>
                    <tbody>
                        ${keys.map((key) => html`
                            <tr key=${key.id}>
                                <td>${key.name} <span class="badge">${key.hint}…</span></td>
                                <td>${summary(key.permissions, names)}</td>
                                <td>${when(key.last_used) || 'Never'}</td>
                                <td>${when(key.expires) || 'Never'}</td>
                                <td class="row-actions">
                                    <${Button} kind="quiet-danger" onClick=${() => setDialog({ type: 'remove', key })}>Remove<//>
                                </td>
                            </tr>`)}
                    </tbody>
                </table>`}
            ${dialog && dialog.type === 'add' ? html`<${AddDialog} databases=${databases} onDone=${setKeys} onClose=${() => setDialog(null)} />` : null}
            ${dialog && dialog.type === 'remove' ? html`
                <${Confirm} title="Remove this key?" action="Remove"
                    message=${'"' + dialog.key.name + '" will no longer be able to use this node.'}
                    onConfirm=${remove(dialog.key)} onClose=${() => setDialog(null)} />` : null}
        </section>`;
};
