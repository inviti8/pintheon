import { html, useState } from './vendor/preact-htm.js';
import * as session from './session.js';
import { Button, Field, Notice, Dialog, Confirm, CopyButton, formatSize } from './widgets.js';

const fileUrl = (dash, file) => {
    const host = dash.gateway || dash.host || window.location.host;
    return window.location.protocol + '//' + host + '/ipfs/' + file.CID;
};

const directoriesOf = (dash) => (dash.directory_list || []).map((d) => d.name).filter(Boolean);

const UploadDialog = ({ dash, onDone, onClose }) => {
    const [file, setFile] = useState(null);
    const [directory, setDirectory] = useState('');
    const [receiver, setReceiver] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);

    const submit = async (event) => {
        event.preventDefault();
        setBusy(true);
        setError(null);
        try {
            const to = receiver.trim();
            await session.call('/upload', { file, encrypted: to ? 'true' : 'false', receiver_pub: to || undefined, directory: directory || undefined });
            await onDone();
            onClose();
        } catch (e) {
            setError(e.message);
            setBusy(false);
        }
    };

    return html`
        <${Dialog} title="Upload a file" onClose=${onClose}>
            <form onSubmit=${submit}>
                <${Field} label="File">
                    <input type="file" required onChange=${(e) => setFile(e.target.files[0] || null)} />
                <//>
                <${Field} label="Directory" hint="Files in a directory are published together under one address.">
                    <select value=${directory} onChange=${(e) => setDirectory(e.target.value)}>
                        <option value="">None</option>
                        ${directoriesOf(dash).map((name) => html`<option value=${'/' + name}>${name}</option>`)}
                    </select>
                <//>
                <details class="terms">
                    <summary>Encrypt for one recipient</summary>
                    <${Field} label="Recipient's public key" hint="Only the holder of the matching key can open the file. Leave empty to upload it as it is.">
                        <input type="text" value=${receiver} onInput=${(e) => setReceiver(e.target.value)} autocomplete="off" spellcheck=${false} />
                    <//>
                </details>
                <${Notice}>${error}<//>
                <div class="dialog-actions">
                    <${Button} kind="quiet" disabled=${busy} onClick=${onClose}>Cancel<//>
                    <${Button} type="submit" busy=${busy} disabled=${!file}>Upload<//>
                </div>
            </form>
        <//>`;
};

const DirectoryDialog = ({ onDone, onClose }) => {
    const [name, setName] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);

    const submit = async (event) => {
        event.preventDefault();
        setBusy(true);
        setError(null);
        try {
            if (name.includes('/') || name.includes('\\')) throw new Error('A directory name cannot contain slashes.');
            await session.call('/create_directory', { name: name.trim() });
            await onDone();
            onClose();
        } catch (e) {
            setError(e.message);
            setBusy(false);
        }
    };

    return html`
        <${Dialog} title="New directory" onClose=${onClose}>
            <form onSubmit=${submit}>
                <${Field} label="Name">
                    <input type="text" required maxlength="64" value=${name} onInput=${(e) => setName(e.target.value)} />
                <//>
                <${Notice}>${error}<//>
                <div class="dialog-actions">
                    <${Button} kind="quiet" disabled=${busy} onClick=${onClose}>Cancel<//>
                    <${Button} type="submit" busy=${busy}>Create<//>
                </div>
            </form>
        <//>`;
};

export const Files = ({ dash, refresh }) => {
    const [filter, setFilter] = useState('');
    const [dialog, setDialog] = useState(null);

    const files = (dash.file_list || []).filter((f) =>
        !filter || String(f.Name).toLowerCase().includes(filter.toLowerCase()));
    const directories = directoriesOf(dash);

    const remove = (file) => async () => {
        await session.call('/remove_file', { cid: file.CID });
        await refresh();
    };

    return html`
        <section>
            <header class="section-head">
                <h1>Files</h1>
                <div class="actions">
                    <${Button} kind="quiet" onClick=${() => setDialog({ type: 'directory' })}>New directory<//>
                    <${Button} onClick=${() => setDialog({ type: 'upload' })}>Upload<//>
                </div>
            </header>

            ${directories.length ? html`<p class="muted">Directories: ${directories.join(', ')}</p>` : null}

            <input class="search" type="search" placeholder="Filter by name" value=${filter} onInput=${(e) => setFilter(e.target.value)} aria-label="Filter files by name" />

            ${files.length === 0
                ? html`<p class="empty">${filter ? 'No file matches that name.' : 'No files yet. Upload one to pin it on this node.'}</p>`
                : html`
                <table class="table">
                    <thead><tr><th>Name</th><th>Size</th><th>Directory</th><th></th></tr></thead>
                    <tbody>
                        ${files.map((file) => html`
                            <tr key=${file.CID}>
                                <td>
                                    <a href=${fileUrl(dash, file)} target="_blank" rel="noopener noreferrer">${file.Name}</a>
                                    ${file.Encrypted && file.Encrypted !== 'false' ? html` <span class="badge">encrypted</span>` : null}
                                    ${file.Pinned && dash.pinning_available ? html` <span class="badge">pinned</span>` : null}
                                </td>
                                <td>${formatSize(file.Size)}</td>
                                <td>${file.Directory && file.Directory !== '/' ? String(file.Directory).replace(/^\//, '') : ''}</td>
                                <td class="row-actions">
                                    <${CopyButton} text=${fileUrl(dash, file)} label="Copy link" />
                                    <${Button} kind="quiet-danger" onClick=${() => setDialog({ type: 'remove', file })}>Delete<//>
                                </td>
                            </tr>`)}
                    </tbody>
                </table>`}

            ${dialog && dialog.type === 'upload' ? html`<${UploadDialog} dash=${dash} onDone=${refresh} onClose=${() => setDialog(null)} />` : null}
            ${dialog && dialog.type === 'directory' ? html`<${DirectoryDialog} onDone=${refresh} onClose=${() => setDialog(null)} />` : null}
            ${dialog && dialog.type === 'remove' ? html`
                <${Confirm} title="Delete this file?" action="Delete"
                    message=${'"' + dialog.file.Name + '" will be unpinned from this node. Copies held by other nodes are not affected.'}
                    onConfirm=${remove(dialog.file)} onClose=${() => setDialog(null)} />` : null}
        </section>`;
};
