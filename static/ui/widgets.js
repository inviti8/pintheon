// Small shared pieces: buttons with a busy state, fields, dialogs, notices.

import { html, useState, useEffect, useRef } from './vendor/preact-htm.js';

export const Button = ({ kind = 'primary', busy = false, disabled = false, onClick, type = 'button', children }) => html`
    <button type=${type} class=${'button button-' + kind} disabled=${disabled || busy} onClick=${onClick}>
        ${busy ? html`<span class="spinner" aria-hidden="true"></span>` : null}${children}
    </button>`;

export const Field = ({ label, hint, children }) => html`
    <label class="field">
        <span class="field-label">${label}</span>
        ${children}
        ${hint ? html`<span class="field-hint">${hint}</span>` : null}
    </label>`;

export const Notice = ({ kind = 'error', children }) =>
    children ? html`<p class=${'notice notice-' + kind} role=${kind === 'error' ? 'alert' : 'status'}>${children}</p>` : null;

export const Dialog = ({ title, onClose, children }) => {
    const ref = useRef(null);
    useEffect(() => {
        const dialog = ref.current;
        if (dialog && !dialog.open) dialog.showModal();
    }, []);
    return html`
        <dialog ref=${ref} class="dialog" onClose=${onClose} onCancel=${onClose}>
            <h2>${title}</h2>
            ${children}
        </dialog>`;
};

// Asks before doing something that cannot be undone, then shows progress and
// any failure in place.
export const Confirm = ({ title, message, action = 'Confirm', kind = 'danger', onConfirm, onClose }) => {
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const run = async () => {
        setBusy(true);
        setError(null);
        try {
            await onConfirm();
            onClose();
        } catch (e) {
            setError(e.message);
            setBusy(false);
        }
    };
    return html`
        <${Dialog} title=${title} onClose=${onClose}>
            <p>${message}</p>
            <${Notice}>${error}<//>
            <div class="dialog-actions">
                <${Button} kind="quiet" disabled=${busy} onClick=${onClose}>Cancel<//>
                <${Button} kind=${kind} busy=${busy} onClick=${run}>${action}<//>
            </div>
        <//>`;
};

export const copyText = async (text) => {
    await navigator.clipboard.writeText(text);
};

export const CopyButton = ({ text, label = 'Copy' }) => {
    const [done, setDone] = useState(false);
    const copy = async () => {
        try {
            await copyText(text);
            setDone(true);
            setTimeout(() => setDone(false), 1500);
        } catch (e) {
            setDone(false);
        }
    };
    return html`<${Button} kind="quiet" onClick=${copy}>${done ? 'Copied' : label}<//>`;
};

export const formatSize = (value) => {
    const bytes = Number(value);
    if (!Number.isFinite(bytes)) return '';
    if (bytes < 1024) return bytes + ' B';
    const units = ['KB', 'MB', 'GB', 'TB'];
    let size = bytes / 1024;
    let unit = 0;
    while (size >= 1024 && unit < units.length - 1) {
        size /= 1024;
        unit += 1;
    }
    return size.toFixed(size < 10 ? 1 : 0) + ' ' + units[unit];
};

export const download = (content, filename, type = 'application/json') => {
    const url = URL.createObjectURL(content instanceof Blob ? content : new Blob([content], { type }));
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
};
