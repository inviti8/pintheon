// Private Mail. A first, plain version for tests: contacts and text.
// Everything a contact sent is put on the page as text, never as markup.

import { html, useState, useEffect, useCallback } from './vendor/preact-htm.js';
import * as session from './session.js';
import { Button, Field, Notice, Dialog, Confirm, CopyButton } from './widgets.js';

const call = (action, fields) => session.callJson('/admin/mail/' + action, fields);

const STATES = {
    waiting: 'Waiting',
    sent: 'Sent',
    delivered: 'Delivered',
    'not-sent': 'Not sent',
};

const when = (value) => {
    if (!value) return '';
    const date = new Date(typeof value === 'number' ? value * 1000 : value);
    return isNaN(date) ? '' : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
};

const label = (contact) => contact.name || 'A contact nobody here invited';

const AddDialog = ({ mode, onDone, onClose }) => {
    const [name, setName] = useState('');
    const [link, setLink] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const [invitation, setInvitation] = useState(null);

    const submit = async (event) => {
        event.preventDefault();
        setBusy(true);
        setError(null);
        try {
            if (mode === 'invite') {
                setInvitation((await call('invite', { name })).link);
                onDone();
            } else {
                await call('accept', { name, link });
                onDone();
                onClose();
            }
        } catch (e) {
            setError(e.message);
        }
        setBusy(false);
    };

    if (invitation) {
        return html`
            <${Dialog} title=${'Invitation for ' + name} onClose=${onClose}>
                <p>Give this to ${name} in person, or through a channel you already trust. It works once. Whoever sees it on the way could use it first, so compare the safety number afterwards.</p>
                <textarea class="code" rows="5" readonly value=${invitation}></textarea>
                <div class="dialog-actions">
                    <${CopyButton} text=${invitation} label="Copy invitation" />
                    <${Button} onClick=${onClose}>Done<//>
                </div>
            <//>`;
    }

    return html`
        <${Dialog} title=${mode === 'invite' ? 'Invite someone' : 'Use an invitation'} onClose=${onClose}>
            <form onSubmit=${submit}>
                <${Field} label="Name" hint="Your own name for this contact. They do not see it.">
                    <input type="text" required maxlength="60" value=${name} onInput=${(e) => setName(e.target.value)} />
                <//>
                ${mode === 'accept' ? html`
                    <${Field} label="Invitation" hint="The text you were given.">
                        <textarea class="code" rows="5" required value=${link} onInput=${(e) => setLink(e.target.value)}></textarea>
                    <//>` : null}
                <${Notice}>${error}<//>
                <div class="dialog-actions">
                    <${Button} kind="quiet" disabled=${busy} onClick=${onClose}>Cancel<//>
                    <${Button} type="submit" busy=${busy}>${mode === 'invite' ? 'Make invitation' : 'Connect'}<//>
                </div>
            </form>
        <//>`;
};

const SafetyDialog = ({ contact, onDone, onClose }) => {
    const [code, setCode] = useState(null);
    const [error, setError] = useState(null);
    const [busy, setBusy] = useState(false);

    useEffect(() => {
        call('safety', { contact: contact.row }).then((result) => setCode(result.code), (e) => setError(e.message));
    }, [contact.row]);

    const confirm = async () => {
        setBusy(true);
        try {
            await call('compared', { contact: contact.row, code });
            await onDone();
            onClose();
        } catch (e) {
            setError(e.message);
        }
        setBusy(false);
    };

    return html`
        <${Dialog} title=${'Safety number with ' + label(contact)} onClose=${onClose}>
            <p>Read this number to each other by phone or in person. If both see the same, nobody stands between you. A number received through Private Mail itself proves nothing.</p>
            ${code ? html`<p class="mail-safety">${code}</p>` : null}
            <${Notice}>${error}<//>
            <div class="dialog-actions">
                <${Button} kind="quiet" onClick=${onClose}>Not now<//>
                <${Button} busy=${busy} disabled=${!code} onClick=${confirm}>We compared it, it is the same<//>
            </div>
        <//>`;
};

const Thread = ({ contact, reload }) => {
    const [thread, setThread] = useState(null);
    const [text, setText] = useState('');
    const [anyway, setAnyway] = useState(false);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const [safety, setSafety] = useState(false);

    const load = useCallback(async () => {
        try {
            setThread(await call('messages', { contact: contact.row }));
        } catch (e) {
            setError(e.message);
        }
    }, [contact.row]);

    useEffect(() => {
        setThread(null);
        setError(null);
        load();
        const timer = setInterval(load, 3000);
        return () => clearInterval(timer);
    }, [load]);

    const send = async (event) => {
        event.preventDefault();
        setBusy(true);
        setError(null);
        try {
            await call('send', { contact: contact.row, text, anyway });
            setText('');
            await load();
        } catch (e) {
            setError(e.message);
        }
        setBusy(false);
    };

    return html`
        <div class="mail-thread">
            <header class="section-head">
                <h2>${label(contact)}</h2>
                ${contact.ready ? html`<${Button} kind="quiet" onClick=${() => setSafety(true)}>Safety number<//>` : null}
            </header>
            ${contact.calls_themselves && contact.calls_themselves !== 'mail' ? html`<p class="muted">Calls themselves "${contact.calls_themselves}". Anyone can choose any name.</p>` : null}
            ${contact.gone ? html`<${Notice} kind="warning">This contact has removed the connection. What you received stays here.<//>` : null}
            ${!contact.ready && !contact.gone ? html`<${Notice} kind="info">Nobody has used this invitation yet.<//>` : null}
            ${contact.ready && !contact.compared ? html`<${Notice} kind="warning">Not compared yet. Someone used the invitation you made for ${label(contact)}. Compare the safety number before you write anything private.<//>` : null}
            ${contact.ready && !contact.unchanging ? html`<${Notice} kind="warning">This contact's mail could change or disappear after it arrives. What this node has recorded stays.<//>` : null}
            ${thread && thread.missing ? html`<${Notice} kind="warning">Something from ${label(contact)} did not arrive: ${thread.missing === 1 ? 'one message' : thread.missing >= 1000 ? 'many messages' : thread.missing + ' messages'}.<//>` : null}

            ${thread === null ? html`<p class="muted">Loading</p>` : thread.messages.length === 0 ? html`<p class="empty">No mail yet.</p>` : html`
                <ol class="mail-list">
                    ${thread.messages.map((m) => html`
                        <li key=${m.row} class=${m.out ? 'mail-item mail-out' : 'mail-item'}>
                            <div class="mail-meta">${m.out ? (m.taken_over ? 'Sent from this mailbox, not written here' : 'You') : label(contact)} · ${when(m.time)}${m.out ? ' · ' + (STATES[m.state] || 'Waiting') : ''}</div>
                            ${m.text === null ? html`<p class="muted">${label(contact)} sent something this node cannot show.</p>` : html`<p class="mail-text">${m.text}</p>`}
                            ${m.withdrawn ? html`<p class="muted">The sender asked to withdraw this.</p>` : null}
                            ${(m.changed || []).map((v) => html`
                                <div class="mail-changed">
                                    <div class="mail-meta">${label(contact)} sent a changed version · seen ${when(v.seen)}</div>
                                    <p class="mail-text">${v.text}</p>
                                </div>`)}
                        </li>`)}
                </ol>`}

            ${contact.ready ? html`
                <form onSubmit=${send}>
                    <textarea rows="4" maxlength="12000" required placeholder="Write a message" aria-label="Message" value=${text} onInput=${(e) => setText(e.target.value)}></textarea>
                    ${!contact.compared ? html`<label class="check"><input type="checkbox" checked=${anyway} onChange=${(e) => setAnyway(e.target.checked)} /> Send anyway, although the safety number was not compared</label>` : null}
                    <${Notice}>${error}<//>
                    <div class="dialog-actions"><${Button} type="submit" busy=${busy}>Send<//></div>
                </form>` : html`<${Notice}>${error}<//>`}

            ${safety ? html`<${SafetyDialog} contact=${contact} onDone=${reload} onClose=${() => setSafety(false)} />` : null}
        </div>`;
};

export const Mail = ({ path }) => {
    const [state, setState] = useState(null);
    const [problem, setProblem] = useState(null);
    // The contact is part of the address: #mail/<number>.
    const chosen = /^\d+$/.test(path || '') ? Number(path) : null;
    const setChosen = (row) => { window.location.hash = 'mail/' + row; };
    const [dialog, setDialog] = useState(null);
    const [busy, setBusy] = useState(false);

    const act = useCallback(async (action) => {
        try {
            setState(await call(action));
            setProblem(null);
        } catch (e) {
            setProblem({ message: e.message, reason: e.body && e.body.reason });
        }
    }, []);

    useEffect(() => {
        act('state');
        const timer = setInterval(() => act('state'), 3000);
        return () => clearInterval(timer);
    }, [act]);

    const press = (action) => async () => {
        setBusy(true);
        await act(action);
        setBusy(false);
    };

    if (state === null && !problem) return html`<section><h1>Mail</h1><p class="muted">Loading</p></section>`;

    const contacts = (state && state.contacts) || [];
    const contact = contacts.find((c) => c.row === chosen) || null;

    return html`
        <section>
            <header class="section-head">
                <h1>Mail</h1>
                ${state && state.open ? html`
                    <div class="actions">
                        <${Button} kind="quiet" onClick=${() => setDialog('accept')}>Use an invitation<//>
                        <${Button} onClick=${() => setDialog('invite')}>Invite someone<//>
                        <${Button} kind="quiet" busy=${busy} onClick=${press('lock')}>Lock now<//>
                    </div>` : null}
            </header>
            <${Notice} kind="info">A first version for testing. Text only, and only between Pintheon nodes.<//>
            ${problem ? html`<${Notice}>${problem.message}<//>` : null}
            ${problem && problem.reason === 'old-mailbox' ? html`<p><${Button} kind="danger" onClick=${() => setDialog('erase')}>Delete the old mailbox…<//></p>` : null}

            ${state && !state.open && state.opening ? html`
                <p class="muted">Private Mail is opening. On a slow disk this can take a minute.</p>` : null}
            ${state && !state.open && !state.opening ? html`
                <p>Private Mail is locked. Mail for you waits on the server meanwhile.</p>
                <${Button} busy=${busy} onClick=${press('open')}>Open<//>` : null}

            ${state && state.open ? html`
                <div class="mail">
                    <ul class="mail-contacts">
                        ${contacts.length === 0 ? html`<li class="muted">No contacts yet.</li>` : null}
                        ${contacts.map((c) => html`
                            <li key=${c.row}>
                                <button type="button" class=${c.row === chosen ? 'active' : ''} onClick=${() => setChosen(c.row)}>
                                    ${label(c)}
                                    ${c.gone ? html` <span class="badge">gone</span>` : !c.ready ? html` <span class="badge">invited</span>` : !c.compared ? html` <span class="badge">not compared yet</span>` : null}
                                </button>
                            </li>`)}
                    </ul>
                    ${contact ? html`<${Thread} key=${contact.row} contact=${contact} reload=${() => act('state')} />` : html`<p class="empty">Choose a contact, or invite someone.</p>`}
                </div>` : null}

            ${dialog === 'invite' || dialog === 'accept' ? html`<${AddDialog} mode=${dialog} onDone=${() => act('state')} onClose=${() => setDialog(null)} />` : null}
            ${dialog === 'erase' ? html`
                <${Confirm} title="Delete the old mailbox?" action="Delete"
                    message="The mail program holds the mailbox of a node that was here before: its contacts, its keys and its mail. This node cannot open it. Deleting it cannot be undone, and its contacts will have to be invited again."
                    onConfirm=${() => act('erase_old')} onClose=${() => setDialog(null)} />` : null}
        </section>`;
};
