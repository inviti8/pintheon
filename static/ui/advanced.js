// The on-chain side of the node: its wallet, and what can be done with a file
// on the network. Kept out of the everyday screens; most owners never need it.

import { html, useState, useEffect } from './vendor/preact-htm.js';
import * as session from './session.js';
import { Button, Field, Notice, Dialog, CopyButton } from './widgets.js';

const STROOPS = 10000000;
const LABELS = { xlm: 'XLM', opus: 'OPUS' };
const ADDRESS = '[GCM][A-Z2-7]{55,68}';

const xlm = (stroops) => {
    const value = Number(stroops) / STROOPS;
    return value.toLocaleString(undefined, { maximumFractionDigits: 7 });
};

const tokenized = (file) => Boolean(file.ContractID) && !file.MintPending;

// A form that ends in a network transaction. It stays open while the
// transaction is confirmed, then shows the outcome and a link to it.
const TransactionDialog = ({ title, action, submit, update, onClose, disabled = false, children }) => {
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const [done, setDone] = useState(null);

    const run = async (event) => {
        event.preventDefault();
        setBusy(true);
        setError(null);
        try {
            const data = await submit();
            if (data && data.file_list) update(data);
            setDone((data && data.transaction_data) || {});
        } catch (e) {
            // The node sends its current state along with a failure too.
            if (e.body && e.body.file_list) update(e.body);
            setError(e.message);
        }
        setBusy(false);
    };

    if (done) {
        return html`
            <${Dialog} title=${title} onClose=${onClose}>
                <${Notice} kind="info">Confirmed on the network.<//>
                ${done.transaction_url ? html`<p><a href=${done.transaction_url} target="_blank" rel="noopener noreferrer">View the transaction</a></p>` : null}
                <div class="dialog-actions"><${Button} onClick=${onClose}>Done<//></div>
            <//>`;
    }

    return html`
        <${Dialog} title=${title} onClose=${busy ? (e) => e && e.preventDefault && e.preventDefault() : onClose}>
            <form onSubmit=${run}>
                ${children}
                ${busy ? html`<p class="muted">Waiting for the network to confirm. This can take up to a minute.</p>` : null}
                <${Notice}>${error}<//>
                <div class="dialog-actions">
                    <${Button} kind="quiet" disabled=${busy} onClick=${onClose}>${error ? 'Close' : 'Cancel'}<//>
                    <${Button} type="submit" busy=${busy} disabled=${disabled}>${action}<//>
                </div>
            </form>
        <//>`;
};

const SendDialog = ({ token, update, onClose }) => {
    const [amount, setAmount] = useState('');
    const [to, setTo] = useState('');
    const label = LABELS[token.Name] || token.Name;
    const submit = () => session.call('/send_token', { name: token.Name, token_id: token.TokenId, amount, to_address: to.trim() });
    return html`
        <${TransactionDialog} title=${'Send ' + label} action=${amount ? 'Send ' + amount + ' ' + label : 'Send'} submit=${submit} update=${update} onClose=${onClose}>
            <${Field} label="Amount" hint=${'Whole ' + label + ' only. Balance: ' + token.Balance}>
                <input type="number" required min="1" step="1" value=${amount} onInput=${(e) => setAmount(e.target.value)} />
            <//>
            <${Field} label="To address" hint="A payment cannot be reversed. Check the address.">
                <input type="text" required pattern=${ADDRESS} title="A Stellar address" value=${to} onInput=${(e) => setTo(e.target.value)} autocomplete="off" spellcheck=${false} />
            <//>
        <//>`;
};

const TokenizeDialog = ({ file, update, onClose }) => {
    const [allocation, setAllocation] = useState('');
    const submit = () => session.call('/tokenize_file', { cid: file.CID, allocation });
    return html`
        <${TransactionDialog} title=${'Create a token for ' + file.Name} action=${file.MintPending ? 'Finish' : 'Create token'} submit=${submit} update=${update} onClose=${onClose}>
            <p>This creates a token contract for the file and issues the first tokens to this node's wallet. It cannot be undone.</p>
            ${file.MintPending ? html`<${Notice} kind="info">The contract already exists; issuing the tokens did not finish last time.<//>` : null}
            <${Field} label="Tokens to issue">
                <input type="number" required min="1" step="1" value=${allocation} onInput=${(e) => setAllocation(e.target.value)} />
            <//>
        <//>`;
};

const SendFileTokenDialog = ({ file, update, onClose }) => {
    const [amount, setAmount] = useState('');
    const [to, setTo] = useState('');
    const submit = () => session.call('/send_file_token', { cid: file.CID, amount, to_address: to.trim() });
    return html`
        <${TransactionDialog} title=${'Send tokens of ' + file.Name} action=${amount ? 'Send ' + amount : 'Send'} submit=${submit} update=${update} onClose=${onClose}>
            <${Field} label="Amount" hint=${'This node holds ' + file.Balance + '.'}>
                <input type="number" required min="1" max=${file.Balance} step="1" value=${amount} onInput=${(e) => setAmount(e.target.value)} />
            <//>
            <${Field} label="To address" hint="A transfer cannot be reversed. Check the address.">
                <input type="text" required pattern=${ADDRESS} title="A Stellar address" value=${to} onInput=${(e) => setTo(e.target.value)} autocomplete="off" spellcheck=${false} />
            <//>
        <//>`;
};

const PublishDialog = ({ file, update, onClose }) => {
    const encrypted = Boolean(file.Encrypted) && file.Encrypted !== 'false';
    const submit = () => session.call('/publish_file', {
        name: file.Name, cid: file.CID, encrypted: encrypted ? 'true' : 'false', receiver_pub: file.ReceiverPub || '',
    });
    return html`
        <${TransactionDialog} title=${'Announce ' + file.Name} action="Announce" submit=${submit} update=${update} onClose=${onClose}>
            <p>This records on the network that this node published the file${encrypted ? ', and for whom it was encrypted' : ''}. The record is public and permanent.</p>
        <//>`;
};

const PinDialog = ({ file, update, onClose }) => {
    const [info, setInfo] = useState(null);
    const [infoError, setInfoError] = useState(null);
    const [price, setPrice] = useState('');
    const [quantity, setQuantity] = useState('');

    useEffect(() => {
        (async () => {
            try {
                const data = await session.get('/pin_service_info');
                if (!data.success) throw new Error(data.error || 'The pinning service did not answer.');
                setInfo(data);
                setPrice(String(data.min_offer_price / STROOPS));
                setQuantity(String(data.min_pin_qty));
            } catch (e) {
                setInfoError(e.message);
            }
        })();
    }, []);

    if (infoError || !info) {
        return html`
            <${Dialog} title=${'Request copies of ' + file.Name} onClose=${onClose}>
                ${infoError ? html`<${Notice}>Could not read the pinning service's terms: ${infoError}<//>` : html`<p class="muted">Reading the pinning service's terms</p>`}
                <div class="dialog-actions"><${Button} kind="quiet" onClick=${onClose}>Close<//></div>
            <//>`;
    }

    const stroops = Math.round(Number(price) * STROOPS);
    const copies = Number(quantity);
    const valid = Number.isFinite(stroops) && stroops >= info.min_offer_price && Number.isInteger(copies) && copies >= info.min_pin_qty;
    const total = valid ? stroops * copies + info.pin_fee : null;
    const submit = () => session.call('/create_pin', { cid: file.CID, filename: file.Name, offer_price: String(stroops), pin_qty: String(copies) });

    return html`
        <${TransactionDialog} title=${'Request copies of ' + file.Name} action=${total === null ? 'Pay' : 'Pay ' + xlm(total) + ' XLM'}
            submit=${submit} update=${update} onClose=${onClose} disabled=${!valid || !info.has_available_slots}>
            <p>Other nodes keep a copy of the file and are paid from this node's wallet for each copy.</p>
            ${info.has_available_slots ? null : html`<${Notice} kind="warning">The pinning service has no free slots right now. Try again later.<//>`}
            <${Field} label="Payment per copy (XLM)" hint=${'At least ' + xlm(info.min_offer_price) + ' XLM.'}>
                <input type="number" required min=${info.min_offer_price / STROOPS} step="0.0000001" value=${price} onInput=${(e) => setPrice(e.target.value)} />
            <//>
            <${Field} label="Copies" hint=${'At least ' + info.min_pin_qty + '.'}>
                <input type="number" required min=${info.min_pin_qty} step="1" value=${quantity} onInput=${(e) => setQuantity(e.target.value)} />
            <//>
            ${total === null ? null : html`<p>Total: ${xlm(stroops * copies)} XLM for the copies + ${xlm(info.pin_fee)} XLM service fee = <strong>${xlm(total)} XLM</strong>.</p>`}
        <//>`;
};

const CancelPinDialog = ({ file, update, onClose }) => {
    const submit = () => session.call('/cancel_pin', { cid: file.CID });
    return html`
        <${TransactionDialog} title=${'Cancel the request for ' + file.Name} action="Cancel the request" submit=${submit} update=${update} onClose=${onClose}>
            <p>No further copies will be made. ${file.PinsRemaining} of ${file.PinQty} copies had not been taken yet; nodes that already hold a copy keep it.</p>
        <//>`;
};

const DIALOGS = { send: SendDialog, tokenize: TokenizeDialog, sendFileToken: SendFileTokenDialog, publish: PublishDialog, pin: PinDialog, cancelPin: CancelPinDialog };

const FileRow = ({ file, open, pinning }) => html`
    <tr>
        <td>${file.Name}</td>
        <td>
            ${tokenized(file)
                ? html`<span>${file.Balance} held</span>`
                : html`<span class="muted">${file.MintPending ? 'Not finished' : 'None'}</span>`}
        </td>
        ${pinning ? html`<td>
            ${file.Pinned
                ? html`<span>${Number(file.PinQty) - Number(file.PinsRemaining)} of ${file.PinQty} copies made</span>`
                : html`<span class="muted">Not requested</span>`}
        </td>` : null}
        <td class="row-actions">
            ${tokenized(file)
                ? html`<${Button} kind="quiet" disabled=${!(Number(file.Balance) > 0)} onClick=${() => open('sendFileToken', { file })}>Send tokens<//>`
                : html`<${Button} kind="quiet" onClick=${() => open('tokenize', { file })}>${file.MintPending ? 'Finish token' : 'Create token'}<//>`}
            <${Button} kind="quiet" onClick=${() => open('publish', { file })}>Announce<//>
            ${!pinning ? null : file.Pinned
                ? html`<${Button} kind="quiet-danger" onClick=${() => open('cancelPin', { file })}>Cancel request<//>`
                : html`<${Button} kind="quiet" onClick=${() => open('pin', { file })}>Request copies<//>`}
        </td>
    </tr>`;

// Shown in place of the network actions on a node that was set up without a
// launch token, until its owner funds the account and turns them on.
const Activate = ({ dash, update }) => {
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const needed = dash.xlm_required || 10;
    const turnOn = async () => {
        setBusy(true);
        setError(null);
        try {
            update(await session.call('/activate_network'));
        } catch (e) {
            setError(e.message);
        }
        setBusy(false);
    };
    return html`
        <h2>Network features are off</h2>
        <p>Your node does not need them: files, your homepage, databases and apps all work as they are.</p>
        <p class="muted">Turning them on lets the node create tokens for files${dash.pinning_available ? ', announce files publicly, and pay other nodes to keep copies' : ' and announce files publicly'}. To turn them on:</p>
        <ol>
            <li>Send at least ${needed} XLM to the wallet address above. The balance here updates within a minute of it arriving.</li>
            <li>Press the button below. The node joins the Heavymeta collective and creates its own record on the Stellar network, paid from the wallet. Both are public and cannot be undone.</li>
        </ol>
        ${busy ? html`<p class="muted">Waiting for the network to confirm. This can take a few minutes.</p>` : null}
        <${Notice}>${error}<//>
        <${Button} busy=${busy} onClick=${turnOn}>Turn on network features<//>`;
};

export const Advanced = ({ dash, update }) => {
    const [dialog, setDialog] = useState(null);
    const open = (type, props) => setDialog({ type, props });
    const tokens = dash.token_info || [];
    const files = (dash.file_list || []).filter((file) => file.Type !== 'directory');
    const ActiveDialog = dialog ? DIALOGS[dialog.type] : null;
    const off = dash.network_features === 'off';
    const pinning = Boolean(dash.pinning_available);

    return html`
        <section>
            <header class="section-head"><h1>Advanced</h1></header>
            ${off
                ? html`<p class="muted">Your node has a wallet address for the Stellar network. It is empty and unused until you turn network features on.</p>`
                : html`<p class="muted">Your node has a wallet on the Stellar network. Everything on this page is paid from it, is public, and cannot be undone.</p>`}
            ${dash.warning ? html`<${Notice} kind="warning">${dash.warning}<//>` : null}

            <h2>Wallet</h2>
            <dl class="details">
                <div class="detail">
                    <dt>Address</dt>
                    <dd><span class="detail-value">${dash.address || 'Not available'}</span>${dash.address ? html` <${CopyButton} text=${dash.address} />` : null}</dd>
                </div>
            </dl>
            <details class="terms">
                <summary>Show the address as a QR code</summary>
                <img class="qr" src=${session.boot.wallet_qr} alt="QR code of the wallet address" />
            </details>
            ${tokens.length === 0
                ? html`<p class="empty">No balances to show.</p>`
                : html`
                <table class="table spaced">
                    <thead><tr><th>Asset</th><th class="number">Balance</th><th></th></tr></thead>
                    <tbody>
                        ${tokens.map((token) => html`
                            <tr key=${token.TokenId}>
                                <td>${LABELS[token.Name] || token.Name}</td>
                                <td class="number">${token.Balance}</td>
                                <td class="row-actions">
                                    <${Button} kind="quiet" disabled=${!(Number(token.Balance) >= 1)} onClick=${() => open('send', { token })}>Send<//>
                                </td>
                            </tr>`)}
                    </tbody>
                </table>`}

            ${off ? html`<${Activate} dash=${dash} update=${update} />` : html`
            <h2>Files on the network</h2>
            <p class="muted">${pinning ? 'Create a token for a file, announce it publicly, or pay other nodes to keep copies of it.' : 'Create a token for a file, or announce it publicly.'}</p>`}
            ${off ? null : files.length === 0
                ? html`<p class="empty">Upload a file first.</p>`
                : html`
                <table class="table">
                    <thead><tr><th>File</th><th>Token</th>${pinning ? html`<th>Copies</th>` : null}<th></th></tr></thead>
                    <tbody>${files.map((file) => html`<${FileRow} key=${file.CID} file=${file} open=${open} pinning=${pinning} />`)}</tbody>
                </table>`}

            ${ActiveDialog ? html`<${ActiveDialog} ...${dialog.props} update=${update} onClose=${() => setDialog(null)} />` : null}
        </section>`;
};
