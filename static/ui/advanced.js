// The on-chain side of the node. Hidden from the main navigation; most owners
// never need it.

import { html } from './vendor/preact-htm.js';
import { CopyButton } from './widgets.js';

const LABELS = { xlm: 'XLM', opus: 'OPUS' };

export const Advanced = ({ dash }) => {
    const tokens = dash.token_info || [];
    return html`
        <section>
            <header class="section-head"><h1>Advanced</h1></header>
            <p class="muted">Your node has a wallet on the Stellar network. It pays the small network fees for publishing and pinning.</p>
            <h2>Wallet</h2>
            <dl class="details">
                <div class="detail">
                    <dt>Address</dt>
                    <dd><span class="detail-value">${dash.address || 'Not available'}</span>${dash.address ? html` <${CopyButton} text=${dash.address} />` : null}</dd>
                </div>
            </dl>
            ${tokens.length === 0
                ? html`<p class="empty">No balances to show.</p>`
                : html`
                <table class="table">
                    <thead><tr><th>Asset</th><th class="number">Balance</th></tr></thead>
                    <tbody>
                        ${tokens.map((token) => html`
                            <tr key=${token.TokenId}>
                                <td>${LABELS[token.Name] || token.Name}</td>
                                <td class="number">${token.Balance}</td>
                            </tr>`)}
                    </tbody>
                </table>`}
        </section>`;
};
