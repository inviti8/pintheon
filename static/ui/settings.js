import { html } from './vendor/preact-htm.js';
import * as session from './session.js';
import { CopyButton } from './widgets.js';

const Row = ({ label, value, copy = false }) => html`
    <div class="detail">
        <dt>${label}</dt>
        <dd><span class="detail-value">${value || 'Not available'}</span>${copy && value ? html` <${CopyButton} text=${value} />` : null}</dd>
    </div>`;

export const Settings = ({ dash }) => html`
    <section>
        <header class="section-head"><h1>Settings</h1></header>
        <h2>This node</h2>
        <dl class="details">
            <${Row} label="Name" value=${dash.name} />
            <${Row} label="Description" value=${dash.descriptor} />
            <${Row} label="Public address" value=${dash.gateway || dash.host} copy=${true} />
            <${Row} label="IPFS peer ID" value=${dash.peer_id} copy=${true} />
            <${Row} label="Version" value=${dash.version} />
            <${Row} label="Network" value=${session.boot.network} />
        </dl>
    </section>`;
