import { html, useState, useEffect } from './vendor/preact-htm.js';
import * as session from './session.js';
import { Button, Field, Notice, CopyButton, Confirm } from './widgets.js';

const Row = ({ label, value, copy = false }) => html`
    <div class="detail">
        <dt>${label}</dt>
        <dd><span class="detail-value">${value || 'Not available'}</span>${copy && value ? html` <${CopyButton} text=${value} />` : null}</dd>
    </div>`;

// Runs one settings change and reports its outcome next to the control.
const useAction = () => {
    const [state, setState] = useState({ busy: false, error: null, done: null });
    const run = async (work, done = 'Saved.') => {
        setState({ busy: true, error: null, done: null });
        try {
            await work();
            setState({ busy: false, error: null, done });
        } catch (e) {
            setState({ busy: false, error: e.message, done: null });
        }
    };
    return [state, run];
};

const Outcome = ({ state }) => html`<${Notice}>${state.error}<//><${Notice} kind="info">${state.done}<//>`;

const Logo = ({ dash, update }) => {
    const [file, setFile] = useState(null);
    const [state, run] = useAction();
    const save = (event) => {
        event.preventDefault();
        run(async () => update(await session.call('/update_logo', { file })), 'Logo updated.');
    };
    return html`
        <form class="panel" onSubmit=${save}>
            <h2>Logo</h2>
            <div class="inline">
                <img class="logo-preview" src=${dash.logo || session.boot.logo} alt="Current logo" />
                <input type="file" accept="image/*" required onChange=${(e) => setFile(e.target.files[0] || null)} aria-label="New logo image" />
                <${Button} type="submit" busy=${state.busy} disabled=${!file}>Change logo<//>
            </div>
            <${Outcome} state=${state} />
        </form>`;
};

const Address = ({ dash, update }) => {
    const [host, setHost] = useState(dash.host || '');
    const [state, run] = useAction();
    const save = (event) => {
        event.preventDefault();
        run(async () => {
            const data = await session.call('/update_gateway', { gateway: host.trim() });
            update(data);
            if (data.success === false) throw new Error('The address was saved on this node, but the network did not record it: ' + (data.error || 'unknown error'));
        }, 'Address updated.');
    };
    return html`
        <form class="panel" onSubmit=${save}>
            <h2>Public address</h2>
            <p class="muted">The domain where this node's files are reached. ${dash.network_features === 'off' ? '' : "Changing it is also recorded on the network, from the node's wallet."}</p>
            <div class="inline">
                <input type="text" required pattern="[A-Za-z0-9.\\-]+(:[0-9]+)?" title="A domain name, without https://" value=${host} onInput=${(e) => setHost(e.target.value)} aria-label="Public address" />
                <${Button} type="submit" busy=${state.busy} disabled=${host.trim() === (dash.host || '')}>Save<//>
            </div>
            <${Outcome} state=${state} />
        </form>`;
};

const HOMEPAGE_LABELS = { 'none': 'No homepage', 'ipfs-hash': 'One of this node\'s HTML files', 'upload': 'An uploaded website (ZIP)' };

const Homepage = ({ dash, update }) => {
    const custom = dash.customization || {};
    const types = custom.homepage_types || ['none', 'ipfs-hash', 'upload'];
    const current = Number(custom.homepage_type) || 0;
    const kind = types[current];
    const [hash, setHash] = useState(custom.homepage_hash && custom.homepage_hash !== 'none' ? custom.homepage_hash : '');
    const [zip, setZip] = useState(null);
    const [site, setSite] = useState(null);
    const [removing, setRemoving] = useState(false);
    const [state, run] = useAction();

    const readStatus = async () => setSite(await session.call('/homepage_status'));
    useEffect(() => {
        if (kind === 'upload') readStatus().catch(() => setSite(null));
    }, [kind]);

    const pages = (dash.file_list || []).filter((file) => file.Type === 'text/html');

    const setType = (event) => {
        const index = Number(event.target.value);
        run(async () => update(await session.callJson('/update_homepage_type', { homepage_type: index })));
    };
    const saveHash = (event) => {
        event.preventDefault();
        run(async () => {
            await session.callJson('/hash_is_html', { hash }).catch(() => { throw new Error('That is not an HTML file on this node.'); });
            update(await session.callJson('/update_homepage_hash', { hash }));
        });
    };
    const uploadSite = (event) => {
        event.preventDefault();
        run(async () => {
            await session.call('/upload_homepage', { file: zip });
            await readStatus();
        }, 'Website uploaded.');
    };
    const removeSite = async () => {
        await session.call('/remove_homepage');
        await readStatus();
    };

    return html`
        <div class="panel">
            <h2>Homepage</h2>
            <p class="muted">What visitors see at this node's public address.</p>
            <${Field} label="Show">
                <select value=${current} onChange=${setType} disabled=${state.busy}>
                    ${types.map((type, index) => html`<option value=${index}>${HOMEPAGE_LABELS[type] || type}</option>`)}
                </select>
            <//>
            ${kind === 'ipfs-hash' ? html`
                <form onSubmit=${saveHash}>
                    ${pages.length === 0
                        ? html`<p class="muted">Upload an HTML file first, then choose it here.</p>`
                        : html`
                        <div class="inline">
                            <select required value=${hash} onChange=${(e) => setHash(e.target.value)} aria-label="HTML file">
                                <option value="">Choose a file</option>
                                ${pages.map((file) => html`<option value=${file.CID}>${file.Name}</option>`)}
                            </select>
                            <${Button} type="submit" busy=${state.busy} disabled=${!hash || hash === custom.homepage_hash}>Use this file<//>
                        </div>`}
                </form>` : null}
            ${kind === 'upload' ? html`
                <form onSubmit=${uploadSite}>
                    <p>${site && site.exists ? 'A website is installed (' + site.index_file + ').' : 'No website is installed yet.'}</p>
                    <div class="inline">
                        <input type="file" accept=".zip,application/zip" required onChange=${(e) => setZip(e.target.files[0] || null)} aria-label="Website ZIP file" />
                        <${Button} type="submit" busy=${state.busy} disabled=${!zip}>${site && site.exists ? 'Replace website' : 'Upload website'}<//>
                        ${site && site.exists ? html`<${Button} kind="quiet-danger" onClick=${() => setRemoving(true)}>Remove<//>` : null}
                    </div>
                    <span class="field-hint">A ZIP file with an index.html at its top level.</span>
                </form>` : null}
            <${Outcome} state=${state} />
            ${removing ? html`
                <${Confirm} title="Remove the website?" action="Remove" message="The uploaded website's files are deleted from this node."
                    onConfirm=${removeSite} onClose=${() => setRemoving(false)} />` : null}
        </div>`;
};

const THEME_LABELS = { 'default': 'Heavymeta', 'dark': 'Dark', 'light': 'Light' };

export const applyTheme = (dash) => {
    const custom = (dash && dash.customization) || {};
    const name = (custom.themes || [])[custom.current_theme];
    if (name) document.documentElement.dataset.theme = name;
};

const Appearance = ({ dash, update }) => {
    const custom = dash.customization || {};
    const themes = custom.themes || ['default', 'dark', 'light'];
    const [state, run] = useAction();
    const choose = (event) => {
        const index = Number(event.target.value);
        run(async () => update(await session.callJson('/update_theme', { theme: index })));
    };
    return html`
        <div class="panel">
            <h2>Appearance</h2>
            <${Field} label="Theme">
                <select value=${Number(custom.current_theme) || 0} onChange=${choose} disabled=${state.busy}>
                    ${themes.map((name, index) => html`<option value=${index}>${THEME_LABELS[name] || name}</option>`)}
                </select>
            <//>
            <${Notice}>${state.error}<//>
        </div>`;
};

const Toml = () => {
    const [file, setFile] = useState(null);
    const [state, run] = useAction();
    const save = (event) => {
        event.preventDefault();
        run(async () => { await session.call('/update_stellar_toml', { file }); }, 'stellar.toml replaced.');
    };
    return html`
        <form class="panel" onSubmit=${save}>
            <h2>stellar.toml</h2>
            <p class="muted">The public description of this node that wallets and explorers read. The node's own network and account entries are always kept. <a href="/.well-known/stellar.toml" target="_blank" rel="noopener noreferrer">View the current file</a></p>
            <div class="inline">
                <input type="file" accept=".toml" required onChange=${(e) => setFile(e.target.files[0] || null)} aria-label="stellar.toml file" />
                <${Button} type="submit" busy=${state.busy} disabled=${!file}>Replace<//>
            </div>
            <${Outcome} state=${state} />
        </form>`;
};

export const Settings = ({ dash, update }) => html`
    <section>
        <header class="section-head"><h1>Settings</h1></header>
        <h2>This node</h2>
        <dl class="details">
            <${Row} label="Name" value=${dash.name} />
            <${Row} label="Description" value=${dash.descriptor} />
            <${Row} label="IPFS peer ID" value=${dash.peer_id} copy=${true} />
            <${Row} label="Storage used" value=${dash.repo ? dash.repo.RepoSize + ' MB of ' + dash.repo.StorageMax + ' MB' : null} />
            <${Row} label="Version" value=${dash.version} />
            <${Row} label="Network" value=${session.boot.network} />
        </dl>
        <${Address} dash=${dash} update=${update} />
        <${Logo} dash=${dash} update=${update} />
        <${Appearance} dash=${dash} update=${update} />
        <${Homepage} dash=${dash} update=${update} />
        <${Toml} />
    </section>`;
