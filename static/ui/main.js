import { html, render, useState, useEffect, useCallback } from './vendor/preact-htm.js';
import * as session from './session.js';
import { Setup, Interrupted } from './setup.js';
import { Login } from './login.js';
import { Files } from './files.js';
import { Apps } from './apps.js';
import { Data } from './data.js';
import { Settings, applyTheme } from './settings.js';
import { Advanced } from './advanced.js';
import { Mail } from './mail.js';
import { Button, Notice } from './widgets.js';

const HEARTBEAT_MS = 10000;
const SECTIONS = [
    { id: 'files', label: 'Files', view: Files },
    { id: 'data', label: 'Data', view: Data, wide: true },
    { id: 'apps', label: 'Apps', view: Apps },
    { id: 'mail', label: 'Mail', view: Mail, needs: 'mail' },
    { id: 'settings', label: 'Settings', view: Settings },
    { id: 'advanced', label: 'Advanced', view: Advanced },
].filter((s) => !s.needs || session.boot[s.needs]);

// The address after # is a section, then optionally a place inside it: #data/<database>.
const place = () => window.location.hash.slice(1) || 'files';

const Dashboard = ({ initial, onEnded }) => {
    const [dash, setDash] = useState(initial);
    const [section, setSection] = useState(place());
    const [warning, setWarning] = useState(null);
    const [leaving, setLeaving] = useState(false);

    const ended = useCallback((message) => {
        session.forget();
        onEnded(message);
    }, [onEnded]);

    useEffect(() => applyTheme(dash), [dash]);

    const refresh = useCallback(async () => {
        setDash(await session.call('/dashboard_data'));
    }, []);

    useEffect(() => {
        let missed = 0;
        const timer = setInterval(async () => {
            try {
                const data = await session.call('/api/heartbeat');
                missed = 0;
                setWarning(null);
                if (data && data.file_list) setDash(data);
            } catch (e) {
                if (e.status === 401 || e.status === 403) {
                    ended('Your session has ended. Log in again.');
                    return;
                }
                missed += 1;
                if (missed >= 3) setWarning('The node is not responding. Changes may not be saved until it is back.');
            }
        }, HEARTBEAT_MS);
        return () => clearInterval(timer);
    }, [ended]);

    useEffect(() => {
        const onHash = () => setSection(place());
        window.addEventListener('hashchange', onHash);
        return () => window.removeEventListener('hashchange', onHash);
    }, []);

    const logout = async () => {
        setLeaving(true);
        try {
            await session.logout();
        } catch (e) {
            // Either way this browser is done with the session.
        }
        window.location.reload();
    };

    const [sectionId, ...rest] = section.split('/');
    const current = SECTIONS.find((s) => s.id === sectionId) || SECTIONS[0];
    const View = current.view;

    return html`
        <div class="shell">
            <header class="topbar">
                <div class="node">
                    <img src=${dash.logo || session.boot.logo} alt="" />
                    <div><strong>${dash.name}</strong><span>${dash.descriptor}</span></div>
                </div>
                <nav aria-label="Sections">
                    ${SECTIONS.map((s) => html`
                        <a href=${'#' + s.id} class=${s.id === current.id ? 'active' : ''} aria-current=${s.id === current.id ? 'page' : null}>${s.label}</a>`)}
                </nav>
                <${Button} kind="quiet" busy=${leaving} onClick=${logout}>Log out<//>
            </header>
            <${Notice} kind="warning">${warning}<//>
            <main class=${current.wide && rest.length ? 'content wide' : 'content'}>
                <${View} dash=${dash} refresh=${refresh} update=${setDash} path=${rest.join('/')} />
            </main>
        </div>`;
};

const PREVIEW_VIEWS = ['setup', 'interrupted', 'login', 'dashboard'];

const PreviewBar = () => html`
    <div class="preview-bar">
        <strong>Preview</strong> Sample data. Nothing is sent to the node or the network.
        ${PREVIEW_VIEWS.map((view) => html` <a href=${'/preview?view=' + view}>${view}</a>`)}
    </div>`;

const Screen = () => {
    const [view, setView] = useState({ name: 'loading' });

    useEffect(() => {
        (async () => {
            try {
                await session.start();
                const page = session.boot.page;
                if (page === 'new_node') return setView({ name: 'setup' });
                if (page === 'establish') return setView({ name: 'interrupted' });
                const dash = await session.restore();
                setView(dash ? { name: 'dashboard', dash } : { name: 'login' });
            } catch (e) {
                setView({ name: 'failed', message: e.message });
            }
        })();
    }, []);

    if (view.name === 'loading') return html`<main class="card narrow"><p>Loading</p></main>`;
    if (view.name === 'failed') return html`<main class="card narrow"><h1>The page could not start</h1><${Notice}>${view.message}<//><${Button} onClick=${() => window.location.reload()}>Reload<//></main>`;
    if (view.name === 'setup') return html`<${Setup} />`;
    if (view.name === 'interrupted') return html`<${Interrupted} />`;
    if (view.name === 'dashboard') {
        // The login page needs a fresh nonce from the server, so end by reloading.
        return html`<${Dashboard} initial=${view.dash} onEnded=${() => window.location.reload()} />`;
    }
    return html`<${Login} onLoggedIn=${(dash) => setView({ name: 'dashboard', dash })} />`;
};

const App = () => html`${session.boot.preview ? html`<${PreviewBar} />` : null}<${Screen} />`;

render(html`<${App} />`, document.getElementById('app'));
