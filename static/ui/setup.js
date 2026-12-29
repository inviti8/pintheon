// First run: make the node, and give the owner the keystore file that is from
// then on the only way in. A launch token is optional: it brings an account
// that is already on the network; without one the node starts with network
// features off.

import { html, useState } from './vendor/preact-htm.js';
import * as crypto from './crypto.js';
import * as session from './session.js';
import { Button, Field, Notice, download } from './widgets.js';

const TERMS = 'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.';

const MIN_PASSWORD = 10;

// Setup cannot be resumed after a reload: the keystore keys only ever existed
// in the page that started it.
export const Interrupted = () => {
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const restart = async () => {
        setBusy(true);
        try {
            await session.callJson('/reset_init');
            window.location.reload();
        } catch (e) {
            setError(e.message);
            setBusy(false);
        }
    };
    return html`
        <main class="card narrow">
            <h1>Setup was interrupted</h1>
            <p>This node was part-way through setup when the page was reloaded. Nothing was lost, but setup has to start again.</p>
            <${Notice}>${error}<//>
            <${Button} busy=${busy} onClick=${restart}>Start again<//>
        </main>`;
};

export const Setup = () => {
    const [step, setStep] = useState('launch');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const [form, setForm] = useState({ launchToken: '', launchKey: '', accepted: false, name: '', descriptor: '', password: '', confirm: '', saved: false });
    const [generator, setGenerator] = useState(null);
    const [node, setNode] = useState(null);
    const [keystoreSaved, setKeystoreSaved] = useState(false);

    const set = (name) => (event) => {
        const value = event.target.type === 'checkbox' ? event.target.checked : event.target.value;
        setForm((current) => ({ ...current, [name]: value }));
    };

    const guarded = (work) => async (event) => {
        if (event) event.preventDefault();
        setBusy(true);
        setError(null);
        try {
            await work();
        } catch (e) {
            setError(e.message);
        }
        setBusy(false);
    };

    const createNode = guarded(async () => {
        const keys = generator || await crypto.generateKeys();
        setGenerator(keys);
        const launch = { token: form.launchToken.trim(), key: form.launchKey.trim() };
        if (Boolean(launch.token) !== Boolean(launch.key)) throw new Error('A launch token and its launch key go together. Fill in both, or neither.');
        const body = { generator_pub: await crypto.exportPublic(keys.publicKey) };
        if (launch.token) Object.assign(body, { launch_token: launch.token, launch_key: launch.key });
        const created = await session.callJson('/new_node', body);
        setNode(created);
        setStep('keystore');
    });

    const saveKeystore = guarded(async () => {
        if (form.password.length < MIN_PASSWORD) throw new Error('Use a password of at least ' + MIN_PASSWORD + ' characters.');
        if (form.password !== form.confirm) throw new Error('The two passwords are different.');
        const sealed = await crypto.sealKeystore({
            name: form.name.trim(),
            descriptor: form.descriptor.trim(),
            node,
            generator_priv: await crypto.exportJwk(generator.privateKey),
            generator_pub: await crypto.exportJwk(generator.publicKey),
        }, form.password);
        download(JSON.stringify(sealed, null, 2), 'pintheon-keystore.json');
        setKeystoreSaved(true);
    });

    const establish = guarded(async () => {
        await session.callJson('/establish', {
            name: form.name.trim(),
            descriptor: form.descriptor.trim(),
            meta_data: '{}',
            host: window.location.host,
        });
        await session.callJson('/end_session');
        window.location.reload();
    });

    const startOver = guarded(async () => {
        await session.callJson('/reset_init');
        window.location.reload();
    });

    if (step === 'launch') {
        return html`
            <main class="card narrow">
                <img class="brand" src=${session.boot.logo} alt="" />
                <h1>Set up your node</h1>
                <p>Your node runs on this computer. It needs no account anywhere to hold your files, serve your website and keep your databases.</p>
                <form onSubmit=${createNode}>
                    <details class="terms">
                        <summary>I have a launch token</summary>
                        <p>Members of the Heavymeta collective can start with their member account. Paste the launch token from your Heavymeta account and the launch key that was emailed to you. Leave both empty otherwise.</p>
                        <${Field} label="Launch token">
                            <textarea rows="4" value=${form.launchToken} onInput=${set('launchToken')} autocomplete="off" spellcheck=${false}></textarea>
                        <//>
                        <${Field} label="Launch key">
                            <input type="password" value=${form.launchKey} onInput=${set('launchKey')} autocomplete="off" />
                        <//>
                    </details>
                    <details class="terms">
                        <summary>Terms</summary>
                        <p>${TERMS}</p>
                    </details>
                    <label class="check"><input type="checkbox" checked=${form.accepted} onChange=${set('accepted')} /> I accept the terms</label>
                    <${Notice}>${error}<//>
                    <${Button} type="submit" busy=${busy} disabled=${!form.accepted}>Continue<//>
                </form>
            </main>`;
    }

    return html`
        <main class="card narrow">
            <h1>Name your node and save its keystore</h1>
            <p>The keystore file is the only way to log in to this node, and the only way to unlock what it stores. It cannot be recovered or reissued: keep the file and its password somewhere safe.</p>
            <form onSubmit=${keystoreSaved ? establish : saveKeystore}>
                <${Field} label="Node name">
                    <input type="text" required maxlength="64" value=${form.name} onInput=${set('name')} disabled=${keystoreSaved} />
                <//>
                <${Field} label="Description">
                    <input type="text" required maxlength="160" value=${form.descriptor} onInput=${set('descriptor')} disabled=${keystoreSaved} />
                <//>
                <${Field} label="Keystore password" hint=${'At least ' + MIN_PASSWORD + ' characters.'}>
                    <input type="password" required value=${form.password} onInput=${set('password')} autocomplete="new-password" disabled=${keystoreSaved} />
                <//>
                <${Field} label="Repeat the password">
                    <input type="password" required value=${form.confirm} onInput=${set('confirm')} autocomplete="new-password" disabled=${keystoreSaved} />
                <//>
                ${keystoreSaved ? html`
                    <${Notice} kind="info">The keystore was downloaded as pintheon-keystore.json. Check that you have it before you continue.<//>
                    <label class="check"><input type="checkbox" checked=${form.saved} onChange=${set('saved')} /> I have stored the keystore file and its password</label>` : null}
                <${Notice}>${error}<//>
                <div class="actions">
                    <${Button} kind="quiet" disabled=${busy} onClick=${startOver}>Start over<//>
                    ${keystoreSaved
                        ? html`<${Button} type="submit" busy=${busy} disabled=${!form.saved}>Finish setup<//>`
                        : html`<${Button} type="submit" busy=${busy}>Download keystore<//>`}
                </div>
            </form>
        </main>`;
};
