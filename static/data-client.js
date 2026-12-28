// Lets a page served by a Pintheon node use the database its owner linked to it.
//
//   <script src="/data/client.js"></script>
//
//   const orders = Pintheon.sheet('Orders');
//   await orders.add({ Name: 'Ada', Item: 'Print' });
//   const { rows } = await Pintheon.sheet('Products').rows({ sort: 'Price' });
//
// The node decides what visitors of this page may see or add. Nothing in this
// file is a secret, and nothing it sends is trusted by the node.
//
// If you show what visitors wrote, show it as text: use Pintheon.text(element,
// value) or element.textContent, never innerHTML, or one visitor can run code
// in another visitor's browser.
(() => {
    'use strict';
    let entry = null;       // the pass and what this page may do, once asked for

    const fail = (message, status) => {
        const error = new Error(message);
        error.status = status;
        return error;
    };

    const post = async (action, body) => {
        let response;
        try {
            response = await fetch('/data/pub/' + action, {
                method: 'POST', credentials: 'omit', cache: 'no-store',
                headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
            });
        } catch (e) {
            throw fail('Could not reach the node.', 0);
        }
        let answer = null;
        try {
            answer = await response.json();
        } catch (e) {
            answer = null;
        }
        if (!response.ok) throw fail((answer && answer.error) || 'That did not work (' + response.status + ').', response.status);
        return answer;
    };

    const enter = (fresh) => {
        if (fresh || !entry) {
            entry = post('pass', { page: window.location.pathname });
            entry.catch(() => { entry = null; });
        }
        return entry;
    };

    // Send with the pass, getting a new one once if the old one has run out.
    const send = async (action, body) => {
        const first = await enter(false);
        const soon = first.expires * 1000 - Date.now() < 30000;
        const pass = soon ? (await enter(true)).pass : first.pass;
        try {
            return await post(action, { ...body, pass });
        } catch (e) {
            if (e.status !== 401) throw e;
            return post(action, { ...body, pass: (await enter(true)).pass });
        }
    };

    window.Pintheon = {
        // What this page may use: [{ name, see: [column names] or null, add: [{ name, type, options }] or null }]
        sheets: async () => (await enter(false)).sheets,

        sheet: (name) => ({
            // options: { limit (up to 100), offset, sort: 'Column', descending: true, search: 'text',
            //            filters: [{ column: 'Column', op: 'eq', value: 'x' }] }
            // resolves to { rows: [{ id, added, values: { Column: value } }], total, offset, limit }
            rows: (options = {}) => send('rows', { ...options, sheet: name }),
            // values: { Column: value }
            add: (values) => send('add', { sheet: name, values }),
        }),

        // Puts a value into an element as plain text.
        text: (element, value) => {
            element.textContent = value === null || value === undefined ? '' : String(value);
            return element;
        },
    };
})();
