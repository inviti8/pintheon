// Pretend answers for Private Mail in /preview. Loaded only there.

import { ApiError } from './api.js';

const INVITATION = 'simplex:/invitation#/?v=2-7&smp=smp%3A%2F%2Fsample%40mail.example.org%2Fsample%23%2F%3Fv%3D1-4%26dh%3Dsample&e2e=v%3D2-3%26x3dh%3Dsample';
const SAFETY = '41207 88315 60942 17753 92086 33471 05629 74418 26390 58137 90264 41875';

const now = () => Date.now() / 1000;
let open = true;
let next = 10;
const contacts = [
    { row: 1, name: 'Ana', ready: true, compared: true, calls_themselves: 'mail', gone: false, unchanging: true, unexpected: false },
    { row: 2, name: 'Ben', ready: true, compared: false, calls_themselves: 'mail', gone: false, unchanging: true, unexpected: false },
    { row: 3, name: 'Cy', ready: false, compared: false, calls_themselves: '', gone: false, unchanging: true, unexpected: false },
];
const threads = {
    1: {
        missing: [],
        messages: [
            { row: 1, out: true, text: 'Lunch on Friday?\n\nAt the usual place.', state: 'delivered', reason: null, time: now() - 7200 },
            { row: 2, out: false, text: 'Yes. Twelve?', time: new Date(Date.now() - 3600000).toISOString(), withdrawn: false, changed: [{ text: 'Yes. One?', seen: now() - 1800 }] },
            { row: 3, out: true, text: 'One is fine.', state: 'sent', reason: null, time: now() - 600 },
        ],
    },
    2: { missing: [3], messages: [{ row: 4, out: false, text: 'Hello, this is Ben.', time: new Date().toISOString(), withdrawn: false, changed: [] }] },
    3: { missing: [], messages: [] },
};

const state = () => ({ open, contacts: open ? JSON.parse(JSON.stringify(contacts)) : [] });
const contact = (row) => {
    const found = contacts.find((c) => c.row === row);
    if (!found) throw new ApiError('That contact is not there, or has removed the connection.', 400, { reason: 'no-such-contact' });
    return found;
};
const add = (name, ready) => {
    if (!name || !name.trim()) throw new ApiError('Give the contact a name of up to 60 characters, on one line.', 400, { reason: 'bad-name' });
    const row = next++;
    contacts.push({ row, name: name.trim(), ready, compared: false, calls_themselves: ready ? 'mail' : '', gone: false, unchanging: true, unexpected: false });
    threads[row] = { missing: [], messages: [] };
    return row;
};

const ANSWERS = {
    state,
    open: () => { open = true; return state(); },
    lock: () => { open = false; return state(); },
    erase_old: () => state(),
    invite: (f) => ({ row: add(f.name, false), link: INVITATION }),
    accept: (f) => {
        if (!String(f.link || '').startsWith('simplex:/invitation#')) throw new ApiError('That is not a one-time invitation. Addresses that can be used more than once, and group links, are not accepted.', 400, { reason: 'not-an-invitation' });
        return { row: add(f.name, true) };
    },
    messages: (f) => { contact(f.contact); return JSON.parse(JSON.stringify(threads[f.contact])); },
    safety: (f) => { contact(f.contact); return { code: SAFETY }; },
    compared: (f) => { contact(f.contact).compared = true; return { compared: true }; },
    send: (f) => {
        const to = contact(f.contact);
        if (!to.compared && f.anyway !== true) throw new ApiError('The safety number was not compared yet. Compare it, or choose "Send anyway".', 400, { reason: 'not-compared' });
        const message = { row: next++, out: true, text: f.text, state: 'waiting', reason: null, time: now() };
        threads[f.contact].messages.push(message);
        setTimeout(() => { message.state = 'sent'; }, 2500);
        setTimeout(() => { message.state = 'delivered'; }, 6000);
        return { row: message.row };
    },
};

export const answer = (action, fields) => {
    if (!ANSWERS[action]) throw new ApiError('The preview has no answer for mail/' + action, 400, null);
    return ANSWERS[action](fields);
};
