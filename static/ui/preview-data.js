// Pretend answers for the Data section in /preview: a small database held in
// this page, with the same rules the node applies kept deliberately loose.

import { ApiError } from './api.js';

let nextId = 100;
const fresh = () => ++nextId;
const stamp = () => new Date().toISOString().slice(0, 19) + 'Z';
const column = (name, type = 'text', options = []) => ({ id: fresh(), name, type, options });

const build = (name, sheets) => ({
    id: Math.random().toString(16).slice(2, 10).padEnd(8, '0') + Math.random().toString(16).slice(2, 10).padEnd(8, '0'),
    name, created: stamp(),
    sheets: sheets.map(([sheetName, columns, lines]) => ({
        id: fresh(), name: sheetName, columns,
        records: lines.map((line) => ({
            id: fresh(), created_at: stamp(), updated_at: stamp(), created_by: 'owner',
            values: Object.fromEntries(columns.map((c, i) => [String(c.id), line[i] === undefined ? null : line[i]])),
        })),
    })),
});

const ITEMS = ['Harbour print', 'Oak frame', 'Postcard set', 'Poster', 'Canvas, large'];
const BUYERS = ['Ada Okafor', 'Ben Ilves', 'Chiara Rossi', 'Dmitri Novak', 'Efua Mensah', 'Farid Haddad'];
const sales = [];
for (let i = 0; i < 230; i += 1) {
    const day = new Date(Date.UTC(2026, 0, 2 + i));
    sales.push([ITEMS[i % ITEMS.length], BUYERS[(i * 7) % BUYERS.length], (i % 3) + 1, [45, 30, 12, 18, 140][i % 5], i % 4 !== 0,
        day.toISOString().slice(0, 10), ['New', 'Sent', 'Delivered'][i % 3], i % 9 === 0 ? 'Asked for gift wrapping' : null]);
}

const databases = [
    build('Shop', [
        ['Sales', [column('Item'), column('Buyer'), column('Quantity', 'number'), column('Price', 'number'), column('Paid', 'boolean'),
            column('Day', 'date'), column('Status', 'choice', ['New', 'Sent', 'Delivered']), column('Notes', 'longtext')], sales],
        ['Products', [column('Name'), column('Price', 'number'), column('In stock', 'boolean')],
            [['Harbour print', 45, true], ['Oak frame', 30, true], ['Postcard set', 12, false], ['Poster', 18, true], ['Canvas, large', 140, true]]],
    ]),
    build('Contacts', [['People', [column('Name'), column('Email'), column('Met on', 'date')],
        [['Ada Okafor', 'ada@example.org', '2026-02-11'], ['Ben Ilves', 'ben@example.org', '2026-03-02']]]]),
];

const fail = (message, status = 400) => { throw new ApiError(message, status, null); };
const database = (f) => databases.find((d) => d.id === f.db) || fail('No such database.', 404);
const sheet = (f) => database(f).sheets.find((s) => s.id === Number(f.sheet)) || fail('No such sheet.', 404);
const copy = (value) => JSON.parse(JSON.stringify(value));
const named = (name, what) => {
    const clean = String(name || '').trim();
    if (!clean) fail('Give the ' + what + ' a name.');
    return clean;
};

const describe = (d) => ({
    id: d.id, name: d.name, created: d.created,
    sheets: d.sheets.map((s) => ({ id: s.id, name: s.name, columns: copy(s.columns), rows: s.records.length })),
});
const summary = (d) => ({ ...describe(d), rows: d.sheets.reduce((n, s) => n + s.records.length, 0), size: 20480 + JSON.stringify(d).length });

const coerce = (value, c) => {
    if (value === null || value === undefined || String(value).trim() === '') return null;
    if (c.type === 'number') {
        const number = Number(String(value).replace(/,/g, ''));
        if (!Number.isFinite(number)) fail('"' + c.name + '" needs a number, not "' + value + '".');
        return number;
    }
    if (c.type === 'boolean') {
        if (value === true || value === false) return value;
        const text = String(value).trim().toLowerCase();
        if (['yes', 'true', '1', 'y'].includes(text)) return true;
        if (['no', 'false', '0', 'n'].includes(text)) return false;
        fail('"' + c.name + '" needs yes or no.');
    }
    if (c.type === 'date' && !/^\d{4}-\d{2}-\d{2}/.test(String(value))) fail('"' + c.name + '" needs a date like 2026-03-31, not "' + value + '".');
    if (c.type === 'date') return String(value).slice(0, 10);
    if (c.type === 'choice') {
        const found = c.options.find((o) => o.toLowerCase() === String(value).trim().toLowerCase());
        if (!found) fail('"' + c.name + '" must be one of: ' + c.options.join(', ') + '.');
        return found;
    }
    return String(value);
};

const checked = (s, values) => Object.fromEntries(Object.entries(values || {}).map(([key, value]) => {
    const c = s.columns.find((x) => String(x.id) === String(key)) || fail('No such column.', 404);
    return [String(c.id), coerce(value, c)];
}));

const matches = (record, f, s) => {
    const c = s.columns.find((x) => x.id === Number(f.column)) || fail('No such column.', 404);
    const value = record.values[String(c.id)];
    const blank = value === null || value === '';
    if (f.op === 'empty') return blank;
    if (f.op === 'notempty') return !blank;
    if (f.op === 'contains') return String(value === null ? '' : value).toLowerCase().includes(String(f.value).toLowerCase());
    const wanted = coerce(f.value, c);
    if (f.op === 'ne') return value !== wanted;
    if (blank) return false;
    return { eq: value === wanted, gt: value > wanted, gte: value >= wanted, lt: value < wanted, lte: value <= wanted }[f.op];
};

const rows = (f) => {
    const s = sheet(f);
    let found = s.records.filter((r) => (f.filters || []).every((x) => matches(r, x, s)));
    if (f.search) {
        const needle = String(f.search).toLowerCase();
        found = found.filter((r) => Object.values(r.values).some((v) => v !== null && String(v).toLowerCase().includes(needle)));
    }
    if (f.sort) {
        const key = String(f.sort);
        const direction = f.descending ? -1 : 1;
        found = [...found].sort((a, b) => {
            const x = a.values[key];
            const y = b.values[key];
            if (x === null || y === null) return (x === null) - (y === null);
            return (x < y ? -1 : x > y ? 1 : 0) * direction;
        });
    }
    const totals = {};
    s.columns.filter((c) => c.type === 'number').forEach((c) => {
        const numbers = found.map((r) => r.values[String(c.id)]).filter((v) => v !== null);
        const sum = numbers.reduce((a, b) => a + b, 0);
        if (numbers.length) totals[String(c.id)] = { sum, average: sum / numbers.length };
    });
    const offset = Number(f.offset) || 0;
    const limit = Number(f.limit) || 100;
    return { rows: copy(found.slice(offset, offset + limit)), total: found.length, offset, limit, totals };
};

const csvCell = (value) => {
    const text = value === null || value === undefined ? '' : value === true ? 'yes' : value === false ? 'no' : String(value);
    return /[",\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
};

const NO_ACCESS = { files: 'none', databases: 'none', only: {}, create_databases: false, homepage: false };
let keys = [
    { id: 'k1', name: 'Glasswing', hint: 'pk_Gw3x', permissions: { ...NO_ACCESS, files: 'write' }, created: stamp(), expires: null, last_used: stamp() },
    { id: 'k2', name: 'Shop agent', hint: 'pk_9fQa', permissions: { ...NO_ACCESS, only: { [databases[0].id]: 'structure' }, create_databases: true }, created: stamp(), expires: null, last_used: null },
];
let links = [{ page: 'homepage', database: databases[0].id, created: stamp(), ready: false }];
const linksFor = (f) => links.filter((l) => !f.db || l.database === f.db).map((l) => ({ ...l, database_name: (databases.find((d) => d.id === l.database) || {}).name }));

const policies = {};
const policyView = (page) => {
    const link = links.find((l) => l.page === page) || fail('That page is not linked.', 404);
    const d = databases.find((x) => x.id === link.database);
    const nothing = { see: false, add: false, see_columns: [], add_columns: [] };
    return { page, database: d.id, database_name: d.name,
        sheets: d.sheets.map((s) => ({ id: s.id, name: s.name, columns: copy(s.columns), policy: (policies[page] || {})[s.id] || nothing })) };
};

const ANSWERS = {
    keys: () => ({ keys: copy(keys) }),
    create_key: (f) => {
        const secret = 'pk_' + Array.from({ length: 43 }, () => 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'[Math.floor(Math.random() * 56)]).join('');
        const key = { id: 'k' + fresh(), name: named(f.name, 'key'), hint: secret.slice(0, 7), permissions: f.permissions, created: stamp(),
            expires: f.expires_hours ? new Date(Date.now() + f.expires_hours * 3600000).toISOString() : null, last_used: null };
        keys.push(key);
        return { key: copy(key), secret, keys: copy(keys) };
    },
    remove_key: (f) => { keys = keys.filter((k) => k.id !== f.id); return { keys: copy(keys) }; },
    links: (f) => ({ links: linksFor(f) }),
    link: (f) => {
        links = links.filter((l) => l.page !== f.page);
        links.push({ page: f.page, database: database(f).id, created: stamp(), ready: f.page === 'homepage' ? false : true });
        return { links: linksFor(f) };
    },
    unlink: (f) => { links = links.filter((l) => l.page !== f.page); delete policies[f.page]; return { links: linksFor(f) }; },
    policies: (f) => policyView(f.page),
    set_policy: (f) => {
        policies[f.page] = policies[f.page] || {};
        const see = f.see === true && (f.see_columns || []).length > 0;
        const add = f.add === true && (f.add_columns || []).length > 0;
        policies[f.page][f.sheet] = { see, add, see_columns: see ? f.see_columns : [], add_columns: add ? f.add_columns : [] };
        return policyView(f.page);
    },
    add_script: (f) => {
        const link = links.find((l) => l.page === f.page) || fail('That page is not linked.', 404);
        if (link.ready) return { changed: false, page: f.page };
        link.ready = true;
        return { changed: true, page: f.page };
    },
    databases: () => ({ databases: databases.map(summary) }),
    create: (f) => {
        const made = build(named(f.name, 'database'), [['Sheet 1', [], []]]);
        databases.push(made);
        return describe(made);
    },
    describe: (f) => describe(database(f)),
    rename: (f) => { const d = database(f); d.name = named(f.name, 'database'); return describe(d); },
    delete: (f) => { links = links.filter((l) => l.database !== f.db); databases.splice(databases.indexOf(database(f)), 1); return { databases: databases.map(summary) }; },
    add_sheet: (f) => {
        const d = database(f);
        const made = { id: fresh(), name: named(f.name, 'sheet'), columns: [], records: [] };
        d.sheets.push(made);
        return { ...describe(d), sheet: made.id };
    },
    rename_sheet: (f) => { sheet(f).name = named(f.name, 'sheet'); return describe(database(f)); },
    delete_sheet: (f) => {
        const d = database(f);
        if (d.sheets.length < 2) fail('A database keeps at least one sheet. Delete the database instead.');
        d.sheets.splice(d.sheets.indexOf(sheet(f)), 1);
        return describe(d);
    },
    add_column: (f) => {
        const options = f.type === 'choice' ? (f.options || []).map((o) => o.trim()).filter(Boolean) : [];
        if (f.type === 'choice' && !options.length) fail('A choice column needs at least one choice.');
        sheet(f).columns.push(column(named(f.name, 'column'), f.type || 'text', options));
        return describe(database(f));
    },
    update_column: (f) => {
        const s = sheet(f);
        const c = s.columns.find((x) => x.id === Number(f.column)) || fail('No such column.', 404);
        const target = { ...c, name: named(f.name, 'column'), type: f.type, options: f.type === 'choice' ? (f.options || []).map((o) => o.trim()).filter(Boolean) : [] };
        const converted = s.records.map((r) => {
            try {
                return coerce(r.values[String(c.id)], target);
            } catch (e) {
                return fail('Some values in "' + c.name + '" do not fit. Change them first.');
            }
        });
        s.records.forEach((r, i) => { r.values[String(c.id)] = converted[i]; });
        Object.assign(c, target);
        return describe(database(f));
    },
    delete_column: (f) => {
        const s = sheet(f);
        s.columns = s.columns.filter((c) => c.id !== Number(f.column));
        s.records.forEach((r) => { delete r.values[String(f.column)]; });
        return describe(database(f));
    },
    rows,
    apply: (f) => {
        const s = sheet(f);
        const updates = (f.updates || []).map((u) => ({ record: s.records.find((r) => r.id === u.id) || fail('That row no longer exists.', 404), values: checked(s, u.values) }));
        const adds = (f.adds || []).map((values) => checked(s, values));
        updates.forEach((u) => { Object.assign(u.record.values, u.values); u.record.updated_at = stamp(); });
        const added = adds.map((values) => ({
            id: fresh(), created_at: stamp(), updated_at: stamp(), created_by: 'owner',
            values: { ...Object.fromEntries(s.columns.map((c) => [String(c.id), null])), ...values },
        }));
        s.records.push(...added);
        return { updated: copy(updates.map((u) => u.record)), added: copy(added) };
    },
    delete_rows: (f) => {
        const s = sheet(f);
        const before = s.records.length;
        s.records = s.records.filter((r) => !f.ids.includes(r.id));
        return { deleted: before - s.records.length };
    },
    import_csv: () => fail('Importing a file is not part of the preview.'),
    export_csv: (f) => {
        const s = sheet(f);
        const lines = [s.columns.map((c) => csvCell(c.name)).join(',')];
        s.records.forEach((r) => lines.push(s.columns.map((c) => csvCell(r.values[String(c.id)])).join(',')));
        return { name: s.name, csv: lines.join('\r\n') + '\r\n' };
    },
    download: () => fail('Downloading the database file is not part of the preview.'),
};

export const answer = (action, fields) => {
    const handler = ANSWERS[action];
    if (!handler) fail('The preview has no answer for /data/' + action);
    return handler(fields);
};
