// The Data section: the owner's databases, shown as spreadsheets.

import { html, useState, useEffect, useRef, useCallback } from './vendor/preact-htm.js';
import * as session from './session.js';
import { Button, Field, Notice, Dialog, Confirm, CopyButton, formatSize, download } from './widgets.js';

const PAGE = 200;
const TYPES = [
    ['text', 'Text'], ['longtext', 'Long text'], ['number', 'Number'], ['boolean', 'Yes / no'],
    ['date', 'Date'], ['datetime', 'Date and time'], ['choice', 'One of a list'],
];
const TYPE_LABEL = Object.fromEntries(TYPES);
const CONDITIONS = [
    ['contains', 'contains'], ['eq', 'is'], ['ne', 'is not'], ['gt', 'is more than'], ['lt', 'is less than'],
    ['empty', 'is empty'], ['notempty', 'is not empty'],
];
const CONDITION_LABEL = Object.fromEntries(CONDITIONS);

const call = (action, fields) => session.callJson('/data/' + action, fields);

const shown = (value, column) => {
    if (value === null || value === undefined) return '';
    if (column.type === 'number') return Number(value).toLocaleString(undefined, { maximumFractionDigits: 10 });
    if (column.type === 'datetime') return String(value).replace('T', ' ').slice(0, 16);
    return String(value);
};

const editable = (value, column) => {
    if (value === null || value === undefined) return '';
    if (column.type === 'datetime') return String(value).slice(0, 16);
    return String(value);
};

const safeName = (name) => name.replace(/[^A-Za-z0-9 _.-]+/g, '').trim() || 'data';

// ---- dialogs ----

const NameDialog = ({ title, label, initial = '', action, onSave, onClose }) => {
    const [name, setName] = useState(initial);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const submit = async (event) => {
        event.preventDefault();
        setBusy(true);
        setError(null);
        try {
            await onSave(name);
            onClose();
        } catch (e) {
            setError(e.message);
            setBusy(false);
        }
    };
    return html`
        <${Dialog} title=${title} onClose=${onClose}>
            <form onSubmit=${submit}>
                <${Field} label=${label}>
                    <input type="text" required maxlength="64" value=${name} onInput=${(e) => setName(e.target.value)} />
                <//>
                <${Notice}>${error}<//>
                <div class="dialog-actions">
                    <${Button} kind="quiet" disabled=${busy} onClick=${onClose}>Cancel<//>
                    <${Button} type="submit" busy=${busy}>${action}<//>
                </div>
            </form>
        <//>`;
};

// One dialog for everything about a column: its name and type, sorting,
// filtering, and deleting it. With no column it adds a new one.
const ColumnDialog = ({ column, onSave, onSort, onFilter, onDelete, onClose }) => {
    const [name, setName] = useState(column ? column.name : '');
    const [type, setType] = useState(column ? column.type : 'text');
    const [choices, setChoices] = useState(column ? column.options.join('\n') : '');
    const [condition, setCondition] = useState('contains');
    const [value, setValue] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const [confirming, setConfirming] = useState(false);

    const run = async (work) => {
        setBusy(true);
        setError(null);
        try {
            await work();
            onClose();
        } catch (e) {
            setError(e.message);
            setBusy(false);
        }
    };
    const submit = (event) => {
        event.preventDefault();
        run(() => onSave({ name, type, options: type === 'choice' ? choices.split('\n') : [] }));
    };
    const needsValue = condition !== 'empty' && condition !== 'notempty';

    if (confirming) {
        return html`
            <${Dialog} title=${'Delete the column "' + column.name + '"?'} onClose=${onClose}>
                <p>Everything in this column is deleted with it.</p>
                <${Notice}>${error}<//>
                <div class="dialog-actions">
                    <${Button} kind="quiet" disabled=${busy} onClick=${onClose}>Cancel<//>
                    <${Button} kind="danger" busy=${busy} onClick=${() => run(onDelete)}>Delete column<//>
                </div>
            <//>`;
    }

    return html`
        <${Dialog} title=${column ? 'Column: ' + column.name : 'Add a column'} onClose=${onClose}>
            <form onSubmit=${submit}>
                <${Field} label="Name">
                    <input type="text" required maxlength="64" value=${name} onInput=${(e) => setName(e.target.value)} />
                <//>
                <${Field} label="What it holds" hint=${column && type !== column.type ? 'The change is made only if everything already in the column fits.' : null}>
                    <select value=${type} onChange=${(e) => setType(e.target.value)}>
                        ${TYPES.map(([id, label]) => html`<option value=${id}>${label}</option>`)}
                    </select>
                <//>
                ${type === 'choice' ? html`
                    <${Field} label="Choices" hint="One per line.">
                        <textarea rows="4" required value=${choices} onInput=${(e) => setChoices(e.target.value)}></textarea>
                    <//>` : null}
                <${Notice}>${error}<//>
                <div class="dialog-actions">
                    ${column ? html`<${Button} kind="quiet-danger" disabled=${busy} onClick=${() => setConfirming(true)}>Delete column<//>` : null}
                    <${Button} kind="quiet" disabled=${busy} onClick=${onClose}>Cancel<//>
                    <${Button} type="submit" busy=${busy}>${column ? 'Save' : 'Add column'}<//>
                </div>
            </form>
            ${column ? html`
                <h2>Sort</h2>
                <div class="inline">
                    <${Button} kind="quiet" onClick=${() => { onSort(false); onClose(); }}>Smallest first (A to Z)<//>
                    <${Button} kind="quiet" onClick=${() => { onSort(true); onClose(); }}>Largest first (Z to A)<//>
                </div>
                <h2>Show only rows where this column</h2>
                <div class="inline">
                    <select aria-label="Condition" value=${condition} onChange=${(e) => setCondition(e.target.value)}>
                        ${CONDITIONS.map(([id, label]) => html`<option value=${id}>${label}</option>`)}
                    </select>
                    ${needsValue ? html`<input type="text" aria-label="Value" value=${value} onInput=${(e) => setValue(e.target.value)} />` : null}
                    <${Button} kind="quiet" disabled=${needsValue && value.trim() === ''}
                        onClick=${() => { onFilter({ column: column.id, op: condition, value }); onClose(); }}>Apply<//>
                </div>` : null}
        <//>`;
};

// ---- the cell being edited ----

const CellEditor = ({ column, initial, onCommit, onCancel }) => {
    const [text, setText] = useState(initial);
    const [error, setError] = useState(null);
    const ref = useRef(null);
    const settled = useRef(false);

    useEffect(() => {
        const field = ref.current;
        field.focus();
        if (field.select && column.type !== 'date' && column.type !== 'datetime') {
            if (initial.length === 1) field.setSelectionRange(1, 1);
            else field.select();
        }
    }, []);

    const commit = async (value, move) => {
        if (settled.current) return;
        settled.current = true;
        try {
            await onCommit(value, move);
        } catch (e) {
            settled.current = false;
            setError(e.message);
            if (ref.current) ref.current.focus();
        }
    };
    const cancel = () => {
        settled.current = true;
        onCancel();
    };
    const onKeyDown = (event) => {
        event.stopPropagation();
        if (event.key === 'Escape') {
            event.preventDefault();
            cancel();
        } else if (event.key === 'Enter' && !(column.type === 'longtext' && event.shiftKey)) {
            event.preventDefault();
            commit(text, event.shiftKey ? 'up' : 'down');
        } else if (event.key === 'Tab') {
            event.preventDefault();
            commit(text, event.shiftKey ? 'left' : 'right');
        }
    };
    const common = {
        ref, class: 'cell-input', value: text, 'aria-label': column.name, 'aria-invalid': error ? 'true' : null,
        onKeyDown, onBlur: () => commit(text, null), onPaste: (e) => e.stopPropagation(), onCopy: (e) => e.stopPropagation(),
    };
    let field;
    if (column.type === 'choice') {
        field = html`
            <select ...${common} onChange=${(e) => { setText(e.target.value); commit(e.target.value, null); }}>
                <option value=""></option>
                ${column.options.map((option) => html`<option value=${option}>${option}</option>`)}
            </select>`;
    } else if (column.type === 'longtext') {
        field = html`<textarea ...${common} rows="4" onInput=${(e) => setText(e.target.value)}></textarea>`;
    } else {
        const type = column.type === 'date' ? 'date' : column.type === 'datetime' ? 'datetime-local' : 'text';
        field = html`<input ...${common} type=${type} inputmode=${column.type === 'number' ? 'decimal' : null} onInput=${(e) => { setText(e.target.value); setError(null); }} />`;
    }
    return html`${field}${error ? html`<span class="cell-error" role="alert">${error}</span>` : null}`;
};

// ---- one sheet ----

const Sheet = ({ db, sheet, reloadStructure, onNotice }) => {
    const columns = sheet.columns;
    const [query, setQuery] = useState({ offset: 0, sort: null, descending: false, search: '', filters: [] });
    const [searchText, setSearchText] = useState('');
    const [data, setData] = useState(null);
    const [error, setError] = useState(null);
    const [selected, setSelected] = useState({ row: 0, column: 0 });
    const [editing, setEditing] = useState(null);
    const [checked, setChecked] = useState(() => new Set());
    const [dialog, setDialog] = useState(null);
    const grid = useRef(null);
    const latest = useRef(0);

    const ask = useCallback((extra = {}) => call('rows', {
        db, sheet: sheet.id, limit: PAGE, offset: query.offset, sort: query.sort, descending: query.descending,
        search: query.search, filters: query.filters, ...extra,
    }), [db, sheet.id, query]);

    const load = useCallback(async () => {
        const turn = ++latest.current;
        try {
            const page = await ask();
            if (turn !== latest.current) return;
            if (page.rows.length === 0 && query.offset > 0) {
                // The page that was showing no longer exists, for example after deleting its rows.
                setQuery((q) => ({ ...q, offset: Math.max(0, Math.floor((page.total - 1) / PAGE) * PAGE) }));
                return;
            }
            setData(page);
            setError(null);
        } catch (e) {
            if (turn === latest.current) setError(e.message);
        }
    }, [ask]);

    useEffect(() => { load(); }, [load]);

    useEffect(() => {
        const timer = setTimeout(() => {
            if (searchText !== query.search) setQuery((q) => ({ ...q, search: searchText, offset: 0 }));
        }, 300);
        return () => clearTimeout(timer);
    }, [searchText]);

    // After a single edit the rows stay where they are; only the counts are refreshed.
    const refreshCounts = async () => {
        try {
            const page = await ask({ limit: 1 });
            setData((d) => (d ? { ...d, total: page.total, totals: page.totals } : d));
        } catch (e) {
            // The next full load will show it.
        }
    };

    const rows = data ? data.rows : [];
    const total = data ? data.total : 0;
    const narrowed = query.search !== '' || query.filters.length > 0;
    // A blank row for adding sits under the last row, unless the sheet is filtered.
    const hasNewRow = Boolean(data) && !narrowed && query.offset + rows.length >= total;
    const lastRow = rows.length;
    const clampRow = (r) => Math.max(0, Math.min(hasNewRow ? lastRow : lastRow - 1, r));
    const clampColumn = (c) => Math.max(0, Math.min(columns.length - 1, c));

    useEffect(() => {
        if (editing || !grid.current) return;
        const cell = grid.current.querySelector('td.selected');
        if (cell) cell.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }, [selected, editing]);

    const focusGrid = () => { if (grid.current) grid.current.focus({ preventScroll: true }); };

    const move = (direction) => {
        setSelected((s) => {
            if (direction === 'down') return { row: clampRow(s.row + 1), column: s.column };
            if (direction === 'up') return { row: clampRow(s.row - 1), column: s.column };
            if (direction === 'right') return { row: s.row, column: clampColumn(s.column + 1) };
            if (direction === 'left') return { row: s.row, column: clampColumn(s.column - 1) };
            return s;
        });
    };

    const save = async (rowIndex, column, value) => {
        const key = String(column.id);
        if (rowIndex >= rows.length) {
            if (String(value).trim() === '') return;
            const done = await call('apply', { db, sheet: sheet.id, adds: [{ [key]: value }] });
            setData((d) => ({ ...d, rows: [...d.rows, ...done.added], total: d.total + done.added.length }));
        } else {
            const row = rows[rowIndex];
            if (editable(row.values[key], column) === String(value)) return;
            const done = await call('apply', { db, sheet: sheet.id, updates: [{ id: row.id, values: { [key]: value } }] });
            const fresh = done.updated[0];
            setData((d) => ({ ...d, rows: d.rows.map((r) => (r.id === fresh.id ? fresh : r)) }));
        }
        refreshCounts();
    };

    const commit = async (value, direction) => {
        await save(editing.row, columns[editing.column], value);
        setEditing(null);
        if (direction) move(direction);
        focusGrid();
    };

    const startEditing = (row, column, initial) => {
        const kind = columns[column].type;
        if (kind === 'boolean' || row > lastRow || (row === lastRow && !hasNewRow)) return;
        const current = row < rows.length ? editable(rows[row].values[String(columns[column].id)], columns[column]) : '';
        const typed = initial !== undefined && kind !== 'date' && kind !== 'datetime' && kind !== 'choice';
        setEditing({ row, column, initial: typed ? initial : current });
    };

    const toggle = async (rowIndex, column) => {
        const current = rowIndex < rows.length ? rows[rowIndex].values[String(column.id)] : null;
        try {
            await save(rowIndex, column, current ? 'no' : 'yes');
            setError(null);
        } catch (e) {
            setError(e.message);
        }
    };

    const clear = async () => {
        if (selected.row >= rows.length || !columns.length) return;
        try {
            await save(selected.row, columns[selected.column], '');
            setError(null);
        } catch (e) {
            setError(e.message);
        }
    };

    const onKeyDown = (event) => {
        if (editing || !columns.length || event.target !== grid.current) return;
        const arrows = { ArrowDown: 'down', ArrowUp: 'up', ArrowRight: 'right', ArrowLeft: 'left' };
        const column = columns[selected.column];
        if (arrows[event.key]) {
            event.preventDefault();
            move(arrows[event.key]);
        } else if (event.key === 'Tab') {
            const edge = event.shiftKey ? selected.column === 0 : selected.column === columns.length - 1;
            if (edge) return;            // let Tab leave the grid at its ends
            event.preventDefault();
            move(event.shiftKey ? 'left' : 'right');
        } else if (event.key === 'Enter' || event.key === 'F2') {
            event.preventDefault();
            if (column.type === 'boolean') toggle(selected.row, column);
            else startEditing(selected.row, selected.column);
        } else if (event.key === ' ' && column.type === 'boolean') {
            event.preventDefault();
            toggle(selected.row, column);
        } else if (event.key === 'Delete' || event.key === 'Backspace') {
            event.preventDefault();
            clear();
        } else if (event.key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey) {
            if (column.type === 'boolean') return;
            event.preventDefault();
            startEditing(selected.row, selected.column, event.key);
        }
    };

    const onCopy = (event) => {
        if (editing || selected.row >= rows.length || !columns.length) return;
        const column = columns[selected.column];
        const value = rows[selected.row].values[String(column.id)];
        event.clipboardData.setData('text/plain', value === null ? '' : value === true ? 'yes' : value === false ? 'no' : String(value));
        event.preventDefault();
    };

    // A block copied from a spreadsheet arrives as lines of tab-separated cells.
    const onPaste = async (event) => {
        if (editing || !columns.length) return;
        const text = event.clipboardData.getData('text/plain');
        if (!text) return;
        event.preventDefault();
        const lines = text.replace(/\r\n?/g, '\n').replace(/\n$/, '').split('\n').map((line) => line.split('\t'));
        const updates = [];
        const adds = [];
        lines.forEach((cells, i) => {
            const values = {};
            cells.forEach((cell, j) => {
                const column = columns[selected.column + j];
                if (column) values[String(column.id)] = cell;
            });
            const target = rows[selected.row + i];
            if (target) updates.push({ id: target.id, values });
            else if (Object.values(values).some((v) => v.trim() !== '')) adds.push(values);
        });
        if (!updates.length && !adds.length) return;
        try {
            await call('apply', { db, sheet: sheet.id, updates, adds });
            setError(null);
            await load();
        } catch (e) {
            setError('Nothing was pasted. ' + e.message);
        }
    };

    const check = (id, on) => setChecked((old) => {
        const next = new Set(old);
        if (on) next.add(id); else next.delete(id);
        return next;
    });
    const allChecked = rows.length > 0 && rows.every((r) => checked.has(r.id));

    const removeChecked = async () => {
        await call('delete_rows', { db, sheet: sheet.id, ids: [...checked] });
        setChecked(new Set());
        await load();
    };

    const importFile = async (event) => {
        const file = event.target.files[0];
        event.target.value = '';
        if (!file) return;
        try {
            const done = await call('import_csv', { db, sheet: sheet.id, csv: await file.text() });
            onNotice('Added ' + done.added.toLocaleString() + ' rows' + (done.new_columns.length ? ' and the columns ' + done.new_columns.join(', ') : '') + '.');
            setError(null);
            await reloadStructure();
            await load();
        } catch (e) {
            setError('Nothing was imported. ' + e.message);
        }
    };

    const exportCsv = async () => {
        try {
            const out = await call('export_csv', { db, sheet: sheet.id });
            download(out.csv, safeName(out.name) + '.csv', 'text/csv');
        } catch (e) {
            setError(e.message);
        }
    };

    const columnName = (id) => (columns.find((c) => c.id === id) || { name: '?' }).name;
    const cell = (row, rowIndex, column, columnIndex) => {
        const isSelected = selected.row === rowIndex && selected.column === columnIndex;
        const isEditing = editing && editing.row === rowIndex && editing.column === columnIndex;
        const value = row ? row.values[String(column.id)] : null;
        // One click selects, as in a spreadsheet; a double click or typing edits.
        const pick = () => {
            if (isEditing) return;
            setSelected({ row: rowIndex, column: columnIndex });
            focusGrid();
        };
        let content;
        if (isEditing) {
            content = html`<${CellEditor} column=${column} initial=${editing.initial} onCommit=${commit}
                onCancel=${() => { setEditing(null); focusGrid(); }} />`;
        } else if (column.type === 'boolean') {
            content = html`<input type="checkbox" tabindex="-1" aria-label=${column.name} checked=${value === true}
                onClick=${(e) => { e.preventDefault(); setSelected({ row: rowIndex, column: columnIndex }); toggle(rowIndex, column); focusGrid(); }} />`;
        } else {
            content = html`<span class="cell-value">${shown(value, column)}</span>`;
        }
        return html`
            <td key=${column.id} class=${'cell cell-' + column.type + (isSelected ? ' selected' : '') + (isEditing ? ' editing' : '')}
                aria-selected=${isSelected ? 'true' : null} onMouseDown=${(e) => { if (!editing) e.preventDefault(); }}
                onClick=${pick} onDblClick=${() => { if (!isEditing) startEditing(rowIndex, columnIndex); }}>${content}</td>`;
    };

    return html`
        <div class="sheet">
            <div class="sheet-bar">
                <input type="search" class="sheet-search" placeholder="Search this sheet" aria-label="Search this sheet"
                    value=${searchText} onInput=${(e) => setSearchText(e.target.value)} />
                ${checked.size ? html`<${Button} kind="quiet-danger" onClick=${() => setDialog({ type: 'delete-rows' })}>Delete ${checked.size} ${checked.size === 1 ? 'row' : 'rows'}<//>` : null}
                <span class="grow"></span>
                <label class="button button-quiet">Import CSV<input type="file" accept=".csv,text/csv" class="visually-hidden" onChange=${importFile} /></label>
                <${Button} kind="quiet" onClick=${exportCsv}>Export CSV<//>
            </div>
            ${query.filters.length || query.sort ? html`
                <div class="chips">
                    ${query.sort ? html`<span class="chip">Sorted by ${columnName(query.sort)}${query.descending ? ', largest first' : ''}
                        <button type="button" aria-label="Stop sorting" onClick=${() => setQuery((q) => ({ ...q, sort: null, descending: false }))}>×</button></span>` : null}
                    ${query.filters.map((f, index) => html`<span class="chip">${columnName(f.column)} ${CONDITION_LABEL[f.op]}${f.op === 'empty' || f.op === 'notempty' ? '' : ' "' + f.value + '"'}
                        <button type="button" aria-label="Remove this filter"
                            onClick=${() => setQuery((q) => ({ ...q, offset: 0, filters: q.filters.filter((_, i) => i !== index) }))}>×</button></span>`)}
                </div>` : null}
            <${Notice}>${error}<//>
            ${columns.length === 0 ? html`
                <div class="empty">
                    <p>This sheet has no columns yet. Add the first one, for example "Item" or "Amount", or import a CSV file.</p>
                    <${Button} onClick=${() => setDialog({ type: 'column' })}>Add a column<//>
                </div>` : html`
            <div class="grid-wrap" ref=${grid} tabindex="0" role="grid" aria-label=${sheet.name}
                onKeyDown=${onKeyDown} onCopy=${onCopy} onPaste=${onPaste}>
                <table class="grid">
                    <thead>
                        <tr>
                            <th class="rownum"><input type="checkbox" aria-label="Select every row shown" checked=${allChecked}
                                onChange=${(e) => setChecked(e.target.checked ? new Set(rows.map((r) => r.id)) : new Set())} /></th>
                            ${columns.map((column) => html`
                                <th key=${column.id} class=${'head head-' + column.type}>
                                    <button type="button" title=${TYPE_LABEL[column.type] + '. Click to change, sort or filter.'}
                                        onClick=${() => setDialog({ type: 'column', column })}>
                                        ${column.name}${query.sort === column.id ? (query.descending ? ' ▼' : ' ▲') : ''}
                                    </button>
                                </th>`)}
                            <th class="head-add"><button type="button" aria-label="Add a column" title="Add a column"
                                onClick=${() => setDialog({ type: 'column' })}>+</button></th>
                        </tr>
                    </thead>
                    <tbody>
                        ${rows.map((row, rowIndex) => html`
                            <tr key=${row.id} class=${checked.has(row.id) ? 'checked' : ''}>
                                <th class="rownum"><label><input type="checkbox" tabindex="-1" aria-label=${'Select row ' + (query.offset + rowIndex + 1)}
                                    checked=${checked.has(row.id)} onChange=${(e) => check(row.id, e.target.checked)} /><span>${query.offset + rowIndex + 1}</span></label></th>
                                ${columns.map((column, columnIndex) => cell(row, rowIndex, column, columnIndex))}
                                <td class="filler"></td>
                            </tr>`)}
                        ${hasNewRow ? html`
                            <tr key="new" class="new-row">
                                <th class="rownum" title="Type here to add a row">+</th>
                                ${columns.map((column, columnIndex) => cell(null, lastRow, column, columnIndex))}
                                <td class="filler"></td>
                            </tr>` : null}
                    </tbody>
                    ${data && Object.keys(data.totals).length ? html`
                        <tfoot>
                            <tr>
                                <th class="rownum">Σ</th>
                                ${columns.map((column) => {
                                    const t = data.totals[String(column.id)];
                                    return html`<td key=${column.id} class="cell cell-number" title=${t ? 'Average ' + shown(t.average, column) : null}>${t ? shown(t.sum, column) : ''}</td>`;
                                })}
                                <td class="filler"></td>
                            </tr>
                        </tfoot>` : null}
                </table>
            </div>`}
            ${data && columns.length ? html`
                <div class="sheet-foot">
                    <span>${total === 0 ? (narrowed ? 'No rows match.' : 'No rows yet. Click a cell in the last row and type.')
                        : (total > PAGE ? 'Rows ' + (query.offset + 1).toLocaleString() + ' to ' + (query.offset + rows.length).toLocaleString() + ' of ' : '') + total.toLocaleString() + (narrowed ? ' matching' : '') + (total === 1 ? ' row' : ' rows')}</span>
                    ${total > PAGE ? html`
                        <span class="pager">
                            <${Button} kind="quiet" disabled=${query.offset === 0} onClick=${() => setQuery((q) => ({ ...q, offset: Math.max(0, q.offset - PAGE) }))}>Previous<//>
                            <${Button} kind="quiet" disabled=${query.offset + PAGE >= total} onClick=${() => setQuery((q) => ({ ...q, offset: q.offset + PAGE }))}>Next<//>
                        </span>` : null}
                </div>` : null}

            ${dialog && dialog.type === 'column' ? html`
                <${ColumnDialog} column=${dialog.column} onClose=${() => setDialog(null)}
                    onSave=${async (fields) => {
                        await call(dialog.column ? 'update_column' : 'add_column', { db, sheet: sheet.id, column: dialog.column && dialog.column.id, ...fields });
                        await reloadStructure();
                        await load();
                    }}
                    onSort=${(descending) => setQuery((q) => ({ ...q, sort: dialog.column.id, descending, offset: 0 }))}
                    onFilter=${(filter) => setQuery((q) => ({ ...q, offset: 0, filters: [...q.filters, filter] }))}
                    onDelete=${async () => {
                        await call('delete_column', { db, sheet: sheet.id, column: dialog.column.id });
                        setQuery((q) => ({ ...q, sort: q.sort === dialog.column.id ? null : q.sort, filters: q.filters.filter((f) => f.column !== dialog.column.id) }));
                        setSelected({ row: 0, column: 0 });
                        await reloadStructure();
                    }} />` : null}
            ${dialog && dialog.type === 'delete-rows' ? html`
                <${Confirm} title=${'Delete ' + checked.size + (checked.size === 1 ? ' row?' : ' rows?')} action="Delete"
                    message="Deleted rows can only be brought back from a snapshot."
                    onConfirm=${removeChecked} onClose=${() => setDialog(null)} />` : null}
        </div>`;
};

// ---- pages that use a database ----

const SCRIPT_LINE = '<script src="/data/client.js"></script>';
const HOMEPAGE = 'homepage';

// What visitors of one linked page may do, sheet by sheet.
const VisitorsPanel = ({ page, label, onBack }) => {
    const [view, setView] = useState(null);
    const [error, setError] = useState(null);
    const [busy, setBusy] = useState(false);

    useEffect(() => {
        (async () => {
            try {
                setView(await call('policies', { page }));
            } catch (e) {
                setError(e.message);
            }
        })();
    }, [page]);

    const save = async (sheet, policy) => {
        setBusy(true);
        setError(null);
        try {
            setView(await call('set_policy', { page, sheet: sheet.id, ...policy }));
        } catch (e) {
            setError(e.message);
        }
        setBusy(false);
    };
    const every = (sheet) => sheet.columns.map((c) => c.id);
    const toggle = (list, id, on) => (on ? [...list, id] : list.filter((x) => x !== id));

    const columns = (sheet, policy, key, legend) => html`
        <fieldset class="ticks" disabled=${busy}>
            <legend>${legend}</legend>
            ${sheet.columns.map((c) => html`
                <label key=${c.id} class="check">
                    <input type="checkbox" checked=${policy[key].includes(c.id)}
                        onChange=${(e) => save(sheet, { ...policy, [key]: toggle(policy[key], c.id, e.target.checked) })} />
                    ${c.name}
                </label>`)}
        </fieldset>`;

    return html`
        <p><strong>${label}</strong>: what its visitors can do</p>
        <p class="muted">Anyone on the internet who opens the page can do what you allow here, and nothing else. Whatever you let visitors see is public. Visitors can never change or delete a row.</p>
        <${Notice}>${error}<//>
        ${view === null ? (error ? null : html`<p class="muted">Loading</p>`) : view.sheets.map((sheet) => {
            const policy = sheet.policy;
            return html`
                <div class="policy" key=${sheet.id}>
                    <h2>${sheet.name}</h2>
                    ${sheet.columns.length === 0 ? html`<p class="muted">This sheet has no columns.</p>` : html`
                        <label class="check">
                            <input type="checkbox" disabled=${busy} checked=${policy.see}
                                onChange=${(e) => save(sheet, { ...policy, see: e.target.checked, see_columns: e.target.checked ? every(sheet) : [] })} />
                            Visitors can see its rows
                        </label>
                        ${policy.see ? columns(sheet, policy, 'see_columns', 'Columns they see') : null}
                        <label class="check">
                            <input type="checkbox" disabled=${busy} checked=${policy.add}
                                onChange=${(e) => save(sheet, { ...policy, add: e.target.checked, add_columns: e.target.checked ? every(sheet) : [] })} />
                            Visitors can add rows
                        </label>
                        ${policy.add ? columns(sheet, policy, 'add_columns', 'Columns they fill in') : null}
                        ${policy.add && !policy.see ? html`<p class="field-hint">Visitors cannot read back what they or others added.</p>` : null}`}
                </div>`;
        })}
        <div class="dialog-actions"><${Button} kind="quiet" onClick=${onBack}>Back to pages<//></div>`;
};

const PagesDialog = ({ db, files, refresh, onClose }) => {
    const [links, setLinks] = useState(null);
    const [page, setPage] = useState(HOMEPAGE);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState(null);
    const [notice, setNotice] = useState(null);
    const [visitors, setVisitors] = useState(null);
    const pages = files.filter((f) => f.Type === 'text/html');
    const label = (id) => (id === HOMEPAGE ? 'The homepage' : (pages.find((f) => f.CID === id) || { Name: 'File ' + id.slice(0, 12) + '…' }).Name);

    const run = async (action, fields) => {
        setBusy(true);
        setError(null);
        try {
            setLinks((await call(action, { db, ...fields })).links);
        } catch (e) {
            setError(e.message);
        }
        setBusy(false);
    };
    useEffect(() => { run('links', {}); }, []);

    // "Add it for me": the node puts the line into the page.
    const addLine = async (link) => {
        setBusy(true);
        setError(null);
        setNotice(null);
        try {
            const done = await call('add_script', { page: link.page });
            if (done.new_address) {
                setNotice('The line was added to a copy of the page, which has a new address: ' + done.new_address + '. The original file is unchanged. Links to the old address still open the old page.');
                await refresh();
            } else if (done.changed) {
                setNotice('The line was added to the page.');
            }
            setLinks((await call('links', { db })).links);
        } catch (e) {
            setError(e.message);
        }
        setBusy(false);
    };

    const state = (link) => (link.ready === true ? 'Ready: the page loads the data script.'
        : link.ready === false ? 'The page does not load the data script yet.'
            : 'The page could not be checked: it is not set up yet, or could not be read.');
    const linked = links || [];

    if (visitors) {
        return html`
            <${Dialog} title="Pages that use this database" onClose=${onClose}>
                <${VisitorsPanel} page=${visitors} label=${label(visitors)} onBack=${() => setVisitors(null)} />
            <//>`;
    }

    return html`
        <${Dialog} title="Pages that use this database" onClose=${onClose}>
            <p class="muted">Link the homepage or an HTML file on this node, then choose what its visitors can see or add. Until you do, they can do nothing.</p>
            ${links === null ? html`<p class="muted">Loading</p>` : linked.length === 0 ? html`<p class="empty">No page is linked.</p>` : html`
                <ul class="plain-list">
                    ${linked.map((link) => html`
                        <li key=${link.page}>
                            <div><strong>${label(link.page)}</strong><span class="field-hint">${state(link)}</span></div>
                            <div class="row-actions">
                                ${link.ready === false ? html`<${Button} kind="quiet" disabled=${busy} onClick=${() => addLine(link)}>Add it for me<//>` : null}
                                <${Button} kind="quiet" disabled=${busy} onClick=${() => setVisitors(link.page)}>Visitors<//>
                                <${Button} kind="quiet-danger" disabled=${busy} onClick=${() => run('unlink', { page: link.page })}>Unlink<//>
                            </div>
                        </li>`)}
                </ul>`}
            ${linked.some((link) => link.ready === false) ? html`
                <p class="field-hint">A page needs this line inside it to use the database. Add it yourself, or use "Add it for me".</p>
                <div class="inline">
                    <input type="text" class="code" readonly aria-label="Line to add to the page" value=${SCRIPT_LINE} />
                    <${CopyButton} text=${SCRIPT_LINE} label="Copy line" />
                </div>` : null}
            <${Notice} kind="info">${notice}<//>
            <h2>Link a page</h2>
            <div class="inline">
                <select aria-label="Page" value=${page} onChange=${(e) => setPage(e.target.value)}>
                    <option value=${HOMEPAGE}>The homepage</option>
                    ${pages.map((f) => html`<option value=${f.CID}>${f.Name}</option>`)}
                </select>
                <${Button} busy=${busy} onClick=${() => run('link', { page })}>Link<//>
            </div>
            <p class="field-hint">A page uses one database. Linking a page that is linked elsewhere moves it here and closes what its visitors could do.</p>
            <${Notice}>${error}<//>
            <div class="dialog-actions"><${Button} kind="quiet" onClick=${onClose}>Close<//></div>
        <//>`;
};

// ---- one database ----

const Database = ({ id, files, refresh, onLeave }) => {
    const [database, setDatabase] = useState(null);
    const [sheetId, setSheetId] = useState(null);
    const [error, setError] = useState(null);
    const [notice, setNotice] = useState(null);
    const [dialog, setDialog] = useState(null);
    const menu = useRef(null);

    const reload = useCallback(async () => {
        try {
            setDatabase(await call('describe', { db: id }));
            setError(null);
        } catch (e) {
            setError(e.message);
        }
    }, [id]);
    useEffect(() => { reload(); }, [reload]);

    if (error && !database) return html`<section><${Notice}>${error}<//><${Button} kind="quiet" onClick=${onLeave}>Back to all databases<//></section>`;
    if (!database) return html`<section><p class="muted">Loading</p></section>`;

    const sheet = database.sheets.find((s) => s.id === sheetId) || database.sheets[0];
    const pick = (type) => () => {
        if (menu.current) menu.current.open = false;
        setDialog({ type });
    };
    const save = async () => {
        if (menu.current) menu.current.open = false;
        try {
            const blob = await session.callBlob('/data/download', { db: id });
            download(blob, safeName(database.name) + '.sqlite');
        } catch (e) {
            setError(e.message);
        }
    };

    return html`
        <section class="database">
            <header class="section-head">
                <div class="crumbs"><a href="#data">Data</a><span aria-hidden="true">›</span><h1>${database.name}</h1></div>
                <details class="menu" ref=${menu}>
                    <summary class="button button-quiet">More</summary>
                    <div class="menu-items">
                        <button type="button" onClick=${pick('rename-sheet')}>Rename this sheet</button>
                        <button type="button" onClick=${pick('delete-sheet')} disabled=${database.sheets.length < 2}>Delete this sheet</button>
                        <hr />
                        <button type="button" onClick=${pick('pages')}>Pages that use this database</button>
                        <button type="button" onClick=${pick('rename')}>Rename the database</button>
                        <button type="button" onClick=${save}>Download the database file</button>
                        <button type="button" class="danger" onClick=${pick('delete')}>Delete the database</button>
                    </div>
                </details>
            </header>
            <${Notice}>${error}<//>
            <${Notice} kind="info">${notice}<//>
            <${Sheet} key=${sheet.id} db=${id} sheet=${sheet} reloadStructure=${reload} onNotice=${setNotice} />
            <nav class="sheet-tabs" aria-label="Sheets">
                ${database.sheets.map((s) => html`
                    <button type="button" key=${s.id} class=${s.id === sheet.id ? 'active' : ''} aria-current=${s.id === sheet.id ? 'page' : null}
                        onClick=${() => { setSheetId(s.id); setNotice(null); }}>${s.name}</button>`)}
                <button type="button" class="add" aria-label="Add a sheet" title="Add a sheet" onClick=${() => setDialog({ type: 'add-sheet' })}>+</button>
            </nav>

            ${dialog && dialog.type === 'add-sheet' ? html`
                <${NameDialog} title="Add a sheet" label="Sheet name" action="Add sheet" onClose=${() => setDialog(null)}
                    onSave=${async (name) => { const d = await call('add_sheet', { db: id, name }); setDatabase(d); setSheetId(d.sheet); }} />` : null}
            ${dialog && dialog.type === 'rename-sheet' ? html`
                <${NameDialog} title="Rename this sheet" label="Sheet name" initial=${sheet.name} action="Rename" onClose=${() => setDialog(null)}
                    onSave=${async (name) => setDatabase(await call('rename_sheet', { db: id, sheet: sheet.id, name }))} />` : null}
            ${dialog && dialog.type === 'rename' ? html`
                <${NameDialog} title="Rename the database" label="Database name" initial=${database.name} action="Rename" onClose=${() => setDialog(null)}
                    onSave=${async (name) => setDatabase(await call('rename', { db: id, name }))} />` : null}
            ${dialog && dialog.type === 'pages' ? html`<${PagesDialog} db=${id} files=${files} refresh=${refresh} onClose=${() => setDialog(null)} />` : null}
            ${dialog && dialog.type === 'delete-sheet' ? html`
                <${Confirm} title=${'Delete the sheet "' + sheet.name + '"?'} action="Delete sheet"
                    message="Every row in this sheet is deleted with it."
                    onConfirm=${async () => { setDatabase(await call('delete_sheet', { db: id, sheet: sheet.id })); setSheetId(null); }}
                    onClose=${() => setDialog(null)} />` : null}
            ${dialog && dialog.type === 'delete' ? html`
                <${Confirm} title=${'Delete the database "' + database.name + '"?'} action="Delete database"
                    message="Every sheet and row in it is deleted, along with its snapshots. This cannot be undone."
                    onConfirm=${async () => { await call('delete', { db: id }); onLeave(); }}
                    onClose=${() => setDialog(null)} />` : null}
        </section>`;
};

// ---- all databases ----

const Databases = () => {
    const [list, setList] = useState(null);
    const [error, setError] = useState(null);
    const [adding, setAdding] = useState(false);

    useEffect(() => {
        (async () => {
            try {
                setList((await call('databases')).databases);
            } catch (e) {
                setError(e.message);
            }
        })();
    }, []);

    const create = async (name) => {
        const created = await call('create', { name });
        window.location.hash = '#data/' + created.id;
    };

    return html`
        <section>
            <header class="section-head">
                <h1>Data</h1>
                <${Button} onClick=${() => setAdding(true)}>New database<//>
            </header>
            <p class="muted">Keep records on this node, such as sales, orders or contacts, in sheets that work like a spreadsheet. A database is private to you unless you link it to a page and open a sheet to that page's visitors.</p>
            <${Notice}>${error}<//>
            ${list === null ? (error ? null : html`<p class="muted">Loading</p>`) : list.length === 0
                ? html`<p class="empty">No databases yet.</p>`
                : html`
                <table class="table">
                    <thead><tr><th>Name</th><th>Sheets</th><th class="number">Rows</th><th class="number">Size</th></tr></thead>
                    <tbody>
                        ${list.map((d) => html`
                            <tr key=${d.id}>
                                <td><a href=${'#data/' + d.id}>${d.name}</a></td>
                                <td>${d.sheets.map((s) => s.name).join(', ')}</td>
                                <td class="number">${d.rows.toLocaleString()}</td>
                                <td class="number">${formatSize(d.size)}</td>
                            </tr>`)}
                    </tbody>
                </table>`}
            ${adding ? html`<${NameDialog} title="New database" label="Name" action="Create" onSave=${create} onClose=${() => setAdding(false)} />` : null}
        </section>`;
};

export const Data = ({ path, dash, refresh }) => (path
    ? html`<${Database} key=${path} id=${path} files=${dash.file_list || []} refresh=${refresh} onLeave=${() => { window.location.hash = '#data'; }} />`
    : html`<${Databases} />`);
