import os
import sqlite3

import pytest

from nodedata import DataStore, DataError, coerce


@pytest.fixture
def store(tmp_path):
    return DataStore(str(tmp_path / 'databases'))


@pytest.fixture
def shop(store):
    db = store.create_database('Shop')
    sheet = db['sheets'][0]['id']
    cols = {
        'item': store.add_column(db['id'], sheet, 'Item')['id'],
        'amount': store.add_column(db['id'], sheet, 'Amount', 'number')['id'],
        'paid': store.add_column(db['id'], sheet, 'Paid', 'boolean')['id'],
        'day': store.add_column(db['id'], sheet, 'Day', 'date')['id'],
        'status': store.add_column(db['id'], sheet, 'Status', 'choice', ['New', 'Sent'])['id'],
    }
    return db['id'], sheet, cols


def test_new_database_has_one_sheet_and_is_listed(store):
    db = store.create_database('  My   records ')
    assert db['name'] == 'My records'
    assert [s['name'] for s in db['sheets']] == ['Sheet 1']
    listed = store.list_databases()
    assert [d['id'] for d in listed] == [db['id']]
    assert listed[0]['rows'] == 0 and listed[0]['size'] > 0


def test_names_are_required_and_unique(store, shop):
    db, sheet, cols = shop
    with pytest.raises(DataError):
        store.create_database('   ')
    with pytest.raises(DataError):
        store.add_column(db, sheet, 'item')
    with pytest.raises(DataError):
        store.add_sheet(db, 'sheet 1')


def test_database_ids_cannot_reach_other_files(store):
    for bad in ('../x', 'abc', '', None, 'A' * 16, '0123456789abcdef/..'):
        with pytest.raises(DataError) as error:
            store.describe(bad)
        assert error.value.status == 404


def test_names_never_reach_sql(store):
    hostile = 'x"); DROP TABLE _sheets; --'
    db = store.create_database(hostile)
    sheet = store.add_sheet(db['id'], hostile)
    column = store.add_column(db['id'], sheet, hostile)
    store.add_rows(db['id'], sheet, [{str(column['id']): hostile}])
    described = store.describe(db['id'])
    assert described['name'] == hostile
    assert described['sheets'][1]['columns'][0]['name'] == hostile
    assert store.rows(db['id'], sheet)['rows'][0]['values'][str(column['id'])] == hostile


def test_rows_are_typed(store, shop):
    db, sheet, c = shop
    added = store.add_rows(db, sheet, [{str(c['item']): 'Print', str(c['amount']): '1,250.50', str(c['paid']): 'yes',
                                        str(c['day']): '2026-03-31', str(c['status']): 'sent'}])
    values = added[0]['values']
    assert values[str(c['amount'])] == 1250.5
    assert values[str(c['paid'])] is True
    assert values[str(c['status'])] == 'Sent'
    assert added[0]['created_by'] == 'owner'
    for column, bad in ((c['amount'], 'lots'), (c['paid'], 'maybe'), (c['day'], '31/03/2026'), (c['status'], 'Lost')):
        with pytest.raises(DataError):
            store.add_rows(db, sheet, [{str(column): bad}])
    with pytest.raises(DataError):
        store.add_rows(db, sheet, [{'999': 'x'}])
    assert store.rows(db, sheet)['total'] == 1


def test_a_failed_batch_adds_nothing(store, shop):
    db, sheet, c = shop
    with pytest.raises(DataError) as error:
        store.add_rows(db, sheet, [{str(c['amount']): 1}, {str(c['amount']): 'two'}])
    assert 'Row 2' in str(error.value)
    assert store.rows(db, sheet)['total'] == 0


def test_update_and_delete_rows(store, shop):
    db, sheet, c = shop
    rows = store.add_rows(db, sheet, [{str(c['item']): 'A'}, {str(c['item']): 'B'}])
    changed = store.update_row(db, sheet, rows[0]['id'], {str(c['amount']): 5, str(c['item']): ''})
    assert changed['values'][str(c['amount'])] == 5
    assert changed['values'][str(c['item'])] is None
    with pytest.raises(DataError) as error:
        store.update_row(db, sheet, 9999, {str(c['amount']): 5})
    assert error.value.status == 404
    assert store.delete_rows(db, sheet, [rows[0]['id'], 9999]) == 1
    assert [r['id'] for r in store.rows(db, sheet)['rows']] == [rows[1]['id']]


def test_sort_filter_search_page_and_totals(store, shop):
    db, sheet, c = shop
    store.add_rows(db, sheet, [
        {str(c['item']): 'Print', str(c['amount']): 30},
        {str(c['item']): 'Frame', str(c['amount']): 10},
        {str(c['item']): '100%_off', str(c['amount']): None},
        {str(c['item']): 'Poster', str(c['amount']): 20},
    ])
    item, amount = str(c['item']), str(c['amount'])
    ordered = store.rows(db, sheet, sort=c['amount'])
    assert [r['values'][amount] for r in ordered['rows']] == [10, 20, 30, None]
    down = store.rows(db, sheet, sort=c['amount'], descending=True)
    assert [r['values'][amount] for r in down['rows']] == [30, 20, 10, None]
    assert ordered['totals'][amount] == {'sum': 60, 'average': 20}

    big = store.rows(db, sheet, filters=[{'column': c['amount'], 'op': 'gte', 'value': '20'}])
    assert big['total'] == 2 and big['totals'][amount]['sum'] == 50
    assert store.rows(db, sheet, filters=[{'column': c['amount'], 'op': 'empty'}])['total'] == 1
    assert store.rows(db, sheet, filters=[{'column': c['item'], 'op': 'contains', 'value': 'P'}])['total'] == 2
    assert store.rows(db, sheet, search='%_')['total'] == 1
    assert store.rows(db, sheet, search='r')['total'] == 3

    page = store.rows(db, sheet, limit=2, offset=2)
    assert len(page['rows']) == 2 and page['total'] == 4
    for bad in ([{'column': c['amount'], 'op': 'drop'}], [{'column': 999, 'op': 'eq', 'value': 1}], ['x']):
        with pytest.raises(DataError):
            store.rows(db, sheet, filters=bad)
    with pytest.raises(DataError):
        store.rows(db, sheet, sort='id; DROP TABLE t_1')


def test_rows_limited_to_some_columns_reveal_nothing_else(store, shop):
    db, sheet, c = shop
    store.add_rows(db, sheet, [{str(c['item']): 'Print', str(c['amount']): 30, str(c['status']): 'Sent'},
                               {str(c['item']): 'Frame', str(c['amount']): 10, str(c['status']): 'New'}], by='visitor:homepage')
    page = store.rows(db, sheet, only=[c['item']])
    assert [set(r['values']) for r in page['rows']] == [{str(c['item'])}] * 2 and page['totals'] == {}
    assert store.rows(db, sheet, only=[c['item']], search='Sent')['total'] == 0     # not found through a hidden column
    assert store.rows(db, sheet, only=[c['item']], search='Fra')['total'] == 1
    for hidden in ({'sort': c['amount']}, {'filters': [{'column': c['amount'], 'op': 'gt', 'value': 20}]}):
        with pytest.raises(DataError):
            store.rows(db, sheet, only=[c['item']], **hidden)
    assert store.rows(db, sheet, only=[])['rows'][0]['values'] == {}
    assert store.added_since(db, sheet, 'visitor:homepage', '2000-01-01T00:00:00Z') == 2
    assert store.added_since(db, sheet, 'visitor:homepage', '2999-01-01T00:00:00Z') == 0
    assert store.added_since(db, sheet, 'owner', '2000-01-01T00:00:00Z') == 0


def test_rename_and_retype_a_column(store, shop):
    db, sheet, c = shop
    store.add_rows(db, sheet, [{str(c['item']): '12'}, {str(c['item']): '7.5'}])
    store.update_column(db, sheet, c['item'], name='Quantity', kind='number')
    values = [r['values'][str(c['item'])] for r in store.rows(db, sheet)['rows']]
    assert values == [12, 7.5]
    assert store.rows(db, sheet)['totals'][str(c['item'])]['sum'] == 19.5

    store.add_rows(db, sheet, [{str(c['status']): 'New'}])
    with pytest.raises(DataError) as error:
        store.update_column(db, sheet, c['status'], kind='number')
    assert 'do not fit' in str(error.value)
    with pytest.raises(DataError):
        store.update_column(db, sheet, c['status'], options=['Sent'])
    # Nothing changed when the change was refused.
    column = [x for x in store.describe(db)['sheets'][0]['columns'] if x['id'] == c['status']][0]
    assert column['type'] == 'choice' and column['options'] == ['New', 'Sent']


def test_delete_column_and_sheet(store, shop):
    db, sheet, c = shop
    store.add_rows(db, sheet, [{str(c['item']): 'A', str(c['amount']): 1}])
    store.delete_column(db, sheet, c['amount'])
    row = store.rows(db, sheet)['rows'][0]
    assert str(c['amount']) not in row['values'] and row['values'][str(c['item'])] == 'A'
    with pytest.raises(DataError):
        store.delete_sheet(db, sheet)
    second = store.add_sheet(db, 'Customers')
    store.delete_sheet(db, sheet)
    assert [s['id'] for s in store.describe(db)['sheets']] == [second]


def test_csv_round_trip(store, shop):
    db, sheet, c = shop
    result = store.import_csv(db, sheet, chr(0xFEFF) + 'Item,Amount,Notes\r\nPrint,30,=SUM(A1)\r\n\r\n"Frame, oak",10,\r\n')
    assert result == {'added': 2, 'new_columns': ['Notes']}
    name, text = store.export_csv(db, sheet)
    lines = text.splitlines()
    assert name == 'Sheet 1'
    assert lines[0] == 'Item,Amount,Paid,Day,Status,Notes'
    assert lines[1] == "Print,30,,,,'=SUM(A1)"
    assert lines[2] == '"Frame, oak",10,,,,'


def test_csv_export_defuses_formula_cells(store, shop):
    db, sheet, c = shop
    store.add_rows(db, sheet, [{str(c['item']): value} for value in ('=1+1', '+1', '-1', '@x', chr(9) + '=1', 'plain')])
    cells = [line.split(',')[0] for line in store.export_csv(db, sheet)[1].splitlines()[1:]]
    assert all(cell.strip('"').startswith("'") for cell in cells[:5]) and cells[5] == 'plain'


def test_csv_import_is_all_or_nothing(store, shop):
    db, sheet, c = shop
    with pytest.raises(DataError) as error:
        store.import_csv(db, sheet, 'Item,Amount,Extra\nPrint,30,x\nFrame,ten,y\n')
    assert 'Line 3' in str(error.value)
    assert store.rows(db, sheet)['total'] == 0
    assert 'Extra' not in [x['name'] for x in store.describe(db)['sheets'][0]['columns']]


def test_delete_database_removes_its_files(store, shop):
    db, sheet, c = shop
    store.add_rows(db, sheet, [{str(c['item']): 'A'}])
    store.delete_database(db)
    assert store.list_databases() == []
    left = [name for _, _, names in os.walk(store.directory) for name in names]
    assert left == []
    with pytest.raises(DataError):
        store.describe(db)


def test_a_snapshot_is_kept_from_before_the_days_first_change(store, shop, monkeypatch):
    db, sheet, c = shop
    days = store.snapshots(db)
    assert len(days) == 1
    store.add_rows(db, sheet, [{str(c['item']): 'later'}])
    assert store.snapshots(db) == days
    copy = sqlite3.connect(store.snapshot_path(db, days[0]))
    try:
        assert copy.execute('SELECT COUNT(*) FROM _columns').fetchone()[0] == 0
    finally:
        copy.close()
    with pytest.raises(DataError):
        store.snapshot_path(db, '../../x')


def test_apply_changes_and_adds_together_or_not_at_all(store, shop):
    db, sheet, c = shop
    first = store.add_rows(db, sheet, [{str(c['item']): 'A'}])[0]['id']
    done = store.apply(db, sheet, updates=[{'id': first, 'values': {str(c['amount']): '4'}}], adds=[{str(c['item']): 'B'}])
    assert done['updated'][0]['values'][str(c['amount'])] == 4
    assert done['added'][0]['values'][str(c['item'])] == 'B'
    with pytest.raises(DataError):
        store.apply(db, sheet, updates=[{'id': first, 'values': {str(c['amount']): 9}}], adds=[{str(c['amount']): 'x'}])
    with pytest.raises(DataError):
        store.apply(db, sheet, updates=[{'id': 999, 'values': {}}])
    with pytest.raises(DataError):
        store.apply(db, sheet)
    rows = store.rows(db, sheet)
    assert rows['total'] == 2 and rows['rows'][0]['values'][str(c['amount'])] == 4


def test_the_downloaded_file_is_a_complete_database(store, shop):
    db, sheet, c = shop
    store.add_rows(db, sheet, [{str(c['item']): 'A'}])
    target = os.path.join(os.path.dirname(store.directory), 'copy.sqlite')
    store.export_copy(db, target)
    copy = sqlite3.connect(target)
    try:
        assert copy.execute('SELECT COUNT(*) FROM t_%d' % sheet).fetchone()[0] == 1
    finally:
        copy.close()


def test_coerce_dates_and_numbers():
    assert coerce('2026-03-31T10:00:00Z', {'type': 'datetime', 'name': 'When', 'options': []}) == '2026-03-31T10:00:00'
    assert coerce('2026-03-31 10:00', {'type': 'datetime', 'name': 'When', 'options': []}) == '2026-03-31T10:00:00'
    assert coerce(' ', {'type': 'number', 'name': 'N', 'options': []}) is None
    assert coerce(3.0, {'type': 'number', 'name': 'N', 'options': []}) == 3
    for bad in (True, 'nan', 'inf', '1e999'):
        with pytest.raises(DataError):
            coerce(bad, {'type': 'number', 'name': 'N', 'options': []})


@pytest.mark.skipif(os.name == 'nt', reason='POSIX permissions')
def test_database_files_are_private(store, shop):
    db, sheet, c = shop
    assert os.stat(store.directory).st_mode & 0o777 == 0o700
    assert os.stat(os.path.join(store.directory, db + '.sqlite')).st_mode & 0o777 == 0o600
