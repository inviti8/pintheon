"""The files that hold the node's keys are closed to other users."""

import os
import stat
import sys

import pytest

import pintheonMachine

pytestmark = pytest.mark.skipif(sys.platform == 'win32', reason='POSIX file modes')


def test_key_file_and_database_directory_are_private(tmp_path):
    db_dir = tmp_path / 'db'
    db_dir.mkdir(mode=0o755)
    machine = pintheonMachine.PintheonMachine.__new__(pintheonMachine.PintheonMachine)
    try:
        pintheonMachine.PintheonMachine.__init__(machine, str(tmp_path), str(db_dir / 'enc_db.json'), fake_ipfs=True, testnet=True)
    except Exception:
        # Construction goes on to reach the network; the files are written first.
        pass
    assert stat.S_IMODE(os.stat(db_dir / 'pintheon.ini').st_mode) == 0o600
    assert stat.S_IMODE(os.stat(db_dir).st_mode) == 0o700
