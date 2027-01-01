"""Setting a node aside, so that a new one can start in its place.

For an owner who has lost the keystore: nothing can open the old node, but the
keystore may still turn up. So its records are moved, never deleted.
"""

import json
import os
import shutil
from datetime import datetime, timezone

README = """This is a Pintheon node that was set aside on {when}.

Name:     {name}
Account:  {address}

It was replaced from the login page because its keystore was lost. Nothing was
deleted. If the keystore turns up, the node can be put back:

1. Stop Pintheon.
2. Move the node that is in use now out of the way: in the data directory (two
   levels up from here), move databases, custom_homepage, well-known, and the
   two files in db to a folder of your own.
3. Move the folders and files here to the same places.
4. Start Pintheon and log in with the keystore.

The node's files never left IPFS. Its directories were moved inside IPFS, to
{ipfs}
and come back with "ipfs files mv", run where the IPFS daemon runs.
"""


class SetAside:
    """One move of a node's records, which can be undone until it is kept."""

    def __init__(self, data_dir, when=None):
        self.when = when or datetime.now(timezone.utc)
        self.stamp = self.when.strftime('%Y-%m-%d-%H%M%S')
        self.parent = os.path.join(data_dir, 'set-aside')
        self.path = os.path.join(self.parent, self.stamp)
        self._moved = []

    def move(self, sources):
        """Move each (path, name) here, in order; what does not exist is
        passed over. Undoes everything if one of them cannot be moved."""
        os.makedirs(self.parent, mode=0o700, exist_ok=True)
        os.mkdir(self.path, 0o700)     # fails rather than mixing two nodes
        try:
            for source, name in sources:
                if not os.path.exists(source):
                    continue
                target = os.path.join(self.path, name)
                os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
                shutil.move(source, target)
                self._moved.append((source, target))
        except Exception:
            self.undo()
            raise

    def undo(self):
        """Put everything back where it was. Whatever has appeared in its
        place since was made for the node that is now not going to be."""
        while self._moved:
            source, target = self._moved[-1]
            if os.path.isdir(source):
                shutil.rmtree(source)
            elif os.path.exists(source):
                os.remove(source)
            shutil.move(target, source)
            self._moved.pop()
        shutil.rmtree(self.path, ignore_errors=True)

    def describe(self, name, address, ipfs_path):
        """Leave a note saying whose records these are and how to go back."""
        when = self.when.strftime('%Y-%m-%d %H:%M UTC')
        with open(os.path.join(self.path, 'README.txt'), 'w', encoding='utf-8') as note:
            note.write(README.format(when=when, name=name, address=address, ipfs=ipfs_path))
        with open(os.path.join(self.path, 'node.json'), 'w', encoding='utf-8') as about:
            json.dump({'name': name, 'address': address, 'set_aside': self.when.isoformat(), 'ipfs_path': ipfs_path}, about, indent=2)
