"""Private Mail from node to node: two records, two real bridges, one message server.

Not run by pytest. It needs the test image of the pintheon-mail repository:
    docker run --rm --init --network none -v <pintheon-mail>:/src:ro -v <pintheon>:/node:ro pm-dev python3 /node/tests/mail_two_nodes.py
"""
import os, sys, time
sys.path[:0] = ['/src/tests', '/node']
from world import World
from nodemail import Mail, MailError, WrongKey

bad = 0
def ok(good, text):
    global bad; bad += not good; print('[ok]' if good else '[PROBLEM]', text, flush=True); return good
def until(test, seconds=40):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        found = test()
        if found: return found
        time.sleep(0.3)
def node(w, name):
    mail = Mail(f'/w/node-{name}/mail/index', f'/w/{name}.sock'); mail.open(w.KEYS[name], w.smp, w.xftp); return mail
def texts(mail, row, out):
    return [m for m in mail.messages(row)[0] if m['out'] == out]
def main():
    w = World(); w.bridge('ana'); w.bridge('ben'); time.sleep(1)
    ana, ben = node(w, 'ana'), node(w, 'ben'); ok(ana.is_open and ben.is_open, 'Both nodes open their mailbox and record')
    invitation = ana.invite('Ben'); A = invitation['row']; B = ben.accept('Ana', invitation['link'])['row']
    ok(ana.contacts()[0]['name'] == 'Ben' and not ana.contacts()[0]['ready'], 'The contact exists under the owner\'s name before anyone answered')
    ok(until(lambda: ana.contacts()[0]['ready'] and ben.contacts()[0]['ready']), 'Both see the contact as connected, without being asked to look')
    try: ana.send(A, 'too early'); refused = False
    except MailError as error: refused = error.reason == 'not-compared'
    ok(refused and not texts(ana, A, True), 'Writing to a contact that is not compared is refused')
    code = ana.safety(A); ok(code == ben.safety(B) and ana.compared(A, code) and ben.compared(B, code), 'Both compare the same safety number')
    ok(until(lambda: ana.contacts()[0]['compared']), 'The record shows the contact as compared')
    first = 'Lunch on Friday?\n\nAt the usual place. \u00fc \U0001F600'
    ana.send(A, first); got = until(lambda: texts(ben, B, False)); ok(got and got[0]['versions'][0]['text'] == first and got[0]['n'] == 1, 'Ana\'s text is in Ben\'s record, with her number 1')
    ok(until(lambda: texts(ana, A, True)[0]['state'] == 'delivered'), 'Ana\'s record says "delivered"')
    ben.send(B, 'Yes.'); got = until(lambda: texts(ana, A, False)); ok(got and got[0]['versions'][0]['text'] == 'Yes.', 'Ben\'s answer is in Ana\'s record')
    ok(until(lambda: texts(ben, B, True)[0]['state'] == 'delivered'), 'and Ben\'s record says "delivered"')
    # Ben is away
    ben.lock(); ok(not ben.is_open, '"Lock now" closes Ben\'s mailbox'); time.sleep(1)
    for n in range(3): ana.send(A, f'while you were away {n}')
    ok(until(lambda: all(m['state'] == 'sent' for m in texts(ana, A, True)[1:])), 'Mail to a locked node is "sent", not "delivered"')
    try: Mail('/w/node-ben/mail/index', '/w/ben.sock').open('x' * 40, w.smp, w.xftp); wrong = False
    except WrongKey: wrong = True
    ok(wrong, 'A wrong key opens neither record nor mailbox')
    ben = node(w, 'ben'); got = until(lambda: len(texts(ben, B, False)) == 4 and texts(ben, B, False))
    ok(got and [m['n'] for m in got] == [1, 2, 3, 4] and ben.messages(B)[1] == [], 'After logging in Ben has all of it, in order, nothing missing')
    ok(until(lambda: all(m['state'] == 'delivered' for m in texts(ana, A, True))), 'and Ana sees all of it delivered')
    ok(len(texts(ben, B, True)) == 1 and len(texts(ana, A, False)) == 1, 'Nothing appears twice after closing and opening')
    # a node that starts again meets the mailbox of the node before it
    w.bridge('old'); time.sleep(1); old = Mail('/w/node-old/mail/index', '/w/old.sock'); old.open('o' * 40, w.smp, w.xftp); old.invite('Someone'); old.lock(); time.sleep(0.5)
    fresh = Mail('/w/node-fresh/mail/index', '/w/old.sock')
    try: fresh.open('f' * 40, w.smp, w.xftp); reason = None
    except MailError as error: reason = error.reason
    ok(reason == 'old-mailbox' and not os.path.exists('/w/node-fresh/mail/index'), 'A new node is told that the mail program holds an old mailbox, and does not get it')
    try: old.erase_old_mailbox(); kept = False
    except MailError as error: kept = error.reason == 'has-a-record'
    ok(kept and os.listdir('/w/old'), 'A node with a record of its own cannot erase a mailbox')
    fresh.erase_old_mailbox(); fresh.open('f' * 40, w.smp, w.xftp); ok(fresh.is_open and fresh.contacts() == [], 'After the owner\'s word the old one is deleted and a new, empty one opens'); fresh.lock()
    raw = b''.join(open(os.path.join(d, f), 'rb').read() for d in ('/w/node-ana/mail', '/w/node-ben/mail') for f in os.listdir(d)); ok(b'Lunch' not in raw and b'away' not in raw and b'Ben' not in raw, 'Neither record holds readable text or names')
    for path in sys.argv[1:]:
        import importlib.util
        spec = importlib.util.spec_from_file_location('more', path); more = importlib.util.module_from_spec(spec); spec.loader.exec_module(more); more.main(w, ok, until, node, texts, ana, ben, A, B)
    print(bad, 'problem(s)', flush=True); os._exit(bad)
main()
