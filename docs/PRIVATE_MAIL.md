# Private Mail: design

Status: direction agreed, stage 0 tried, design reviewed, to be built on SimpleX, nothing built yet. What is settled is listed under "Decisions so far"; the rest is a recommendation.

## What this is for

A Pintheon node is a computer its owner controls. This adds mail between such nodes:

1. Two people who know each other exchange messages and files that only their two nodes can read.
2. Nobody can write to an owner who has not invited them.
3. There is no advertising, no tracking, and no company holding a readable mailbox.

It should feel like mail (subjects, threads, attachments, an inbox), not like chat and not like a crypto product.

## Principles

- **No public address.** There is no name to look up, guess, sell or scrape. Contact starts with an invitation.
- **One address per contact.** Two contacts cannot tell from their addresses that they write to the same person. Closing one address affects nobody else.
- **Encrypted before it leaves the node.** The servers that carry mail are not trusted to read it.
- **A message is never silently lost.** The sender is told what is known: delivered, not sent, or not confirmed.
- **Mail does not change after it arrives.** What was received stays as it was received.
- **A message cannot do anything.** It shows text. It loads nothing, runs nothing and reports nothing back.
- **Say what it does not protect.** See "What it does not hide".

## What it is not

- Not ordinary email: it cannot write to, or receive from, Gmail or any other mail service. A bridge is a possible later stage, and would be less private by nature.
- Not anonymous. Contacts know each other, and the message server sees traffic.
- Not on a ledger and not in IPFS. Nothing about mail is published, not even encrypted: what is published can be copied and kept until its encryption fails.
- Not for emergencies. A message waits until the other node is on and unlocked.

## Words used in the interface

| In the interface | Underneath | Example |
|---|---|---|
| Private Mail | This feature, and its section in the node's interface | Beside Files, Apps and Data |
| Contact | A SimpleX connection: one queue in each direction. Its name is the one the owner typed | Ana |
| Invitation | A SimpleX one-time link | A QR code, or text to paste |
| Safety number | SimpleX's security code for a connection | Compared by phone |
| Waiting | The message server has not accepted it yet | No internet connection |
| Sent | The message server holds it | Ana's node is off |
| Delivered | Ana's node has it and has confirmed it | |
| Not sent | It could not be sent, and that is known | With "Send again" |
| No confirmation | The server accepted it, but Ana's node has not confirmed it. It may have arrived | With "Send again" |

## How it works

### The parts

SimpleX is a messaging network without user accounts. Two parties share message queues on a server; each queue has its own random address and is used by one contact only.

| Part | What it is | Where it runs |
|---|---|---|
| Bridge | Small program of ours with SimpleX's library loaded in it, unchanged. It offers the node the few actions that mail needs and nothing else | A container of its own beside the node's |
| Private Mail section | Contacts, threads, writing, archive, and the node's own record of all mail | The node |
| Message server | SimpleX's `smp-server` with PostgreSQL. Holds encrypted messages until they are fetched | Our server |
| File server | SimpleX's `xftp-server`. Holds encrypted pieces of attachments | Our server |

SimpleX's terminal program is not used: the library takes the mailbox key in memory, opens no control port and prints no message text.

- The node and the bridge talk over one connection, a socket in a Docker volume that only these two containers share and that holds nothing else. Files travel over the same connection. There is no shared folder.
- From the mail container only the mail servers can be reached: not the node's ports, not the computer, not the local network, not the rest of the internet. A Docker network of its own does not give that, and a list of local addresses to refuse is not enough either, because a computer can have a public address of its own. So the image allows the servers' addresses and refuses everything else before the bridge starts, closes IPv6, and does not start if it cannot. The bridge then runs without any rights. What stays open is the name service Docker gives the container. It publishes no port.
- The node trusts nothing that comes from the bridge: it checks every answer itself, as if a stranger had sent it.

So mail does not pass through the tunnel, and nothing new on the node is reachable from the internet.

### Meeting someone

1. Ana chooses "Invite someone" and types a name for the contact: Ben. Her bridge makes a queue and keys for this one contact, and the node shows a one-time invitation as a QR code and as text.
2. Ana gives it to Ben in person, or through a channel they already trust.
3. Ben pastes or scans it. His bridge makes its own queue and keys and answers through Ana's queue.
4. Ana sees "Someone used the invitation you made for Ben. Compare the safety number before you write anything private."
5. Both see the same safety number and compare it by phone or in person. A number received through Private Mail itself proves nothing, and the screen says so.

The invitation works once. Whoever sees it on its way could use it first and pose as Ben, so:

- The contact is always shown under the name Ana typed. What the other side calls itself appears only in the contact's details, as "calls themselves ...", and a later change there alters nothing else.
- A contact is marked "not compared yet" until the numbers were compared. Writing to such a contact needs "Send anyway". The mark is SimpleX's own, and returns when keys change.
- Whoever uses an invitation a second time is told: "This invitation was already used. If that was not you, tell the person who sent it."
- Only one-time invitations are accepted when pasting. Reusable addresses and group links are refused. A connection that turns out to be a group is removed and reported as a failed invitation.
- An unused invitation is deleted by the node after 7 days.

A contact is shown no name at all: every node calls itself "mail". It is never taken from the node's name or Stellar address. SimpleX's own "incognito" is not used, because a contact made with it starts with SimpleX's default settings and not with ours.

### The node keeps the record

SimpleX reports what happens once, as events, and keeps its own states. Neither is enough for "never silently lost", so the node keeps its own:

- **Outbox.** A message is written there, with its text, before it is handed to the bridge, and stays until its fate is known.
- **Inbox.** Every arrival is written there as it first arrived.
- **Catching up.** Events are only a signal to look. At every start, after every reconnection and at regular intervals, the node compares its record with SimpleX's database, item by item, and takes over what it has missed. Only one connection to the bridge exists at a time.

### Sending

1. The bridge encrypts the message for that contact. SimpleX pads messages to a fixed size, so length says little.
2. It hands the message to the server that holds the contact's queue: "Sent".
3. The contact's bridge fetches it when it is on, and answers with an encrypted receipt: "Delivered". A server cannot forge this.

| Situation | What the owner sees |
|---|---|
| The server cannot be reached (SimpleX gives up after 2 days) | "Not sent", with "Send again" |
| The contact's queue is full (SimpleX gives up after 7 days) | "Ana's mailbox is full" at once, "Not sent" when given up |
| No "Sent" within 8 days, whatever the reason | "Not sent, as far as we know". This limit is the node's own, for the case that SimpleX never reports |
| No receipt 14 days after "Sent", plus a margin | "No confirmation: Ana's node has not confirmed this. It may have arrived." Judged only after our own node has been connected and has caught up. It can still become "Delivered" |
| A contact who has never confirmed anything | "Sent, this contact does not confirm" |
| The contact has removed the connection | Every open message to them is closed at once, with the reason |
| Keys are being agreed anew | "Waiting: agreeing on new keys with Ana" |
| Something from the contact is missing | "Something from Ana did not arrive between [date] and [date]". Removed when it arrives after all |

**Our own id and number.** Every message carries a random id and a running number of ours, per contact. A message to three people has three ids, so that no recipient learns of another. An id counts only together with the contact it came from, and a repeat is hidden only when contact, id and content all match. The running number lets the node name real gaps. "Send again" keeps id and number, so a node never shows the message twice. A contact who uses SimpleX's app may see it twice, and the node says so before sending again.

**Long text** is sent as several numbered messages, which the receiving node joins. Each has its own receipt. The limit of one message is in bytes after compression, about 13,000, so the node decides by trying and keeps the draft when SimpleX refuses.

**Attachments** have a state of their own, as the receipt covers the message only:

- The node keeps its own copy until the upload has finished, and starts it again itself when SimpleX gives up, which it does after a day, or at once when the file server is full.
- The sender sees "Uploading", "Sent" or "Upload failed", apart from the state of the message.
- The recipient sees "can be fetched until [date]", and a warning before that date.

### Receiving

Mail does not change after it arrives:

- The node shows and exports the first version. If the sender changes a message later, the new version appears as a separate, dated entry: "Ana sent a changed version".
- A withdrawn message stays, with the note "the sender asked to withdraw this".
- Messages that delete themselves, and deletion by the other side, are switched off, for the mailbox and for each contact.
- The text a reply quotes is not taken from the sender. The node shows its own copy of the message referred to, or "refers to a message that is not on this node".
- What the node cannot show (a voice message, a call, an invitation to a group) becomes one line: "Ana sent something this node cannot show". Groups are discarded.

### Receiving while the node is locked

The mailbox is encrypted with a mail key. The key is sealed like the node's other secrets, and only the owner's login opens it. The node makes two keys from it: one for its own record, and one that it passes to the bridge over their connection to open the mailbox. The bridge keeps its key in memory only and cannot open the node's record with it. Without a key the bridge refuses to open or create a mailbox.

Mail is not lost while the node is locked: it waits on the message server, as if the node were off. The sender sees "Sent" and not "Delivered". A node that is not unlocked for 14 days starts losing mail, so the node asks the owner, on a page that needs no login, to log in "to receive your mail". It cannot say whether there is any. After more than 14 days away the owner is told: "Mail sent to you before [date] may be lost. Its senders are told."

| Event | The mailbox |
|---|---|
| The owner logs in | Opens, and mail is fetched |
| The owner logs out | Stays open, so that mail goes on arriving |
| "Lock now" | The bridge finishes what it is doing, closes the mailbox and forgets the key |
| The node restarts, or its connection to the bridge ends | The same. The next login opens it again |
| "Start again" (the node is reset) | Closed and, after a question, deleted. A new owner never gets an old mailbox |

## Addresses and servers

The node's tunnel address contains its Stellar address. Used for mail, it would give every contact the same public identifier. SimpleX's queues have none of this: each contact gets another random address, and nothing in it points to the node, its tunnel or its ledger account.

**Mail is part of Node Access.** It does not need the tunnel, so it has to be tied to it on purpose; otherwise one free trial would give mail for ever. The node checks for itself whether access is valid. As its source is public, that keeps honest people honest and no more; the server passwords, changed from time to time, do the rest.

**Our two servers** run on a small machine of their own, or at least on disks of their own, under names of their own.

| Setting | Value | Why |
|---|---|---|
| Message storage | PostgreSQL, on a disk with a limit and an alarm well before it | The default keeps waiting messages in memory and lost them when the service was stopped (see stage 0) |
| Messages kept | 14 days (default 21) | Decided |
| Files kept | 30 days (default 48 hours) | An attachment must outlast its message, with time left to fetch it |
| Removed queues kept | 1 day (default 21) | Nothing stays longer than needed |
| Passwords | One for the message server and another for the file server, which nodes receive with their access | Otherwise anyone may use our servers |
| Who may connect | Only network addresses the tunnel server has let in. It does so for a signed-in account whose access includes mail, for 26 hours at a time; Metavinci asks again while mail is on. Everyone else is refused before the password is asked for. Connections that are open stay open. One account can let in at most 20 different addresses a day. The tunnel server keeps which account was let in from which address, with the first and last time, for 30 days | Every node has the same password, so it will leak. With this a leaked password is of no use from outside, and whoever fills the servers is an account we can name and shut out |
| Limits | A share of the processor and of memory for each server, a fixed size for waiting messages and for files, and a warning in the system's log at 70%. Not built: limits for each address on what an admitted node may use | One user must not be able to fill them |
| Outgoing connections of the message server | To public addresses only, enforced for the service by systemd | It passes messages on to other servers, to any address a client names, and must not reach the machine's own programs or the hosting company's network |
| Logs | Errors only, and no network addresses kept, also in whatever runs in front. The same for the tunnel server | |
| Statistics, control port, name service | Off | Not needed |
| Backups | Encrypted, kept a few days. The servers' own keys are backed up offline | Without those keys every contact would be lost |

The servers refuse to start without a password or with statistics on.

**What a password is.** It is one for the whole server and sits on every node, so it will leak at some time. It keeps out casual use. It covers new queues, every upload, and passing messages on to other servers. Changing it therefore interrupts more than invitations: nodes fetch the new one by themselves and send again before they show a failure. It does not stop abuse through queues that exist already, which is what the limits and alarms are for, with a written procedure for removing what was made in a given period.

**Other servers.** A contact's queue lives on the server the contact uses. Between two nodes that is ours. An owner may enter their own instead, and contacts who use SimpleX's app would bring others. The node then sends through our server, which passes the message on (SimpleX calls this private routing), so that the foreign server does not see the node's network address. This covers messages only. An attachment on a server the node does not use is not fetched in the first version: "This attachment is on another server, which would see your network address."

## Encryption

All of it is SimpleX's, unchanged. We design none, and do not alter its settings below its defaults.

- Each contact has separate keys, and each message its own. A key stolen today does not open messages recorded earlier and, after a few exchanges, not those sent later.
- Keys have nothing to do with the Stellar key or the node key. A contact cannot prove to others who wrote a message.
- An additional layer against future quantum computers is active between two current versions. It is not advertised until its state has been checked again.
- After a restored backup the two sides no longer agree on their keys. SimpleX can agree new ones. The node starts that by itself before anything is sent, holds outgoing mail meanwhile, and asks for the safety number to be compared again. Mail that arrived in between cannot be read; it is shown as "N messages from Ana could not be read", and Ana's node is asked to send again what was not confirmed.

## Storage

| What | Where | Protected by |
|---|---|---|
| Messages, contacts, keys | SimpleX's own database, in the mail container's volume | Encrypted with the mail key |
| Attachments | In the same volume | Encrypted as well, switched on at every start. Their names are not kept readable |
| The node's record: outbox, inbox with first versions, subjects, threads, drafts | A file of the node's own, `<data>/mail/index` | Encrypted with the mail key |

- The mail container sees only its own volume. The node's keys, databases and files are not visible to it.
- The container's output holds no message text, names or keys. A test checks this.
- Mail data has a total size limit on the node. At the limit the bridge stops fetching and the owner is told; waiting mail stays on the server.
- No database key, linked page or agent can reach any of this.
- Deleting removes the message from this node. The other person's copy is theirs, and the interface says so.

## Keeping an archive

An owner can export messages to a file: everything, one contact, one thread, or a range of dates.

| | Archive | Backup |
|---|---|---|
| For | Reading and keeping, also without Pintheon | Restoring this node |
| Contains | Messages and attachments | Also contacts and keys |
| Format | A zip with one standard `.eml` file per message, which ordinary mail programs open, and a plain index page | The node's own, always encrypted |
| Encryption | The owner chooses: with a password (the default), or readable | With the keystore |

- An archive never contains keys. Whoever gets a readable one can read those messages, but cannot receive or send as the owner. The interface says so before it writes one.
- Contacts appear under the names the owner gave them, never with their mail addresses.
- The zip's own password protection is weak and shows file names, so a protected archive is encrypted as a whole. It must be possible to open it without a working node; how is settled in stage 1.
- The other person is not told. Everyone can keep what they were sent, and the documentation says so.
- The files are built so that they can do nothing: headers are written by the mail library from cleaned values, the body is plain text, attachments are marked as downloads, file names inside the zip are numbers, and the index page has no scripts.
- Exporting does not delete. "Export, then delete from this node" is a separate choice, offered only after the written file has been checked.

## What a message can contain

- Text with simple formatting: bold, italics, lists, quotes and links.
- A subject. It travels as the first line of the text, so the message stays readable for a contact who uses SimpleX's app. A reply refers to the message it answers, which is how threads are made.
- Text of any reasonable length: what does not fit into one message is sent as several (see "Sending").
- No HTML, scripts, remote images or read-tracking. The sender sees "Delivered", never "Read".
- Attachments: encrypted, up to 10 MB each at first, fetched only after the owner clicks.

How it is shown, each rule with a test:

- Text reaches the page only through our own small formatter, as text. Nothing that SimpleX supplies as a link title, preview or picture is used.
- Links: only `http`, `https` and `mailto`. A link shows its real destination and opens only after a click.
- Shown in the page: PNG, JPEG, GIF and WebP pictures, recognised by their content and limited in size, and plain text. Never SVG. Everything else is a download, with a warning for programs and scripts.
- No attachment has an address of its own on the admin page.
- Control characters, and those that reverse the reading direction, are removed from names and subjects and made visible in file names.
- The admin page loads no pictures from other addresses. Today its policy still allows that; it is narrowed with this work.

This removes most of what makes email dangerous. It does not stop a contact whose computer has been taken over from sending a harmful file.

**Several recipients.** In the first version a message to three people is three separate messages, and a reply goes to the sender only. A real group needs every member to be connected to every other, which is a later question.

## Limits

| Limit | Value | Enforced by |
|---|---|---|
| Waiting for one contact | About 60 to 128 messages. Receipts and notices about files count too | Message server (fixed in the program) |
| One attachment | 10 MB at first (25 MB was tried) | Both nodes |
| Attachments waiting from one node | 25 MB | The sending node. Our server cannot, as it does not know who a node is, and should not |
| All attachments on the file server | 5 GB, to be raised when needed | File server. When it is full, the sending node keeps the attachment, tries again and tells the owner |
| All messages on the message server | A disk of its own, with an alarm | Our server |
| Everything received from one contact in a day | A number and a size, counting changed versions and other events too. Above it, mail is held back: "N messages held back from Ana". The owner can open them or remove the contact | Receiving node |
| Mail data on a node | A total size | Receiving node |

A full queue is up to 8 MB. Attachments are what fills a disk, and only while they wait. The values are deliberately small to begin with.

Mail does not use the tunnel, so it does not count towards the trial's 5 GB.

## Who learns what

| Who | Learns | Does not learn |
|---|---|---|
| A contact | What you send them, the name you chose for them, which server you use, roughly when your node is on and unlocked | Your other contacts, your network address, your Stellar address. Two of your contacts cannot find out that they write to the same person |
| The message server's operator (we) | Which network address writes to which, when and how often. Together with our tunnel server: which nodes those are | Content, subjects, names |
| The file server's operator (we) | The same for attachments, and their rough sizes | Content, file names |
| Your internet provider | That you use our servers, and when | Who you write to, any content |
| Someone who steals the switched-off device | That there is a mailbox, and its size | Content and contacts, unless they also have the keystore |
| A program running as you, on an unlocked node | Everything | |

### What it does not hide

We run both ends of the delivery, so we can see which two network addresses write to each other. As we also run the tunnel server, we can see which nodes those are. We cannot read anything. Not looking, and keeping no such logs, is a promise about our conduct and not a technical guarantee, and the documentation must say so.

- One connection per contact is switched on before the first connection is made. It keeps the server from linking queues by connection. The network address still links them.
- SimpleX separates the two ends when sender and recipient use servers of different operators: one sees the sender, the other the queue. That needs a second, independent operator, and is the best improvement available later.
- Tor is supported by SimpleX and could be offered as an option.

**Private Mail must not be advertised as anonymous.**

## Losing things

| Lost | What happens |
|---|---|
| The device, with a backup and the keystore | Restore. Keys are agreed anew with each contact before anything is sent. Messages received since the backup are gone |
| The device, no backup | Contacts and mail are gone. Each contact has to be invited again |
| The device, or an old backup, to a thief who also has the keystore | They could go on as you. "My device was stolen", on the restored node: each contact is told, gets a new connection, and the old ones are closed. Safety numbers are compared again |
| The keystore | Mail on the node cannot be opened after the next restart. Nobody can reset it |
| Node access (trial over, licence ended) | New messages and invitations stop. What was accepted before is still sent, and waiting mail is received and confirmed for 14 more days. After that the mailbox opens for reading, search and export only, without a network connection. Open messages are closed with "mail was switched off on [date]". Everything returns with a subscription |
| Our servers, for a time | Nobody using them can send or receive until they are back |
| Our servers, restored from a backup | Contacts made since the backup no longer work: "Cannot receive from Ana, invite her again" |

The owner is warned some days before access ends that mail sent to them later will be lost, so that they can tell their contacts.

Two devices must never run from the same backup at once: they would take each other's messages. The node warns about this when it restores. A backup is made with the mailbox closed.

Mail turns the keystore from something that can be replaced into something that cannot, and it is usually kept on the same computer. Before the first invitation the node should therefore check that the owner has the keystore (by asking them to choose the file, as at login), advise a copy elsewhere, and offer an encrypted mail backup.

## Where the work is

| Part | Work |
|---|---|
| Pintheon | The Private Mail section, the node's record with catching up, subjects and threads, delivery states, mail key, archive, backup, "Lock now", the stricter page policy |
| Mail image (new) | The bridge with SimpleX's library in a fixed version, checked by its SHA-256, for amd64 and arm64. Rebuilt when SimpleX publishes a fix. Published under AGPL-3.0 |
| Metavinci | Creates, starts, updates and removes the second container, its volume and its network with the node; notifications without content |
| Our server | The two servers, PostgreSQL with backups, limits in front, names, certificates, monitoring, updates |
| Tunnel server | Short logs |
| Contracts | Nothing before stage 3 |

**The bridge** knows a fixed list of actions: open and close the mailbox, invite, accept a one-time invitation, list contacts, show the safety number and mark it as compared, send text, send a file, fetch a file, list and read messages, agree new keys, remove a contact. It builds each command itself from checked values and never passes on text as a command. At every start it sets SimpleX's settings before anything connects, reads them back, and refuses to run if they differ. As it shares a container with the library it guards, the node's side of the connection is the real line of defence, and both get the first tests.

**Agents.** No agent access in the first version. Mail is text written by other people, and an agent that reads it can be given instructions by it. If it is added later: reading by explicit permission, writing drafts only, and the owner sends.

## Stages

| Stage | Contents | For |
|---|---|---|
| 0. Proof | Done, see below | |
| 1a. Two test nodes | Mail image with the bridge, our two servers as test installations, the node's record, sending text both ways from a plain page, and the tests the design review asked for | Us. Answers "Not yet checked" |
| 1b. Private Mail | Invitations, safety numbers, threads, long text, attachments, delivery states, blocking, backup, archive export, "Lock now" | Collective members, as a beta |
| 1c. Everyone | After the second review | Everyone with tunnel access, trial included |
| 2. More than one device | The owner's phone or second computer, with SimpleX's app or through the node | |
| 3. Mail from strangers | An optional public address. Senders prove membership and a daily limit without saying who they are | Members who want to be reachable |
| 4. Optional | A second server operator, Tor, groups, public names, a bridge to ordinary email | Each on its own merits |

Holding mail for nodes that are off was stage 2 in the first plan. With SimpleX it is there from the start. No stage before the third needs a ledger.

### Where zero-knowledge proofs come in

In stage 3, and for one job: limiting strangers without identifying them. A sender proves "I am one of the members, and this is at most my tenth message to strangers today". Going over the limit makes the sender recognisable (rate-limiting nullifiers). The ledger holds the membership list in hidden form. The receiving node checks each message's proof itself, so no message leaves a trace on the ledger and none costs a fee. SimpleX has reusable addresses that can carry a first message; the proof would travel in it.

Proofs do not solve private names. A hidden form of a short name can be guessed by trying names, and whoever turns a name into a delivery address learns who is being written to. If names come in stage 4, they should be something an owner chooses to make public.

Joining must not undo this: if a member pays for it from their known Stellar account, the ledger shows who joined. That is acceptable, as members are public today, but it must not show which messages are theirs.

## Stage 0: what was tried

Two throwaway nodes on one computer, with each approach. SimpleX ran without any internet access. In both, pairing, a message each way, receipts, a restart and continuing afterwards worked, and neither the carrying server nor the disks held readable text.

| | Our own, with vodozemac | SimpleX as a separate program |
|---|---|---|
| Node locked or off | A locked node accepts mail; if it is off, mail waits at the sender | Waits at the message server, also when the sender is off (21 days unless changed) |
| Changes to the tunnel server | Mail addresses, a new route, later holding | None. It needs a message server of its own beside it |
| Link to the node's public identity | The server knows which node holds an address | Not needed: mail does not use the tunnel |
| Later quantum computers | Not protected | Protected (shown as active in the test) |
| Reviews | The library in 2022; ours never | Trail of Bits in 2022, 2024 and 2026 |
| Size | Small | 86 MB program (109 MB on arm64), about 85 MB of memory |
| Licence | Apache-2.0 and MIT | AGPL-3.0 |
| We write | Everything around the encryption | The mail interface, contacts, archive, and running the program |

Found on the way:

- Olm's first message shows the sender's key to the server. Our own design would need another layer of encryption around it; the test had one.
- SimpleX's message server keeps waiting messages in memory by default. Killed, or stopped in the usual way for a service (SIGTERM), it lost them. With PostgreSQL storage it kept them through a hard kill. We would have to run it that way.

Recommendation: **build on SimpleX**. The parts that are hardest to get right, and that we could not pay to have reviewed, are then done and reviewed by others.

The owner agreed, provided that a check of its security found nothing against it. That check follows.

## Conditions for using SimpleX

Its security was checked on 1 January 2027, from published audits and by tests. The findings are kept outside this repository.

**Conclusion:** sound enough to build on, under these conditions. Each becomes a test.

1. Version 7.1.4 or later, in a fixed version, with new versions built and tested soon after their release. An unpatched version switches mail off after a warning.
2. Its library is loaded by our bridge, in a container of its own, without the node's keys, files or control socket. Its terminal program and control port are not used.
3. Notifications, groups, calls, voice messages, reactions, messages that delete themselves, deletion by the other side, remote control and automatic acceptance of files are off. The bridge checks this at every start.
4. Only our message and file servers, or ones the owner enters. One connection per contact, set before the first connection is made.
5. The mailbox key is held in memory only: never on a command line, in the environment or on disk.
6. Messages and file names are treated as hostile by our interface as well.
7. Contacts are asked to compare safety numbers, and are shown under names the owner chose.

**What the tests say about mail**

| | Result |
|---|---|
| Message length | 14,000 characters pass, 16,000 are refused. Longer mail is sent as several messages |
| Attachments | 1 MB and 25 MB arrived unchanged, in 2 and 5 seconds on one computer |
| Memory | About 190 MB with the library, about 100 MB with the terminal program. Each server about 40 MB |
| The library | Pairing, messages and receipts work. Key in memory only, no port, no message text in its output, encrypted database, settings made before the first connection |
| arm64 | The program starts and makes an encrypted mailbox under emulation. Not tried on a real Raspberry Pi |

**Still to settle**

- **Licence.** Pintheon is under the Business Source License until 2029, SimpleX under AGPL. The bridge loads SimpleX's library and is therefore published under AGPL-3.0. The node talks to it as to a separate program, over a connection, which is the usual way to keep the two apart; the library must not be loaded into the node. This needs a look by someone who knows licences, before anything is released.
- **Subjects and threads** would be ours, on top of its messages.
- **SimpleX's own phone app.** A contact might use it instead of a node, which would make joining far easier. Not tried.

## Security review

There is no budget for an outside review, so several AI agents review it independently, as was done for Metavinci. To make that worth as much as possible:

- **Separate reviewers, separate questions**, none shown the others' results first: the bridge and its commands; the separation of the two containers; our servers and their settings; a hostile contact; a stolen device; the interface and message display; lost and repeated messages.
- **Findings need proof.** Each one comes with a test that shows it, and each fix is checked by a reviewer that did not write it. Tests and reports about security issues are kept in the git-ignored `security_audit` folder and not in this repository, which is public.
- **When.** The design before stage 1a starts (done on 1 January 2027 by five reviewers; its changes are in this document), the code before members get it, and again before it opens to everyone.
- **Less to get wrong.** SimpleX is used unchanged. The review covers what we add and how we run it, and does not repeat the audit of SimpleX itself.

What this does not give: agents share blind spots, especially in cryptography, and are no independent name that others can rely on. Therefore:

- The protocol description and the code are published, with an address for reporting weaknesses.
- It is called a beta, and is not described as audited or recommended to people whose safety depends on it, until people with the right experience have looked at it.
- Programs that pay for reviews of open source privacy software are worth applying to. Which ones would accept this has not been looked into.

## Alternatives considered

| Alternative | Why not |
|---|---|
| Ordinary email server on the node | Home connections often block the mail port, and large providers distrust home addresses. Content to and from them stays readable there |
| Our own protocol, on vodozemac and the tunnel | Tried in stage 0 and it works, but everything around the encryption would be ours and unreviewed, and mail would be tied to the tunnel address |
| Matrix, Delta Chat | Matrix servers know accounts and who writes to whom. Delta Chat uses ordinary email servers |
| Messages on IPFS or the ledger | Permanent and public, even if encrypted |
| Names on the ledger first | Solves finding people, which is not needed between people who already know each other |

## Decisions so far

| Question | Decision |
|---|---|
| Ordinary email or a private network | The private network first |
| Name | Private Mail |
| Who gets it | Everyone with tunnel access, trial included |
| Who gets it first | Collective members and those who bought Node Access, as a test group in stage 1b. Trial accounts later |
| Holding mail for nodes that are off | 14 days, with the small limits under "Limits" |
| Mail and paying | Mail is part of Node Access and ends with it. Messages already there stay readable and exportable |
| Keeping messages longer | The owner can export an archive to a file |
| What it is built on | SimpleX: its library inside our bridge, as a separate program, under the "Conditions for using SimpleX" |
| Mail after it arrives | Does not change. The node keeps its own record of all mail |
| Licence | SimpleX stays separate under its own licence, and the bridge is published under the same one |
| Responsibility | Terms say that we offer software and accept no liability for services, as far as the law allows |
| Messages that disappear by themselves | Perhaps later, not in the first versions |
| Security review | By several independent agents, not an outside firm; called a beta, and not called audited |

## Still open

1. **Terms.** There are none yet, neither for the tunnel nor for mail. They are needed before members use mail, and should be read by a lawyer, because "we only offer software" does not describe all of it: we run servers, hold other people's encrypted messages for up to 14 days, and take money for access. Terms can limit liability, in many countries not remove it, least of all towards consumers. They should say: a beta, no promise of delivery or availability, no backup by us, what the servers hold and for how long, what is not allowed, how to report abuse, and what we can hand over if a court asks.
2. **Publishing SimpleX with the image.** Its licence, AGPL-3.0, asks whoever passes the program on to include the licence and offer the source of exactly that version. The bridge is to be published under AGPL-3.0 as well, which avoids the question whether it is part of SimpleX. To be confirmed in the same legal reading.

## Not yet checked

To be answered in stage 1a:

- Whether SimpleX's app on a phone shows our messages readably, with subjects and replies. (Our id and number travel in a message kind of our own, which SimpleX carries unchanged together with the text. Tried between two libraries, not yet with the app.)
- What happens when the bridge is stopped during an upload. (Stopped just after it took a message, in the middle of a burst of arrivals, and between an arrival and the node's record: nothing was lost or shown twice.)
- Whether a restored backup recovers with every contact as described.
- Whether attachments are kept encrypted on disk through the library, and that nothing readable is left in temporary files.
- How the second container behaves under Docker Desktop on Windows and macOS: start, restart, update, the shared volume with its socket, its own network.
- A real Raspberry Pi, also for memory: the library needed about 190 MB in the test. The node is started by Metavinci, a desktop program that runs after its user logs in. Whether everything returns by itself after a power cut, without a screen, has not been tried.
- Long text in parts, "Send again", attachments and new keys after a restore, none of which is built yet.
