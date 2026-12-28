# Node databases: design

Status: all three stages are built in the node (see "What exists today"). Stage 3 is not reachable from the internet until the image's public port lets its four paths through, and it has not been tried through the tunnel. Decisions taken so far are listed at the end.

## What this is for

A Pintheon node can already serve a static website from a home computer. This adds data, so that the node can also:

1. Keep records the owner manages by hand, such as a list of sales.
2. Back an interactive page served from the node, such as a shop whose visitors place orders.
3. Let an agent on the same computer create and fill a database on the owner's behalf.

The owner manages all of it in the node's own interface, in a section beside Files and Apps, not under Advanced. It should feel like a spreadsheet, so that someone who has never seen a database is not lost.

## Principles

- **The data belongs to the node's owner.** The owner decides what, if anything, a page or its visitors may see or add. The node enforces that policy and adds none of its own.
- **Nothing is open until the owner opens it.** A new database is private.
- **A page holds no secrets.** Anything a public page can do, any visitor can do without the page. Security therefore lives in what the node allows, never in what the page hides.
- **Agents work locally.** Agents reach the node through Metavinci's MCP server, on the same computer only. Nothing for agents is exposed to the internet.

## What exists today

Stage 1, for the owner only, in the Data section of the admin page:

- Databases, sheets and columns can be created, renamed and deleted.
- Column types: text, long text, number, yes/no, date, date and time, one of a list. Changing a column's type goes ahead only if every value already in it fits.
- The grid: one click selects a cell, typing or a double click edits it, Enter and Tab save and move, arrow keys move, Delete clears, a blank last row adds a row, and a block pasted from a spreadsheet fills cells and adds rows as one all-or-nothing step.
- Search, sort and filter per column, sums of number columns, 200 rows to a page.
- CSV import and export, and download of the database file.
- A copy of each database is kept from before the first change of each day, for the last seven days it changed.
- Preview mode (`--preview`) has sample databases.

Stage 2, for apps and agents on the same computer:

- **Keys.** The owner creates a key in the Apps section, sees it once, and gives it to an app or agent. The node keeps only a hash. A key carries its own limits: files (none, read, write), databases (none, read, change rows, change structure) for all databases or per database, and whether it may create databases. Keys can expire, and work whether or not the owner is logged in.
- **Keys replaced app access tokens.** The old tokens and their routes are gone. The app routes for files take the new key, as an `Authorization: Bearer` header or in the `access_token` form field.
- **The key API**, `/data/v1/` on the local admin port: describe, create and change databases, sheets, columns and rows, list files, and manage page links, each checked against the key. Sheets and columns are addressed by name. Rows a key adds are marked with the key's name. A key cannot delete a database or manage keys.
- **Page links.** A database can be linked to the homepage or to an HTML file on the node, from the database's menu or through the key API. The node reports whether the page already contains the script line. What a linked page's visitors may do is stage 3, below.

Stage 3, for the visitors of a linked page:

- **The owner opens things, sheet by sheet.** In a database's menu, "Pages that use this database", then "Visitors" beside a linked page: for each sheet, whether visitors can see its rows and which columns, and whether they can add rows and which columns they fill in. Nothing is open until ticked. Unticking, unlinking the page, or deleting the database closes it at once.
- **The client script**, `/data/client.js`. A page that includes it can call `Pintheon.sheet('Orders').add({...})`, `Pintheon.sheet('Products').rows({...})` and `Pintheon.sheets()`. Columns are addressed by name.
- **Three public routes** and no others: `POST /data/pub/pass`, `/data/pub/rows`, `/data/pub/add`. There is no route by which a visitor could change or delete a row.
- **What the node enforces on each request:**
  - Hidden columns are never returned, and cannot be sorted, filtered or searched on, so they cannot be guessed at either.
  - A sheet that is closed, add-only or nonexistent answers the same way.
  - Adding returns nothing about the new row.
  - Requests a browser marks as coming from another website are refused, and only JSON is accepted, which another site cannot send without the browser asking first.
  - Passes last an hour, are bound to the page and database, and allow 20 additions each.
  - Visitors of one page can add at most 1,000 rows a day to a sheet.
  - A request can be at most 64 KB.
  - Per visitor address: 60 passes, 60 additions and 600 reads an hour.
- **"Add it for me".** For an uploaded website the node inserts the line into the index file. For a file on IPFS it adds a copy with the line, moves the link and the visitor settings to the copy, and tells the owner the new address; the original is untouched.
- Rows visitors add are marked `visitor:<page>`.

Passes are signed with a secret made when the node starts, so a restart ends them; the client script asks for a new one by itself.

Not built yet from the sections below: limits the owner can adjust (the numbers above are fixed), a usage view, a "stop accepting" button separate from unticking, a view of what each key did (rows record who added them, but the grid does not show it), the "link to another row" and "file" column types, selecting a range of cells, restoring a snapshot from the interface (the copies are on disk under `databases/snapshots`), and the signed visitor address (option B).

The owner's interface talks to the node with the same session-signed JSON POSTs as the rest of the admin page, one per action (`POST /data/rows`, `/data/apply` and so on). The table under "The API" was the plan; what keys actually use is the `/data/v1/` API and what pages use is `/data/pub/`, both described above.

## What it is not

- Not a general database server: no SQL from pages or agents, no connections from outside the node.
- Not a hosting platform: one home computer, one owner, modest data (thousands to a few hundred thousand rows per database).
- No visitor accounts. Visitors are anonymous; the owner's policy applies to all of them alike.
- Not on-chain and not in IPFS. Rows live in a file on the node.

## Words used in the interface

| In the interface | Underneath | Example |
|---|---|---|
| Database | One SQLite file | Shop |
| Sheet | A table | Orders |
| Column | A typed column | Amount |
| Row | A record | One order |
| Page | The homepage, or an HTML file on the node | The shop's front page |

## Storage

**SQLite, one file per database**, at `<data>/databases/<id>.sqlite`, private to the node's user like the main database.

- It ships with Python: no new service or dependency in the image.
- A database is one file, so backup, export and moving to another node are file copies.
- The node runs one worker process, so SQLite's one-writer-at-a-time rule costs nothing.

The node's existing settings store is an encrypted JSON file rewritten in full on every change. That suits a few hundred settings and is unusable for rows.

**Real tables and columns, with names the node chooses.** The physical names are internal (`t_3`, `c_12`); the names people see are kept in a metadata table. Renaming is instant and never touches data, and no name typed by a person or sent by an agent is ever placed into SQL. Values are always bound parameters.

**Every row has** an id, a created time, an updated time, and who added it (owner, a named key, or a visitor through a named page).

**Column types in the first version:** text, long text, number, yes/no, date, date and time, one of a list, link to a row in another sheet, and file (a file already on the node).

**Not sealed with the keystore.** The node's secrets are sealed with a key that exists only after the owner logs in. A page has to keep working after a restart, before anyone logs in, so database files are protected by file permissions only. Owners who need more should encrypt the computer's disk.

## The interface

A top-level section, **Data**.

**Databases list:** name, sheets, rows, size, and which pages use each one.

**The sheet, the main screen.** A grid that behaves like a spreadsheet:

- Click a cell and type. Enter moves down, Tab moves right, arrow keys move around.
- A blank row at the bottom adds a row. A "+" at the right adds a column.
- Click a column heading to rename it, choose its type, sort or filter by it.
- Paste a block copied from Excel or Google Sheets.
- Select rows to delete them, with one confirmation.
- A footer shows the row count, and the sum or average of number columns.
- Sheets appear as tabs along the bottom, as in a spreadsheet.

Type checks happen as the owner types: a date column offers a date picker, a number column refuses letters, and a cell that cannot be saved says why in place.

**Import and export:** CSV in; CSV, JSON, or the SQLite file out.

**Sharing, per sheet, in plain words:** "Visitors of [page] can: nothing / see rows / add rows", then tick boxes for the columns they may see or fill in.

**Keys:** create, see when last used, revoke.

The preview mode gets sample databases, so the whole section can be reviewed with no node running.

## Linking a page to a database

This is the part that needs the most care. The goal: the owner picks a database and a page, and the page can use the data, with as little else to do as possible.

### What "secure" can mean here

A page is public and so is its code. It cannot keep a password or a key: anyone can read the page and replay what it does. So the link between a page and a database cannot be a secret inside the page. What can be made strong:

1. **What visitors are allowed to do**, enforced by the node for every request, whoever sends it.
2. **Which pages a visitor's browser may be acting for**, so that another website cannot use a visitor's browser to read or add rows.
3. **How much any one visitor can do**, so the computer and the data are not flooded.

### How it works

**The link is a record on the node, not something inside the page.** The node keeps a table: page → database. A page is identified by what it is: "the homepage", or a file's content address.

**The page needs one fixed line**, the same for every page and every database:

    <script src="/data/client.js"></script>

The node serves that script. When it runs, it asks the node "which database is linked to the page I am on?" and from then on the page can write, for example:

    const orders = await Pintheon.sheet('Orders');
    await orders.add({ name: 'Ada', item: 'Print', quantity: 2 });
    const products = await Pintheon.sheet('Products').rows();

Because the line never changes:

- Linking, unlinking or switching the database never changes the page.
- The page's content address stays the same, so its links, its token and any paid copies stay valid.
- An agent writing a page only has to know this one convention.

### Why not generate the code into the page and re-pin it

That was the first idea considered: the node writes the database-specific code into the HTML and pins the result, giving a new content address. It would work, but:

- **The address changes every time.** Links to the page break, a token created for the file points at the old content, and copies other nodes were paid to keep are of the old file.
- **Every change of link or policy means another re-pin**, and another address.
- **The node would be editing the owner's file.** HTML in the wild is irregular; inserting into it reliably is harder than it looks, and a mistake damages the owner's page.
- **It adds no security.** Code generated into a page is as public as the page.

The served script gives the same convenience with none of these costs.

### Making it seamless

When the owner links a page, the interface checks whether the page already contains the line and says so:

- "This page is ready to use the database", or
- "This page does not load the data script yet. Add this line inside it", with a copy button.

For owners who cannot edit HTML, an **Add it for me** button:

- **Uploaded website (ZIP homepage):** the node adds the line to the site's index file on disk. No content address is involved, so nothing else changes.
- **A file on IPFS:** the node makes a copy with the line added and pins the copy as a new file, leaving the original untouched. The interface says plainly that the copy has a new address. This is the re-pin idea, kept as an explicit, one-time convenience and not as the mechanism.

### What the node checks on every request from a page

1. **The policy.** Is this sheet open to visitors of this page, for this action, for these columns? If not, refuse. This is the real boundary.
2. **That a browser is acting for a linked page.** Browsers attach headers that page code cannot forge, saying whether a request comes from the same site and from which page. The node refuses requests that come from another website. Someone using their own tools instead of a browser can imitate these headers; they then get exactly what the policy allows visitors anyway, and no more.
3. **A short-lived page pass.** The script first obtains a pass from the node, valid for about an hour and only for this page and database, and sends it with each request. The pass is not a secret; it is a handle that lets the node count and limit what one visitor session does (for example, at most 20 additions per pass), slow down how fast passes are handed out, and cut everything off at once when the owner presses "stop accepting".
4. **Limits.** Row and size ceilings per sheet and per database, a size limit per request, and type checks on every value, with unknown columns refused.

Visitors can never change or delete rows, and a sheet that only allows adding can never be read back by visitors.

### One thing the page's author must do

If a page shows text that visitors added (a guestbook, reviews), it must display it as text, not as HTML, or one visitor can plant code that runs for the next. The client script will return plain values and offer a safe way to show them, and the documentation for page authors will say this first.

### Two weaknesses in how pages are served today

Found while writing this; both matter before any sheet is opened to visitors.

- **Every page on a node shares one web origin.** The homepage and every file under `/ipfs/` are, to a browser, the same site. Any HTML file the owner pins can therefore act as any other page on the node, including a linked one. In practice: the owner must treat every HTML file they pin as trusted. Giving each file its own origin is possible in principle (a sub-domain per file) but needs wildcard domains and certificates, which the tunnel does not provide.
- **The gateway will fetch files it does not hold.** The node's gateway is set to fetch content from the other nodes of the private network on request. So another member could publish a page on their node and have it served from this node's address, as part of this node's site. Before the public stage, the gateway should serve only what the node itself holds. That is a setting in the image.

The admin interface is on a different port. To a browser that is a different origin, so a public page's code cannot read the admin page or its answers. It is not a different site, though: cookies would be shared between the two ports. Neither weakness reaches the admin interface today only because it uses no cookies; every admin request is signed with a key held by the admin page. That must stay true.

## Agents

Agents do not get their own path to the node. Metavinci will run an MCP server on the owner's computer, and it calls the node's local admin port with a key the owner created. Through it an agent can create a database, define sheets and columns, add and change rows, link a database to a page, and read the page's readiness. Everything an agent does is attributed to its key and visible to the owner.

Keys are limited: per database, one of read / read and write / change structure, plus optionally "create new databases". They are random secrets shown once and stored only as a hash.

**These keys replace today's app access tokens.** The current tokens are all-or-nothing: any valid one can call every app route. The new keys also carry the file permissions apps use now (upload, create directories, list pinned files), so one kind of credential covers files and data, each key limited to what its app needs. Glasswing moves to the new keys in the same release; with no nodes in use yet, the old tokens are removed, not kept alongside.

## The API

One path prefix, `/data/`.

| Request | For | Purpose |
|---|---|---|
| `GET /data/client.js` | Pages | The client script |
| `POST /data/pass` | Pages | Obtain a page pass; tells the script which database is linked |
| `GET /data/<db>/<sheet>` | All | List rows: filter, sort, page |
| `GET /data/<db>/<sheet>/<id>` | All | One row |
| `POST /data/<db>/<sheet>` | All | Add a row |
| `PATCH`, `DELETE /data/<db>/<sheet>/<id>` | Owner, key | Change or delete a row |
| `GET /data/<db>` | Owner, key | Describe sheets, columns and types |
| `POST /data`, `.../sheets`, `.../columns`, `.../links` | Owner, key | Create and change structure and links |

Filters are a fixed vocabulary (equals, not equals, greater, less, contains, is empty, in list) on named columns, joined with "and". Results are always paged.

## The visitor's address

Limits per visitor need the visitor's real address, and the node cannot trust the one it gets today. (Traced by the Metavinci side.)

- The tunnel server records the visitor's address, and it does reach the node.
- The node's own web server then replaces it with a constant local address, so every visitor looks identical to the app.
- The forwarded copy cannot simply be believed: the public port is open to the home network, and local clients arrive from the same address as the tunnel.

| Option | What changes | Cost |
|---|---|---|
| A. Local-only public port | Publish the public port on this machine only, then believe the forwarded address | Other devices at home lose direct access to the gateway; any local program is still trusted |
| B. Signed address | The tunnel client signs the visitor address with a secret shared with the node | A little code in Metavinci and in the node; home network access is kept |

Option A was chosen and is in place on the Metavinci side (as reported from that session): both ports are published on this machine only, and on the public port the node's web server now passes on the visitor address the tunnel reports. What follows from A: other devices on the home network cannot reach the gateway directly, any program on the same machine can claim any address, and the tunnel server is trusted to report addresses truthfully. Option B is not built and remains available if those turn out to matter.

## Backups

A home computer fails more often than a server. The node takes its own snapshots on a schedule (SQLite can copy a live database safely), keeps the last few in the data directory, and offers download. Sending encrypted snapshots to other nodes over IPFS is a later option.

## Stages

| Stage | Contents | New exposure | Needs work outside this repo |
|---|---|---|---|
| 1. Sheets | Storage, structure, the owner's API, the Data section with the grid, import, export, snapshots | None: admin interface only | One allow-list entry on the admin port |
| 2. Keys and agents | Limited keys replacing app access tokens, describe and structure by key, linking a page (record and readiness check only) | Local only | Metavinci's MCP server; Glasswing moved to the new keys |
| 3. Pages | Client script, page passes, visitor policy, limits, "Add it for me", usage view | The internet | Allow-list entry on the public port; gateway serving only local files; signed visitor address |

Stages 1 and 2 ship first. Stage 3 waits for the three items in its last column.

Rough size: stage 1 is the largest, mostly the grid; stage 2 is small here and medium in Metavinci; stage 3 is medium in code and needs the most testing.

## Alternative considered: bundle an existing product

PocketBase is one binary with SQLite, an admin screen, visitor accounts, access rules and live updates. It was set aside because its admin screen is separate from the node's interface, it brings a second login system beside the keystore, the image gains a binary to build and patch per architecture, and most of what it adds (visitor accounts) is out of scope here.

## Decisions so far

| Question | Decision |
|---|---|
| Visitor accounts | None. The data is the owner's and the owner sets the policy; visitors are anonymous. |
| Agents | Through Metavinci's MCP server, on the host machine only. |
| Order of work | Stages 1 and 2 first; public access after. |
| Interface | Spreadsheet-like, in spreadsheet words. |
| Visitor's address | Option A: public port local-only, forwarded address believed. Built on the Metavinci side. |
| Linking a page | A link recorded on the node plus one fixed script line in the page. Re-pinning only as the optional "Add it for me". |
| Keys | The new limited keys replace today's app access tokens. Glasswing and Metavinci's MCP server both use them. |

## Still open

1. **Limits.** Proposed defaults: 100 MB per database, 64 KB per row, 100 000 rows per sheet, 20 additions per page pass, all adjustable by the owner.
2. **Several pages, one database.** Proposed: allowed, each page with its own policy. Several databases for one page: not in the first version.
3. **Paid plans.** With Polar gating launch only, every node gets the same limits. Confirm.

## Not yet checked

- How a sheet with a hundred thousand rows behaves. Paging is done by the node, 200 rows at a time, but search and sort on a sheet that size have not been timed.
- Whether one worker process handles a slow export without stalling the interface.
- Whether turning off gateway fetching affects anything the network relies on, such as serving files the node was paid to pin (those it holds, so it should not).
