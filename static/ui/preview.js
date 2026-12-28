// Sample data and pretend answers for /preview (python pintheon.py --preview).
// Loaded only there. It lets every screen be opened and clicked through with
// no keystore, node, IPFS daemon or network.

import { ApiError } from './api.js';
import { answer as dataAnswer } from './preview-data.js';

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const id = (prefix) => prefix + Math.random().toString(36).slice(2, 12).toUpperCase();

const file = (Name, Type, Size, extra = {}) => ({
    Name, Type, Size, CID: id('Qm'), Hash: '', Encrypted: false, ContractID: '', MintPending: false, Balance: 0,
    Directory: '/', ReceiverPub: null, Pinned: false, PinSlotId: null, PinQty: 0, PinsRemaining: 0, PinOfferPrice: 0, ...extra,
});

const state = {
    name: 'Sample node',
    descriptor: 'A node that exists only in this page',
    address: 'GSAMPLEADDRESSSAMPLEADDRESSSAMPLEADDRESSSAMPLEADDRESS234',
    host: 'node.example.org',
    gateway: 'node.example.org',
    logo: null,
    peer_id: '12D3KooWSamplePeerIdSamplePeerIdSamplePeerIdSample',
    version: 'preview',
    repo: { RepoSize: '412.50', StorageMax: '9000.00', usedPercentage: 4.6 },
    customization: { current_theme: ['default', 'dark', 'light'].indexOf(document.documentElement.dataset.theme), themes: ['default', 'dark', 'light'], homepage_type: 0, homepage_types: ['none', 'ipfs-hash', 'upload'], homepage_hash: 'none' },
    token_info: [
        { Name: 'xlm', TokenId: 'XLM', Balance: 42.5 },
        { Name: 'opus', TokenId: 'OPUS', Balance: 3 },
    ],
    access_tokens: [{ name: 'Glasswing', pub: id('G'), timestamped: false }],
    directory_list: [{ name: 'photos', path: '/photos', ipns_hash: null, cid: id('Qm'), file_count: 1 }],
    file_list: [
        file('welcome.html', 'text/html', 2048),
        file('harbour.jpg', 'image/jpeg', 3482112, { Directory: '/photos', Pinned: true, PinSlotId: 0, PinQty: 5, PinsRemaining: 2, PinOfferPrice: 1000000 }),
        file('album.zip.7z', 'application/x-7z-compressed', 88211456, { Encrypted: true, ReceiverPub: id('G') }),
        file('score.pdf', 'application/pdf', 734003, { ContractID: id('C'), Balance: 100 }),
    ],
};
let site = { exists: false };

const dash = (extra = {}) => JSON.parse(JSON.stringify({ ...state, ...extra }));
const find = (cid) => {
    const found = state.file_list.find((f) => f.CID === cid);
    if (!found) throw new ApiError('File not found', 400, null);
    return found;
};
const confirmed = () => dash({ success: true, transaction_data: { successful: true, hash: id('tx'), transaction_url: 'https://stellar.expert/explorer/testnet' } });
const show = (view) => window.history.replaceState(null, '', '/preview?view=' + view);

const ANSWERS = {
    '/dashboard_data': () => dash(),
    '/api/heartbeat': () => dash(),
    '/authorize': () => { show('dashboard'); return dash(); },
    '/deauthorize': () => { show('login'); return {}; },
    '/new_node': () => ({ node_id: id('node-'), node_pub: 'sample' }),
    '/establish': () => ({}),
    '/end_session': () => { show('login'); return {}; },
    '/reset_init': () => { show('setup'); return {}; },

    '/upload': (f) => {
        const encrypted = f.encrypted === 'true';
        state.file_list.push(file(f.file.name + (encrypted ? '.7z' : ''), encrypted ? 'application/x-7z-compressed' : f.file.type, f.file.size,
            { Encrypted: encrypted, ReceiverPub: f.receiver_pub || null, Directory: f.directory || '/' }));
        return dash().file_list;
    },
    '/remove_file': (f) => { state.file_list = state.file_list.filter((x) => x.CID !== f.cid); return dash().file_list; },
    '/create_directory': (f) => {
        if (state.directory_list.some((d) => d.name === f.name)) throw new ApiError('Failed to create directory', 400, null);
        state.directory_list.push({ name: f.name, path: '/' + f.name, ipns_hash: null, cid: id('Qm'), file_count: 0 });
        return { success: true, directories: dash().directory_list };
    },

    '/add_access_token': (f) => {
        state.access_tokens.push({ name: f.name, pub: f.stellar_25519_pub, timestamped: f.timestamped === 'true' });
        return { access_token: 'preview-token-' + id('') + id('') };
    },
    '/remove_access_token': (f) => { state.access_tokens = state.access_tokens.filter((a) => a.pub !== f.stellar_25519_pub); return dash(); },

    '/send_token': (f) => {
        const token = state.token_info.find((t) => t.TokenId === f.token_id);
        if (Number(f.amount) > token.Balance) throw new ApiError('Transaction simulation failed: balance is not sufficient to spend', 400, dash());
        token.Balance -= Number(f.amount);
        return confirmed();
    },
    '/tokenize_file': (f) => { Object.assign(find(f.cid), { ContractID: id('C'), Balance: Number(f.allocation), MintPending: false }); return confirmed(); },
    '/send_file_token': (f) => { find(f.cid).Balance -= Number(f.amount); return confirmed(); },
    '/publish_file': () => confirmed(),
    '/pin_service_info': () => ({ success: true, pin_fee: 1000000, min_offer_price: 1000000, min_pin_qty: 3, max_cycles: 60, has_available_slots: true, current_epoch: 12 }),
    '/create_pin': (f) => {
        Object.assign(find(f.cid), { Pinned: true, PinSlotId: 1, PinQty: Number(f.pin_qty), PinsRemaining: Number(f.pin_qty), PinOfferPrice: Number(f.offer_price) });
        return confirmed();
    },
    '/cancel_pin': (f) => { Object.assign(find(f.cid), { Pinned: false, PinSlotId: null, PinQty: 0, PinsRemaining: 0 }); return confirmed(); },

    '/update_gateway': (f) => { state.host = f.gateway; state.gateway = f.gateway; return confirmed(); },
    '/update_logo': (f) => { state.logo = URL.createObjectURL(f.file); return dash(); },
    '/update_theme': (f) => { state.customization.current_theme = f.theme; return dash(); },
    '/update_homepage_type': (f) => { state.customization.homepage_type = f.homepage_type; return dash({ success: true }); },
    '/hash_is_html': (f) => {
        if (find(f.hash).Type !== 'text/html') throw new ApiError('File not found, or not valid.', 400, null);
        return { success: true };
    },
    '/update_homepage_hash': (f) => { state.customization.homepage_hash = f.hash; return dash({ success: true }); },
    '/homepage_status': () => site,
    '/upload_homepage': () => { site = { exists: true, index_file: 'index.html', files: ['index.html'] }; return { success: true }; },
    '/remove_homepage': () => { site = { exists: false }; return { success: true }; },
    '/update_stellar_toml': () => ({ success: true }),
};

const SLOW = ['/send_token', '/tokenize_file', '/send_file_token', '/publish_file', '/create_pin', '/cancel_pin', '/update_gateway', '/establish', '/new_node'];

export const request = async (url, fields) => {
    await wait(SLOW.includes(url) ? 1500 : 250);
    if (url.startsWith('/data/')) return dataAnswer(url.slice(6), fields);
    const answer = ANSWERS[url];
    if (!answer) throw new ApiError('The preview has no answer for ' + url, 400, null);
    return answer(fields);
};
