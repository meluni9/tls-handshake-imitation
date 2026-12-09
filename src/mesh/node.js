// Вузол розподіленої мережі (розширений варіант РГР).
//
// - отримує сертифікат X.509 від CA за власним CSR;
// - з'єднується лише з сусідами з mesh.json (мережа не повнозв'язна); кожна ланка — рукостискання з сертифікатами
//   обох сторін і захищений канал AES-256-GCM;
// - ланки працюють як «повільне радіо»: кадри ≤ MTU байт, швидкість bps (див. link.js);
// - маршрутизація link-state: вузли розсилають списки сусідів, кожен рахує найкоротші шляхи (BFS);
// - рукостискання end-to-end між будь-якою парою вузлів через проміжні вузли, які бачать лише шифротекст;
// - бродкаст по дереву найкоротших шляхів від джерела: кожен вузол отримує повідомлення рівно раз,
//   повідомлення підписане ключем джерела.
//
// Команди (через stdin або від network.js):
//   send <вузол> <текст> · file <вузол> <шлях> · bcast <текст> · hs <вузол> · routes · links · stats
const net = require('net');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const readline = require('readline');
const P = require('../protocol');
const pki = require('./pki');
const { Link } = require('./link');
const { Handshake } = require('./handshake');

const { C, short } = P;
const argv = process.argv.slice(2);
const arg = (n, d) => (argv.includes(n) ? argv[argv.indexOf(n) + 1] : d);
const ID = arg('--id');
const topo = JSON.parse(fs.readFileSync(arg('--topology', path.join(__dirname, '../../mesh.json')), 'utf8'));
if (!topo.nodes[ID]) { console.error(`невідомий вузол ${ID}`); process.exit(1); }
const MTU = Number(arg('--mtu', topo.mtu));
const BPS = Number(arg('--bps', topo.bps));
const VERBOSE = argv.includes('--verbose');
const TTL = 16;
pki.setCaUrl(topo.ca);

const COLORS = { A: '\x1b[33m', B: '\x1b[35m', C: '\x1b[36m', D: '\x1b[32m', E: '\x1b[94m', F: '\x1b[91m', G: '\x1b[93m' };
const log = P.makeLogger(ID, `${C.b}${COLORS[ID] || ''}`);
const NEIGHBORS = topo.links.filter((l) => l.includes(ID)).map((l) => (l[0] === ID ? l[1] : l[0])).sort();
const notify = (msg) => process.send?.(msg);

const me = { id: ID, key: null, cert: null, root: null, certs: new Map() };
const links = new Map();      // сусід → { link, channel }
const lsdb = new Map();       // вузол → { origin, seq, neighbors }
const sessions = new Map();   // вузол → { hs, channel, pending, sent }
const seen = new Set();       // ідентифікатори бродкастів, що вже пройшли через вузол
let lsaSeq = 0;
let bcastSeq = 0;

// ---------- ланки з сусідами ----------

function dial(peer) {
    const socket = net.connect(topo.nodes[peer], '127.0.0.1');
    socket.once('error', (e) => {
        if (e.code === 'ECONNREFUSED') setTimeout(() => dial(peer), 300);
        else log.err(`з'єднання з ${peer}: ${e.message}`);
    });
    socket.once('connect', () => setupLink(socket, 'client', peer));
}

function setupLink(socket, role, peer) {
    socket.removeAllListeners('error');
    socket.on('error', () => {});
    const link = new Link(socket, { mtu: MTU, bps: BPS });
    let up = null;
    const hs = new Handshake({
        role, me, log, kind: 'ланка', quiet: !VERBOSE,
        expectedPeer: role === 'client' ? peer : NEIGHBORS,   // приймаємо лише сусідів із топології
        send: (m) => link.send(m),
        onDone: ({ channel, peer: p }) => {
            const old = links.get(p);
            if (old) old.link.destroy();
            up = p;
            links.set(p, { link, channel });
            linkUp(p);
        },
        onFail: () => setTimeout(() => socket.destroy(), 300),
        after: (m) => onLinkRecord(up, m),
    });
    link.on('message', (m) => (up ? onLinkRecord(up, m) : hs.handle(m)));
    link.on('violation', (why) => log.err(`ланка ${up || '?'}: ${why}`));
    socket.on('close', () => { if (up && links.get(up)?.link === link) linkDown(up); });
    if (role === 'client') hs.start();
}

function sendTo(peer, packet) {
    const l = links.get(peer);
    if (!l) return 0;
    return l.link.send(l.channel.encrypt('pkt', JSON.stringify(packet)));
}

function onLinkRecord(from, record) {
    const l = links.get(from);
    if (!l) return;
    let packet;
    try {
        packet = JSON.parse(l.channel.decrypt(record));
    } catch (e) {
        log.err(`ланка ${from}: ${e.message} — розриваю`);
        l.link.destroy();
        return;
    }
    if (packet.k === 'lsa') onLsa(packet, from);
    else if (packet.k === 'uni') onUnicast(packet, from);
    else if (packet.k === 'bcast') onBroadcast(packet, from);
}

function linkUp(peer) {
    originateLsa();
    for (const lsa of lsdb.values()) if (lsa.origin !== ID) sendTo(peer, { k: 'lsa', ...lsa });
}

function linkDown(peer) {
    links.delete(peer);
    log(`${C.r}ланку з ${peer} втрачено${C.n}`);
    originateLsa();
}

// ---------- маршрутизація link-state ----------

function originateLsa() {
    const lsa = { origin: ID, seq: ++lsaSeq, neighbors: [...links.keys()].sort() };
    lsdb.set(ID, lsa);
    for (const p of links.keys()) sendTo(p, { k: 'lsa', ...lsa });
    routesChanged();
}

function onLsa({ k, ...lsa }, from) {
    if (lsa.origin === ID) {                     // наш старий LSA повернувся після перезапуску — перебиваємо номером
        if (lsa.seq >= lsaSeq) { lsaSeq = lsa.seq; originateLsa(); }
        return;
    }
    const cur = lsdb.get(lsa.origin);
    if (cur && cur.seq >= lsa.seq) return;
    lsdb.set(lsa.origin, lsa);
    for (const p of links.keys()) if (p !== from) sendTo(p, { k: 'lsa', ...lsa });
    routesChanged();
}

// Ребро враховується, лише якщо обидва кінці підтвердили його у своїх LSA
function graph() {
    const g = new Map();
    for (const [o, lsa] of lsdb) {
        g.set(o, lsa.neighbors.filter((n) => lsdb.get(n)?.neighbors.includes(o)).sort());
    }
    return g;
}

// BFS: батько кожного вузла в дереві найкоротших шляхів від root (сусіди за алфавітом — у всіх вузлів однакове дерево)
function bfsTree(root) {
    const g = graph();
    const parent = new Map([[root, null]]);
    const queue = [root];
    while (queue.length) {
        const u = queue.shift();
        for (const v of g.get(u) || []) if (!parent.has(v)) { parent.set(v, u); queue.push(v); }
    }
    return parent;
}

function routeTable() {
    const parent = bfsTree(ID);
    const table = new Map();
    for (const v of [...parent.keys()].sort()) {
        if (v === ID) continue;
        const pathTo = [v];
        while (parent.get(pathTo[0]) !== ID) pathTo.unshift(parent.get(pathTo[0]));
        table.set(v, { next: pathTo[0], hops: pathTo.length, path: [ID, ...pathTo] });
    }
    return table;
}

const childrenIn = (parent, node) => [...parent].filter(([, p]) => p === node).map(([v]) => v).sort();

let routesTimer = null;
let lastRoutes = '';
function routesChanged() {
    clearTimeout(routesTimer);
    routesTimer = setTimeout(() => {
        const table = routeTable();
        const text = [...table].map(([d, r]) => `${d}:${r.path.slice(1).join('→')}`).join('  ');
        if (text === lastRoutes) return;
        lastRoutes = text;
        if (VERBOSE) log(`маршрути: ${text}`);
        notify({ ev: 'routes', count: table.size });
    }, 800);
}

function printRoutes() {
    const table = routeTable();
    log(`таблиця маршрутів (${table.size} вузлів, сусіди: ${[...links.keys()].sort().join(', ')}):`);
    for (const [dst, r] of table) log(`   до ${dst}: наступний стрибок ${r.next}, ${r.hops} стр., шлях ${r.path.join('→')}`);
}

// ---------- end-to-end: рукостискання і дані між будь-якою парою ----------

function routePacket(packet) {
    const r = routeTable().get(packet.dst);
    if (!r) { log.err(`немає маршруту до ${packet.dst}`); return null; }
    return { route: r, frames: sendTo(r.next, packet) };
}

const describe = (body) => (body.t
    ? `${body.t} (рукостискання, без секретів)`
    : `запис #${body.seq} «${body.type}», ${Buffer.from(body.data, 'base64').length} Б шифротексту — прочитати не можу`);

function onUnicast(packet, from) {
    if (packet.dst === ID) { onE2e(packet.src, packet.body); return; }
    if (--packet.ttl <= 0) { log.err(`пакет ${packet.src}→${packet.dst}: TTL вичерпано`); return; }
    const res = routePacket(packet);
    if (res) log(`${C.d}↪ ${packet.src}→${packet.dst}: ${from}→${ID}→${res.route.next} · ${describe(packet.body)} · ${res.frames} кадр.${C.n}`);
}

function newSession(peer, role) {
    const s = { pending: [], channel: null, sent: new Map(), startedAt: Date.now() };
    s.hs = new Handshake({
        role, me, log, kind: 'e2e', expectedPeer: peer,       // ім'я в сертифікаті має збігатися з адресою відправника
        send: (body) => routePacket({ k: 'uni', src: ID, dst: peer, ttl: TTL, body }),
        onDone: ({ channel }) => {
            s.channel = channel;
            for (const [kind, obj] of s.pending) e2eDeliver(peer, s, kind, obj);
            s.pending = [];
        },
        onFail: () => { s.failed = true; },
        after: (m) => e2eRecord(peer, s, m),
    });
    sessions.set(peer, s);
    return s;
}

function startSession(peer) {
    const r = routeTable().get(peer);
    if (!r) { log.err(`немає маршруту до ${peer}`); return null; }
    log(`${C.b}e2e-рукостискання з ${peer} через мережу: шлях ${r.path.join('→')} (${r.hops} стр.)${C.n}`);
    const s = newSession(peer, 'client');
    s.hs.start();
    return s;
}

function e2eSend(peer, kind, obj) {
    if (peer === ID) { log.err('це цей самий вузол'); return; }
    let s = sessions.get(peer);
    if (!s || s.failed) s = startSession(peer);
    if (!s || s.failed) return;
    if (s.channel) e2eDeliver(peer, s, kind, obj);
    else s.pending.push([kind, obj]);
}

function e2eDeliver(peer, s, kind, obj) {
    const record = s.channel.encrypt(kind, JSON.stringify(obj));
    const res = routePacket({ k: 'uni', src: ID, dst: peer, ttl: TTL, body: record });
    if (!res) return;
    const how = `шлях ${res.route.path.join('→')} · ${res.frames} кадр. по ≤${MTU} Б`;
    if (kind === 'chat') log(`💬 → ${peer} #${record.seq}: "${obj.text}" · ${how}`);
    if (kind === 'file') {
        s.sent.set(obj.name, { sha: obj.sha256, at: Date.now() });
        log(`📄 → ${peer}: ${obj.name}, ${obj.size} байт, sha256 ${obj.sha256.slice(0, 16)}… · ${how}`);
    }
}

function onE2e(src, body) {
    let s = sessions.get(src);
    if (body.t === 'client_hello') s = newSession(src, 'server');
    if (!s) { log.err(`запис від ${src} без сесії — відкинуто`); return; }
    if (s.channel) e2eRecord(src, s, body);
    else s.hs.handle(body);
}

function e2eRecord(src, s, record) {
    let obj;
    try { obj = JSON.parse(s.channel.decrypt(record)); } catch (e) { log.err(`e2e від ${src}: ${e.message}`); return; }
    if (record.type === 'chat') {
        log(`${C.g}💬 від ${src} #${record.seq}, розшифровано: "${obj.text}"${C.n}`);
    } else if (record.type === 'file') {
        const data = Buffer.from(obj.data, 'base64');
        const sha = crypto.createHash('sha256').update(data).digest('hex');
        const dir = path.join(__dirname, '../../files/received', ID);
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, obj.name), data);
        const ok = sha === obj.sha256;
        log(`${ok ? C.g : C.r}📄 від ${src}: ${obj.name}, ${data.length} байт, sha256 ${sha.slice(0, 16)}… ${ok ? '✔ збігається' : '✘ НЕ збігається'} → files/received/${ID}/${obj.name}${C.n}`);
        e2eSend(src, 'ack', { name: obj.name, sha256: sha });
    } else if (record.type === 'ack') {
        const sent = s.sent.get(obj.name);
        const ok = sent && sent.sha === obj.sha256;
        log(`${ok ? C.g : C.r}↩ ${src} підтвердив ${obj.name}: sha256 ${ok ? 'збігається ✔' : 'не збігається ✘'}, доставка ${sent ? ((Date.now() - sent.at) / 1000).toFixed(1) : '?'} с${C.n}`);
    }
}

// ---------- бродкаст ----------

const bcastPayload = (p) => Buffer.from(JSON.stringify({ src: p.src, bid: p.bid, text: p.text }));

function broadcast(text) {
    const bid = `${ID}#${++bcastSeq}`;
    const packet = { k: 'bcast', src: ID, bid, text };
    packet.sig = crypto.sign('sha256', bcastPayload(packet), me.key).toString('base64');
    seen.add(bid);
    const tree = bfsTree(ID);
    const edges = [...tree.keys()].map((v) => [v, childrenIn(tree, v)]).filter(([, c]) => c.length);
    const g = graph();
    const edgeCount = [...g.values()].reduce((n, l) => n + l.length, 0) / 2;
    log(`${C.b}📢 бродкаст ${bid}: "${text}" підписано ключем ${ID}${C.n}`);
    log(`   дерево найкоротших шляхів від ${ID}: ${edges.map(([v, c]) => `${v}→${c.join(',')}`).join('  ')}`);
    log(`   передач: ${tree.size - 1} (кожен вузол отримує рівно раз); наївне затоплення дало б ${2 * edgeCount - (tree.size - 1)}`);
    for (const c of childrenIn(tree, ID)) sendTo(c, packet);
}

async function certOf(node) {
    if (!me.certs.has(node)) me.certs.set(node, await pki.fetchCert(node));
    return me.certs.get(node);
}

async function onBroadcast(packet, from) {
    if (seen.has(packet.bid)) { log(`${C.d}дублікат ${packet.bid} від ${from} — відкинуто${C.n}`); return; }
    seen.add(packet.bid);
    // перевіряємо підпис джерела ще до пересилання, щоб підроблене повідомлення не поширилось мережею
    let ok = false;
    try {
        const check = pki.checkCert(await certOf(packet.src), me.root, packet.src);
        ok = check.ok && crypto.verify('sha256', bcastPayload(packet), check.publicKey, Buffer.from(packet.sig, 'base64'));
    } catch { ok = false; }
    if (!ok) { log.err(`бродкаст ${packet.bid}: підпис ${packet.src} не збігся — відкинуто, далі не пересилаю`); return; }
    const kids = childrenIn(bfsTree(packet.src), ID);
    for (const c of kids) sendTo(c, packet);
    log(`${C.g}📢 ${packet.bid} через ${from}, підпис ${packet.src} ✔: "${packet.text}"${C.n}${kids.length ? ` → далі ${kids.join(', ')}` : `${C.d} — листок дерева${C.n}`}`);
}

// ---------- команди ----------

function command(line) {
    const [cmd, a, ...rest] = String(line).trim().split(/\s+/);
    const text = [a, ...rest].join(' ');
    switch (cmd) {
        case 'send': e2eSend(a, 'chat', { text: rest.join(' ') }); break;
        case 'file': {
            const file = path.resolve(rest.join(' '));
            const data = fs.readFileSync(file);
            e2eSend(a, 'file', {
                name: path.basename(file), size: data.length,
                sha256: crypto.createHash('sha256').update(data).digest('hex'), data: data.toString('base64'),
            });
            break;
        }
        case 'bcast': broadcast(text); break;
        case 'hs': sessions.delete(a); startSession(a); break;
        case 'routes': printRoutes(); break;
        case 'links': log(`сусіди за топологією: ${NEIGHBORS.join(', ')}; захищені ланки: ${[...links.keys()].sort().join(', ')}`); break;
        case 'stats': {
            const all = [...links.entries()].map(([p, l]) => `${p}: ${l.link.stats.msgs} пов. → ${l.link.stats.frames} кадр., ${l.link.stats.bytes} Б`);
            log(`надіслано по ланках (MTU ${MTU} Б, ${BPS} біт/с): ${all.join(' · ')}`);
            break;
        }
        case '': break;
        default: log.err(`невідома команда: ${line}`);
    }
}

// ---------- запуск ----------

async function main() {
    const keys = P.generateServerKeys();
    me.key = keys.privateKey;
    me.root = await pki.fetchRoot();
    me.cert = await pki.requestCert(pki.makeCsr(keys.privateKey, ID));
    const x = new crypto.X509Certificate(me.cert);
    log(`отримав сертифікат CN=${ID} від CA (серійний ${x.serialNumber.slice(0, 8)}…, до ${new Date(x.validTo).toLocaleDateString('uk-UA')}); сусіди: ${NEIGHBORS.join(', ')}`);

    const server = net.createServer((socket) => setupLink(socket, 'server', null));
    server.listen(topo.nodes[ID], '127.0.0.1', () => {
        lsdb.set(ID, { origin: ID, seq: 0, neighbors: [] });
        for (const n of NEIGHBORS) if (n > ID) dial(n);   // ланку відкриває вузол з меншою назвою
        notify({ ev: 'ready' });
    });

    process.on('message', command);
    if (!process.send) readline.createInterface({ input: process.stdin }).on('line', command);
}

main().catch((e) => { log.err(e.message); process.exit(1); });
