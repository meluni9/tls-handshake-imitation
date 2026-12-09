// Атакувальник, що намагається приєднатися до мережі.
//   fake-ca      власний «RGR Root CA» з такою самою назвою, сертифікат на ім'я легітимного вузла
//   stolen-cert  справжній сертифікат вузла (вони публічні), але без його приватного ключа
//   register     просить у CA сертифікат на чуже або невідоме ім'я
const net = require('net');
const fs = require('fs');
const os = require('os');
const path = require('path');
const P = require('../protocol');
const pki = require('./pki');
const { Link } = require('./link');
const { Handshake } = require('./handshake');

const argv = process.argv.slice(2);
const arg = (n, d) => (argv.includes(n) ? argv[argv.indexOf(n) + 1] : d);
const topo = JSON.parse(fs.readFileSync(arg('--topology', path.join(__dirname, '../../mesh.json')), 'utf8'));
pki.setCaUrl(topo.ca);
const MODE = argv[0];
const AS = arg('--as', 'B');
const TARGET = arg('--target', 'A');
const log = P.makeLogger('ROGUE', `${P.C.b}${P.C.r}`);

function fakeCa(cn) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rogue-'));
    const f = (n) => path.join(dir, n);
    pki.openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', f('ca.key'), '-out', f('ca.crt'), '-days', '30',
        '-subj', '/O=RGR mesh/CN=RGR Root CA', '-addext', 'basicConstraints=critical,CA:TRUE']);
    const keys = P.generateServerKeys();
    fs.writeFileSync(f('node.csr'), pki.makeCsr(keys.privateKey, cn));
    fs.writeFileSync(f('ext'), 'basicConstraints=critical,CA:FALSE');
    pki.openssl(['x509', '-req', '-in', f('node.csr'), '-CA', f('ca.crt'), '-CAkey', f('ca.key'), '-set_serial', '0x1234', '-days', '7', '-extfile', f('ext'), '-out', f('node.crt')]);
    const res = { key: keys.privateKey, cert: fs.readFileSync(f('node.crt'), 'utf8'), root: fs.readFileSync(f('ca.crt'), 'utf8') };
    fs.rmSync(dir, { recursive: true, force: true });
    return res;
}

function connect(identity) {
    return new Promise((resolve) => {
        const socket = net.connect(topo.nodes[TARGET], '127.0.0.1', () => {
            log(`підключаюсь до ${TARGET} як «${AS}»`);
            const link = new Link(socket, { mtu: topo.mtu, bps: topo.bps });
            const hs = new Handshake({
                role: 'client', me: { id: AS, ...identity, certs: new Map() }, expectedPeer: TARGET, log, kind: 'атака',
                send: (m) => link.send(m),
                onDone: () => { log.err('УВАГА: рукостискання пройшло'); socket.destroy(); },
                onFail: () => socket.destroy(),
            });
            link.on('message', (m) => hs.handle(m));
            hs.start();
        });
        socket.on('error', () => {});
        socket.on('close', () => { log(`${TARGET} закрив з'єднання`); resolve(); });
    });
}

async function main() {
    if (MODE === 'fake-ca') {
        log(`створюю власний CA з назвою «RGR Root CA» і видаю собі сертифікат CN=${AS}`);
        const id = fakeCa(AS);
        id.root = await pki.fetchRoot();            // справжній root потрібен, щоб перевірити сертифікат цілі
        await connect(id);
    } else if (MODE === 'stolen-cert') {
        log(`беру з CA публічний сертифікат ${AS}; його приватного ключа в мене немає, ключ свій`);
        const keys = P.generateServerKeys();
        await connect({ key: keys.privateKey, cert: await pki.fetchCert(AS), root: await pki.fetchRoot() });
    } else if (MODE === 'register') {
        const keys = P.generateServerKeys();
        log(`прошу CA видати сертифікат CN=${AS}`);
        try { await pki.requestCert(pki.makeCsr(keys.privateKey, AS)); log.err('CA видав сертифікат!'); } catch (e) { log(`CA відмовив: ${e.message}`); }
    } else {
        log.err('режим: fake-ca | stolen-cert | register');
    }
}

main();
