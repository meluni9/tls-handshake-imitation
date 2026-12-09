// Центр сертифікації (CA): root-сертифікат, видача сертифікатів вузлам, онлайн-перевірка і відкликання.
//   GET  /root          root-сертифікат (якір довіри)
//   GET  /cert/:cn      чинний сертифікат вузла (сертифікати публічні)
//   POST /sign {csr}    видати сертифікат за запитом на підпис
//   POST /verify {cert} перевірити сертифікат: підпис CA, строк, чи не відкликано
//   POST /revoke {cn}   відкликати сертифікат вузла
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const P = require('../protocol');
const pki = require('./pki');

const argv = process.argv.slice(2);
const arg = (n, d) => (argv.includes(n) ? argv[argv.indexOf(n) + 1] : d);
const topo = JSON.parse(fs.readFileSync(arg('--topology', path.join(__dirname, '../../mesh.json')), 'utf8'));
const PORT = Number(new URL(topo.ca).port);
const DIR = path.join(__dirname, '../../out/ca');
const ALLOWED = new Set(Object.keys(topo.nodes));   // реєстр мережі: кому CA може видати сертифікат

const log = P.makeLogger('CA', `${P.C.b}\x1b[37m`);

fs.rmSync(DIR, { recursive: true, force: true });
fs.mkdirSync(DIR, { recursive: true });
const ROOT_CRT = path.join(DIR, 'root.crt');
const ROOT_KEY = path.join(DIR, 'root.key');
pki.openssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', ROOT_KEY, '-out', ROOT_CRT, '-days', '30',
    '-subj', '/O=RGR mesh/CN=RGR Root CA',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign']);
const rootPem = fs.readFileSync(ROOT_CRT, 'utf8');
const root = new crypto.X509Certificate(rootPem);
log(`root-сертифікат «RGR Root CA» створено, відбиток SHA-256 ${root.fingerprint256.slice(0, 23)}…, дійсний до ${new Date(root.validTo).toLocaleDateString('uk-UA')}`);

const issued = new Map();   // серійний номер → { cn, cert, revoked }
const active = new Map();   // cn → серійний номер чинного сертифіката

class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }

function sign(csr) {
    const id = crypto.randomBytes(4).toString('hex');
    const csrFile = path.join(DIR, `${id}.csr`);
    fs.writeFileSync(csrFile, csr);
    let subject;
    try {
        subject = execFileSync('openssl', ['req', '-in', csrFile, '-noout', '-verify', '-subject'], { stdio: ['ignore', 'pipe', 'pipe'] }).toString();
    } catch {
        throw new HttpError(400, 'CSR пошкоджений: його підпис не збігається з ключем');
    }
    const cn = (/CN\s*=\s*([^,\n/]+)/.exec(subject) || [])[1]?.trim();
    if (!ALLOWED.has(cn)) {
        log.err(`відмова: вузла «${cn}» немає в реєстрі мережі`);
        throw new HttpError(403, `вузла «${cn}» немає в реєстрі мережі`);
    }
    const prev = active.get(cn);
    if (prev && !issued.get(prev).revoked) {
        log.err(`відмова: для ${cn} вже виданий чинний сертифікат (серійний ${prev.slice(0, 8)}…)`);
        throw new HttpError(409, `для ${cn} вже виданий чинний сертифікат`);
    }
    const extFile = path.join(DIR, `${id}.ext`);
    fs.writeFileSync(extFile, [
        'basicConstraints=critical,CA:FALSE',
        'keyUsage=critical,digitalSignature,keyEncipherment',
        `subjectAltName=DNS:${cn.toLowerCase()}.rgr.local`,
    ].join('\n'));
    const crtFile = path.join(DIR, `${cn}.crt`);
    pki.openssl(['x509', '-req', '-in', csrFile, '-CA', ROOT_CRT, '-CAkey', ROOT_KEY, '-set_serial', `0x${crypto.randomBytes(8).toString('hex')}`,
        '-days', '7', '-sha256', '-extfile', extFile, '-out', crtFile]);
    const cert = fs.readFileSync(crtFile, 'utf8');
    const serial = new crypto.X509Certificate(cert).serialNumber;
    issued.set(serial, { cn, cert, revoked: false });
    active.set(cn, serial);
    log(`видано сертифікат CN=${cn}, серійний ${serial.slice(0, 8)}…, строк 7 днів`);
    return { cert };
}

function verify(cert) {
    const r = pki.checkCert(cert, rootPem);
    let result;
    if (!r.ok) result = { valid: false, reason: r.reason };
    else if (!issued.has(r.serial)) result = { valid: false, reason: 'CA такого сертифіката не видавав' };
    else if (issued.get(r.serial).revoked) result = { valid: false, reason: `сертифікат ${r.cn} відкликано` };
    else result = { valid: true, cn: r.cn };
    if (!result.valid) log.err(`онлайн-перевірка ${r.cn || '?'}: ${result.reason}`);
    return result;
}

function revoke(cn) {
    const serial = active.get(cn);
    if (!serial || issued.get(serial).revoked) throw new HttpError(404, `чинного сертифіката ${cn} немає`);
    issued.get(serial).revoked = true;
    log(`${P.C.r}сертифікат CN=${cn} (серійний ${serial.slice(0, 8)}…) ВІДКЛИКАНО${P.C.n}`);
    return { revoked: cn };
}

const server = http.createServer(async (req, res) => {
    const reply = (status, body) => {
        const isText = typeof body === 'string';
        res.writeHead(status, { 'content-type': isText ? 'application/x-pem-file' : 'application/json; charset=utf-8' });
        res.end(isText ? body : JSON.stringify(body));
    };
    try {
        let body = '';
        for await (const chunk of req) body += chunk;
        const data = body ? JSON.parse(body) : {};
        const url = decodeURIComponent(req.url);
        if (req.method === 'GET' && url === '/root') return reply(200, rootPem);
        if (req.method === 'GET' && url.startsWith('/cert/')) {
            const serial = active.get(url.slice(6));
            if (!serial) throw new HttpError(404, 'немає такого вузла');
            return reply(200, issued.get(serial).cert);
        }
        if (req.method === 'POST' && url === '/sign') return reply(200, sign(data.csr));
        if (req.method === 'POST' && url === '/verify') return reply(200, verify(data.cert));
        if (req.method === 'POST' && url === '/revoke') return reply(200, revoke(data.cn));
        throw new HttpError(404, 'not found');
    } catch (e) {
        reply(e.status || 500, { error: e.message });
    }
});

server.listen(PORT, '127.0.0.1', () => {
    log(`слухаю ${topo.ca} (видача, онлайн-перевірка і відкликання сертифікатів)`);
    process.send?.({ ev: 'ready' });
});

process.on('message', (line) => {
    const [cmd, cn] = String(line).trim().split(/\s+/);
    try {
        if (cmd === 'revoke') revoke(cn);
        else if (cmd === 'list') for (const [s, r] of issued) log(`${r.cn}: ${s.slice(0, 8)}… ${r.revoked ? 'відкликано' : 'чинний'}`);
        else log.err(`невідома команда CA: ${line}`);
    } catch (e) { log.err(e.message); }
});
