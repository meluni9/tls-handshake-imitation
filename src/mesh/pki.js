// Сертифікати X.509: запит на підпис (CSR), перевірка підпису центру сертифікації, звернення до CA.
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

let CA_URL = process.env.RGR_CA || 'http://127.0.0.1:4400';
const setCaUrl = (url) => { CA_URL = url; };

function openssl(args) {
    return execFileSync('openssl', args, { stdio: ['ignore', 'pipe', 'pipe'] }).toString();
}

function withTmp(fn) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rgr-'));
    try { return fn(dir); } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}

// CSR підписується приватним ключем вузла: CA бачить, що заявник справді має цей ключ.
// Сам приватний ключ вузол нікуди не передає.
function makeCsr(privateKeyPem, cn) {
    return withTmp((dir) => {
        const keyFile = path.join(dir, 'key.pem');
        fs.writeFileSync(keyFile, privateKeyPem, { mode: 0o600 });
        return openssl(['req', '-new', '-key', keyFile, '-subj', `/O=RGR mesh/CN=${cn}`]);
    });
}

const cnOf = (x509) => (/CN=([^\n,]+)/.exec(x509.subject) || [])[1];

// Локальна перевірка сертифіката за root-сертифікатом CA (без мережі)
function checkCert(certPem, rootPem, expected) {
    let cert;
    try { cert = new crypto.X509Certificate(certPem); } catch { return { ok: false, reason: 'це не сертифікат X.509' }; }
    const root = new crypto.X509Certificate(rootPem);
    const cn = cnOf(cert);
    const base = { cn, serial: cert.serialNumber };
    if (!cert.checkIssued(root) || !cert.verify(root.publicKey)) {
        return { ...base, ok: false, reason: `підпис не від справжнього «${cnOf(root)}» (назва видавця «${cnOf({ subject: cert.issuer })}», але ключ інший)` };
    }
    const now = Date.now();
    if (now < Date.parse(cert.validFrom) || now > Date.parse(cert.validTo)) return { ...base, ok: false, reason: 'строк дії сертифіката минув' };
    if (cert.ca) return { ...base, ok: false, reason: 'це сертифікат центру сертифікації, а не вузла' };
    if (expected) {
        const list = Array.isArray(expected) ? expected : [expected];
        if (!list.includes(cn)) return { ...base, ok: false, reason: `очікували ${list.join(' або ')}, а в сертифікаті CN=${cn}` };
    }
    return { ...base, ok: true, publicKey: cert.publicKey.export({ type: 'spki', format: 'pem' }), validTo: cert.validTo };
}

async function caCall(method, pathname, body) {
    const res = await fetch(CA_URL + pathname, {
        method,
        headers: body ? { 'content-type': 'application/json' } : {},
        body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    const data = res.headers.get('content-type')?.includes('json') ? JSON.parse(text) : text;
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
}

const fetchRoot = () => caCall('GET', '/root');
const fetchCert = (cn) => caCall('GET', `/cert/${encodeURIComponent(cn)}`);
const requestCert = async (csr) => (await caCall('POST', '/sign', { csr })).cert;

// Повна автентифікація: локальна перевірка підпису CA + онлайн-запит до CA (чи не відкликано)
async function authenticate(certPem, rootPem, expected) {
    const r = checkCert(certPem, rootPem, expected);
    if (!r.ok) return r;
    let online;
    try { online = await caCall('POST', '/verify', { cert: certPem }); } catch (e) {
        return { ...r, ok: false, reason: `CA недоступний: ${e.message}` };
    }
    if (!online.valid) return { ...r, ok: false, reason: `CA відповів: ${online.reason}` };
    return r;
}

module.exports = { setCaUrl, openssl, makeCsr, cnOf, checkCert, caCall, fetchRoot, fetchCert, requestCert, authenticate };
