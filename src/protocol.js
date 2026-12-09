// Спільна частина клієнта і сервера: формат повідомлень, криптографія рукостискання і захищеного каналу.
//
// Рукостискання (імітація TLS, базовий варіант):
//   1. client_hello   { random_c }                         клієнт → сервер
//   2. server_hello   { random_s, public_key }             сервер → клієнт (RSA-ключі генеруються сервером)
//   3. автентифікація сертифіката — у базовому варіанті пропущено
//   4. premaster      { RSA-OAEP(public_key, premaster) }  клієнт → сервер, сервер розшифровує
//   5. ключі сеансу   HKDF-SHA256(premaster, random_c || random_s) — кожна сторона рахує сама
//   6. finished       AES-256-GCM("готовий" + хеш рукостискання) — обидві сторони
//   7. далі всі дані (чат, файли) шифруються ключами сеансу
const crypto = require('crypto');

const RANDOM_LEN = 32;      // як у TLS: 32 байти випадкових даних у hello
const PREMASTER_LEN = 48;   // як у TLS з RSA: 48 байт
const KEY_LEN = 32;         // AES-256
const IV_LEN = 12;          // nonce для GCM

// ---------- обмін повідомленнями: один JSON на рядок ----------

function send(socket, msg, trace) {
    const line = JSON.stringify(msg);
    if (trace) trace('→', line);
    socket.write(line + '\n');
}

// Розбирає потік TCP на повідомлення (TCP не зберігає межі повідомлень)
function onMessages(socket, handler, trace) {
    let buffer = '';
    socket.setEncoding('utf8');
    socket.on('data', (chunk) => {
        buffer += chunk;
        let i;
        while ((i = buffer.indexOf('\n')) >= 0) {
            const line = buffer.slice(0, i);
            buffer = buffer.slice(i + 1);
            if (!line) continue;
            if (trace) trace('←', line);
            handler(JSON.parse(line));
        }
    });
}

// ---------- рукостискання ----------

const randomHex = (n) => crypto.randomBytes(n).toString('hex');

function generateServerKeys() {
    return crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
}

function encryptPremaster(publicKeyPem, premaster) {
    return crypto.publicEncrypt(
        { key: publicKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
        premaster,
    ).toString('base64');
}

function decryptPremaster(privateKeyPem, encryptedB64) {
    return crypto.privateDecrypt(
        { key: privateKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
        Buffer.from(encryptedB64, 'base64'),
    );
}

// Ключі сеансу з premaster і обох random. Окремі ключі для кожного напрямку, як у TLS.
function deriveSessionKeys(premaster, clientRandomHex, serverRandomHex) {
    const salt = Buffer.concat([Buffer.from(clientRandomHex, 'hex'), Buffer.from(serverRandomHex, 'hex')]);
    const okm = Buffer.from(crypto.hkdfSync('sha256', premaster, salt, Buffer.from('rgr tls imitation: session keys'), KEY_LEN * 2));
    return {
        clientWrite: okm.subarray(0, KEY_LEN),     // клієнт шифрує, сервер розшифровує
        serverWrite: okm.subarray(KEY_LEN),        // сервер шифрує, клієнт розшифровує
    };
}

// Хеш усіх повідомлень рукостискання: finished доводить, що обидві сторони бачили одне й те саме
function transcriptHash(messages) {
    const h = crypto.createHash('sha256');
    for (const m of messages) h.update(JSON.stringify(m));
    return h.digest('hex');
}

const fingerprint = (buf) => crypto.createHash('sha256').update(buf).digest('hex').slice(0, 16);

// ---------- захищений канал: AES-256-GCM ----------

// Кожна сторона має лічильник повідомлень. Номер входить у nonce і в AAD,
// тож повтор, перестановка чи підміна повідомлення виявляються при розшифруванні.
class SecureChannel {
    constructor(sendKey, recvKey) {
        this.sendKey = sendKey;
        this.recvKey = recvKey;
        this.sendSeq = 0;
        this.recvSeq = 0;
    }

    static nonce(seq) {
        const iv = Buffer.alloc(IV_LEN);
        iv.writeBigUInt64BE(BigInt(seq), IV_LEN - 8);
        return iv;
    }

    encrypt(kind, plaintext) {
        const seq = this.sendSeq++;
        const iv = SecureChannel.nonce(seq);
        const cipher = crypto.createCipheriv('aes-256-gcm', this.sendKey, iv);
        cipher.setAAD(Buffer.from(`${kind}:${seq}`));
        const data = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()]);
        return { type: kind, seq, data: data.toString('base64'), tag: cipher.getAuthTag().toString('base64') };
    }

    decrypt(msg) {
        if (msg.seq !== this.recvSeq) throw new Error(`неочікуваний номер повідомлення ${msg.seq}, чекали ${this.recvSeq}`);
        const decipher = crypto.createDecipheriv('aes-256-gcm', this.recvKey, SecureChannel.nonce(msg.seq));
        decipher.setAAD(Buffer.from(`${msg.type}:${msg.seq}`));
        decipher.setAuthTag(Buffer.from(msg.tag, 'base64'));
        let plain;
        try {
            plain = Buffer.concat([decipher.update(Buffer.from(msg.data, 'base64')), decipher.final()]);
        } catch {
            throw new Error(`повідомлення #${msg.seq}: тег GCM не збігся — дані змінено або ключ інший`);
        }
        this.recvSeq++;
        return plain;
    }
}

// ---------- вивід ----------

const C = { b: '\x1b[1m', c: '\x1b[36m', g: '\x1b[32m', r: '\x1b[31m', y: '\x1b[33m', m: '\x1b[35m', d: '\x1b[2m', n: '\x1b[0m' };
const short = (s, n = 64) => (s.length > n ? `${s.slice(0, n)}…` : s);

function makeLogger(name, color) {
    const stamp = () => new Date().toLocaleTimeString('uk-UA');
    const log = (...a) => console.log(`${C.d}[${stamp()}]${C.n} ${color}${name}${C.n}`, ...a);
    log.step = (n, text) => console.log(`\n${C.b}${C.c}━━━ ${n}. ${text} ━━━${C.n}`);
    log.ok = (text) => log(`${C.g}✔ ${text}${C.n}`);
    log.err = (text) => log(`${C.r}✘ ${text}${C.n}`);
    log.wire = (dir, line) => log(`${C.d}${dir} на дроті: ${short(line, 110)}${C.n}`);
    return log;
}

module.exports = {
    RANDOM_LEN, PREMASTER_LEN, send, onMessages, randomHex, generateServerKeys, encryptPremaster, decryptPremaster,
    deriveSessionKeys, transcriptHash, fingerprint, SecureChannel, C, short, makeLogger,
};
