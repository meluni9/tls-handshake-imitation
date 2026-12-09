// Рукостискання з сертифікатами (розширений варіант). Працює поверх будь-якого транспорту:
// прямої ланки між сусідами або маршруту через проміжні вузли (end-to-end).
//
//   1. client_hello  { random_c, сертифікат клієнта }                     клієнт → сервер
//   2. server_hello  { random_s, сертифікат сервера }                     сервер → клієнт
//   3. автентифікація: кожна сторона перевіряє сертифікат іншої
//      (підпис RGR Root CA, строк дії, ім'я вузла) і питає CA, чи його не відкликано
//   4. key_exchange  { RSA-OAEP(ключ із сертифіката сервера, premaster),
//                      підпис клієнта над усім рукостисканням }           клієнт → сервер
//      підпис доводить, що клієнт має приватний ключ до свого сертифіката
//   5. ключі сеансу  HKDF-SHA256(premaster, random_c || random_s)
//   6. finished      AES-256-GCM(«готовий» + хеш рукостискання)          в обидва боки
//   7. захищений канал SecureChannel
const crypto = require('crypto');
const P = require('../protocol');
const pki = require('./pki');

const { C } = P;

class Handshake {
    // me: { id, key, cert, root, certs }; expectedPeer: ім'я або список імен, яким дозволено бути співрозмовником
    constructor({ role, me, expectedPeer, send, log, kind = 'ланка', quiet = false, onDone, onFail, after }) {
        Object.assign(this, { role, me, expectedPeer, send, log, kind, quiet, onDone, onFail, after });
        this.transcript = [];
        this.chain = Promise.resolve();
        this.state = 'new';
        this.startedAt = Date.now();
        this.peer = typeof expectedPeer === 'string' ? expectedPeer : null;
    }

    get tag() { return `${C.d}[${this.kind} ${this.me.id}↔${this.peer || '?'}]${C.n}`; }
    info(text) { if (!this.quiet) this.log(`${this.tag} ${text}`); }

    start() {
        this.random = P.randomHex(P.RANDOM_LEN);
        const hello = { t: 'client_hello', random: this.random, cert: this.me.cert };
        this.transcript.push(hello);
        this.send(hello);
        this.info(`1. client_hello: random_c ${this.random.slice(0, 16)}…, сертифікат ${this.me.id}`);
    }

    handle(msg) {
        this.chain = this.chain
            .then(() => (this.state === 'done' ? this.after?.(msg) : this.state === 'failed' ? null : this.step(msg)))
            .catch((e) => this.fail(e.message, true));
        return this.chain;
    }

    fail(reason, notify) {
        if (this.state === 'failed' || this.state === 'done') return;
        this.state = 'failed';
        if (notify) { try { this.send({ t: 'alert', reason }); } catch { /* з'єднання вже закрите */ } }
        this.log.err(`${this.tag} відхилено: ${reason}`);
        this.onFail?.(reason);
    }

    async authenticatePeer(cert) {
        const r = await pki.authenticate(cert, this.me.root, this.expectedPeer);
        if (!r.ok) throw new Error(`сертифікат ${r.cn || '?'} — ${r.reason}`);
        if (r.cn === this.me.id) throw new Error('співрозмовник показав сертифікат цього ж вузла');
        this.peer = r.cn;
        this.me.certs?.set(r.cn, cert);
        this.log(`${this.tag} 3. сертифікат ${r.cn}: підпис CA ✔ строк ✔ ім'я ✔ · онлайн у CA: не відкликано ✔`);
        return r;
    }

    async step(m) {
        if (m.t === 'alert') { this.fail(`отримано alert — ${m.reason}`, false); return; }

        if (this.role === 'server') {
            if (m.t === 'client_hello' && this.state === 'new') {
                this.transcript.push(m);
                this.peerRandom = m.random;
                const r = await this.authenticatePeer(m.cert);
                this.peerKey = r.publicKey;
                this.random = P.randomHex(P.RANDOM_LEN);
                const hello = { t: 'server_hello', random: this.random, cert: this.me.cert };
                this.transcript.push(hello);
                this.send(hello);
                this.state = 'hello';
                this.info(`2. server_hello: random_s ${this.random.slice(0, 16)}…, сертифікат ${this.me.id}`);
            } else if (m.t === 'key_exchange' && this.state === 'hello') {
                const signed = P.transcriptHash([...this.transcript, { t: 'key_exchange', premaster: m.premaster }]);
                const ok = crypto.verify('sha256', Buffer.from(signed), this.peerKey, Buffer.from(m.signature || '', 'base64'));
                if (!ok) throw new Error(`підпис key_exchange не збігся: у «${this.peer}» немає приватного ключа до цього сертифіката`);
                this.transcript.push(m);
                const premaster = P.decryptPremaster(this.me.key, m.premaster);
                this.keys = P.deriveSessionKeys(premaster, this.peerRandom, this.random);
                this.channel = new P.SecureChannel(this.keys.serverWrite, this.keys.clientWrite);
                this.state = 'keys';
                this.info(`4. підпис ${this.peer} ✔ (має приватний ключ сертифіката), premaster ${P.fingerprint(premaster)} розшифровано`);
                this.info(`5. ключі сеансу: client_write ${P.fingerprint(this.keys.clientWrite)}, server_write ${P.fingerprint(this.keys.serverWrite)}`);
            } else if (m.type === 'finished' && this.state === 'keys') {
                this.checkFinished(m);
                this.send(this.channel.encrypt('finished', JSON.stringify({ text: 'готовий', hash: P.transcriptHash(this.transcript) })));
                this.complete();
            } else throw new Error(`неочікуване повідомлення ${m.t || m.type} на етапі ${this.state}`);
            return;
        }

        if (m.t === 'server_hello' && this.state === 'new') {
            this.transcript.push(m);
            this.peerRandom = m.random;
            const r = await this.authenticatePeer(m.cert);
            const premaster = crypto.randomBytes(P.PREMASTER_LEN);
            const encrypted = P.encryptPremaster(r.publicKey, premaster);
            const signed = P.transcriptHash([...this.transcript, { t: 'key_exchange', premaster: encrypted }]);
            const signature = crypto.sign('sha256', Buffer.from(signed), this.me.key).toString('base64');
            const kx = { t: 'key_exchange', premaster: encrypted, signature };
            this.transcript.push(kx);
            this.send(kx);
            this.info(`4. premaster ${P.fingerprint(premaster)} → RSA-OAEP ключем із сертифіката ${this.peer}, підписано ключем ${this.me.id}`);
            this.keys = P.deriveSessionKeys(premaster, this.random, this.peerRandom);
            this.channel = new P.SecureChannel(this.keys.clientWrite, this.keys.serverWrite);
            this.info(`5. ключі сеансу: client_write ${P.fingerprint(this.keys.clientWrite)}, server_write ${P.fingerprint(this.keys.serverWrite)}`);
            this.send(this.channel.encrypt('finished', JSON.stringify({ text: 'готовий', hash: P.transcriptHash(this.transcript) })));
            this.state = 'keys';
        } else if (m.type === 'finished' && this.state === 'keys') {
            this.checkFinished(m);
            this.complete();
        } else throw new Error(`неочікуване повідомлення ${m.t || m.type} на етапі ${this.state}`);
    }

    checkFinished(m) {
        const f = JSON.parse(this.channel.decrypt(m));
        if (f.text !== 'готовий' || f.hash !== P.transcriptHash(this.transcript)) throw new Error('finished не збігся: рукостискання змінено');
    }

    complete() {
        this.state = 'done';
        const ms = Date.now() - this.startedAt;
        this.log.ok(`${this.tag} 6–7. «готовий» перевірено, AES-256-GCM, ключі ${P.fingerprint(this.keys.clientWrite).slice(0, 8)}…/${P.fingerprint(this.keys.serverWrite).slice(0, 8)}… · ${(ms / 1000).toFixed(1)} с`);
        this.onDone?.({ channel: this.channel, peer: this.peer });
    }
}

module.exports = { Handshake };
