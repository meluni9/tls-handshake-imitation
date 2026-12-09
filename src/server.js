// Сервер: приймає TCP-з'єднання, проводить рукостискання і обслуговує захищений канал.
// Запуск: node src/server.js [--port 4433] [--trace]
const net = require('net');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const P = require('./protocol');

const args = process.argv.slice(2);
const PORT = Number(args[args.indexOf('--port') + 1]) || 4433;
const TRACE = args.includes('--trace');
const RECEIVED_DIR = path.join(__dirname, '..', 'files', 'received');

const log = P.makeLogger('SERVER', P.C.m);

// Крок 2 (підготовка): сервер генерує пару RSA-ключів. Приватний ключ не залишає сервер.
const keys = P.generateServerKeys();
log(`згенеровано RSA-2048, відбиток публічного ключа ${P.fingerprint(keys.publicKey)}`);

let nextId = 1;

net.createServer((socket) => {
    const id = nextId++;
    const conn = { transcript: [], channel: null, ready: false };
    const trace = TRACE ? log.wire : null;
    log(`з'єднання #${id} від ${socket.remoteAddress}:${socket.remotePort}`);

    const fail = (reason) => {
        log.err(`#${id}: ${reason} → з'єднання розірвано`);
        P.send(socket, { type: 'alert', reason }, trace);
        socket.end();
    };

    P.onMessages(socket, (msg) => {
        try {
            handle(msg);
        } catch (e) {
            fail(e.message);
        }
    }, trace);

    function handle(msg) {
        if (msg.type === 'client_hello') {
            log.step(1, 'ClientHello отримано');
            log(`random_c = ${msg.random}`);
            conn.clientRandom = msg.random;
            conn.transcript.push(msg);

            log.step(2, 'ServerHello: random_s + публічний ключ');
            conn.serverRandom = P.randomHex(P.RANDOM_LEN);
            const hello = { type: 'server_hello', random: conn.serverRandom, public_key: keys.publicKey };
            conn.transcript.push(hello);
            log(`random_s = ${conn.serverRandom}`);
            log(`public_key: RSA-2048 (${P.fingerprint(keys.publicKey)})`);
            P.send(socket, hello, trace);
            return;
        }

        if (msg.type === 'premaster') {
            log.step(4, 'Premaster: розшифрування приватним ключем');
            conn.transcript.push(msg);
            log(`отримано зашифрований premaster: ${P.short(msg.encrypted, 48)} (${Buffer.from(msg.encrypted, 'base64').length} байт)`);
            const premaster = P.decryptPremaster(keys.privateKey, msg.encrypted);
            log.ok(`premaster розшифровано: ${premaster.length} байт, відбиток ${P.fingerprint(premaster)}`);

            log.step(5, 'Ключі сеансу: HKDF-SHA256(premaster, random_c ‖ random_s)');
            const k = P.deriveSessionKeys(premaster, conn.clientRandom, conn.serverRandom);
            conn.channel = new P.SecureChannel(k.serverWrite, k.clientWrite);
            log(`client_write_key ${P.fingerprint(k.clientWrite)}, server_write_key ${P.fingerprint(k.serverWrite)}`);
            return;
        }

        if (msg.type === 'finished' && !conn.ready) {
            log.step(6, 'Finished: обмін повідомленнями «готовий»');
            const expected = P.transcriptHash(conn.transcript);
            const finished = JSON.parse(conn.channel.decrypt(msg).toString());
            log(`від клієнта (розшифровано): "${finished.text}", hash ${finished.transcript.slice(0, 16)}…`);
            if (finished.text !== 'готовий' || finished.transcript !== expected) {
                throw new Error('finished клієнта не збігається з рукостисканням');
            }
            log.ok('finished клієнта перевірено: ключі однакові, рукостискання ніхто не змінював');
            P.send(socket, conn.channel.encrypt('finished', JSON.stringify({ text: 'готовий', transcript: expected })), trace);
            log('надіслано finished сервера');

            log.step(7, 'Рукостискання завершено: далі лише AES-256-GCM з ключами сеансу');
            conn.ready = true;
            return;
        }

        if (!conn.ready) throw new Error(`повідомлення ${msg.type} до завершення рукостискання`);

        if (msg.type === 'chat') {
            const text = conn.channel.decrypt(msg).toString();
            log(`💬 #${msg.seq} "${text}"  ${P.C.d}(на дроті: ${P.short(msg.data, 28)})${P.C.n}`);
            P.send(socket, conn.channel.encrypt('chat', `сервер отримав: "${text}"`), trace);
            return;
        }

        if (msg.type === 'file') {
            const file = JSON.parse(conn.channel.decrypt(msg).toString());
            const content = Buffer.from(file.content, 'base64');
            const sha = crypto.createHash('sha256').update(content).digest('hex');
            fs.mkdirSync(RECEIVED_DIR, { recursive: true });
            const dest = path.join(RECEIVED_DIR, path.basename(file.name));
            fs.writeFileSync(dest, content);
            log(`📄 файл ${file.name}: ${content.length} байт, sha256 ${sha.slice(0, 16)}… → ${path.relative(process.cwd(), dest)}`);
            P.send(socket, conn.channel.encrypt('chat', `файл ${file.name} отримано, sha256 ${sha}`), trace);
            return;
        }

        if (msg.type === 'alert') {
            log.err(`#${id}: клієнт повідомив: ${msg.reason}`);
            return;
        }

        throw new Error(`невідомий тип повідомлення ${msg.type}`);
    }

    socket.on('close', () => log(`з'єднання #${id} закрито`));
    socket.on('error', (e) => log.err(`#${id}: ${e.message}`));
}).listen(PORT, () => log(`слухаю tcp://localhost:${PORT}`));
