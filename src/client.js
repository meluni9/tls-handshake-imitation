// Клієнт: ініціює рукостискання, потім надсилає повідомлення чату і файли захищеним каналом.
// Запуск:
//   node src/client.js                      — інтерактивний чат (/file <шлях> — надіслати файл, /quit — вийти)
//   node src/client.js --send "текст" ...   — надіслати повідомлення і вийти
//   node src/client.js --file files/x.txt   — надіслати файл і вийти
//   --tamper   змінити 1 байт шифротексту першого повідомлення (перевірка цілісності)
//   --trace    показувати, що реально йде по TCP
const net = require('net');
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const crypto = require('crypto');
const P = require('./protocol');

const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; };
const PORT = Number(opt('--port')) || 4433;
const TRACE = args.includes('--trace');
const TAMPER = args.includes('--tamper');
const toSend = args.flatMap((a, i) => (a === '--send' ? [args[i + 1]] : []));
const fileToSend = opt('--file');
const interactive = toSend.length === 0 && !fileToSend;

const log = P.makeLogger('CLIENT', P.C.y);
const trace = TRACE ? log.wire : null;
const transcript = [];
let channel = null;
let serverPublicKey = null;
let pending = 0;          // скільки відповідей сервера ще чекаємо (для неінтерактивного режиму)

const socket = net.connect(PORT, 'localhost', () => {
    log(`підключено до tcp://localhost:${PORT}`);

    log.step(1, 'ClientHello: випадковий random_c');
    const hello = { type: 'client_hello', random: P.randomHex(P.RANDOM_LEN) };
    transcript.push(hello);
    log(`random_c = ${hello.random}`);
    P.send(socket, hello, trace);
});

let clientRandom;
P.onMessages(socket, (msg) => {
    try {
        handle(msg);
    } catch (e) {
        log.err(`${e.message} → з'єднання розірвано`);
        P.send(socket, { type: 'alert', reason: e.message }, trace);
        socket.end();
    }
}, trace);

function handle(msg) {
    if (msg.type === 'alert') {
        log.err(`сервер розірвав з'єднання: ${msg.reason}`);
        return;
    }

    if (msg.type === 'server_hello') {
        clientRandom = transcript[0].random;
        transcript.push(msg);
        log.step(2, 'ServerHello отримано');
        log(`random_s = ${msg.random}`);
        serverPublicKey = msg.public_key;
        log(`public_key: RSA-2048 (${P.fingerprint(serverPublicKey)})`);

        log.step(3, 'Автентифікація сервера: у базовому варіанті пропущено');
        log(`${P.C.d}(сертифіката X.509 немає, тож перевіряти в центрі сертифікації нічого; ключ приймається як є)${P.C.n}`);

        log.step(4, 'Premaster: 48 випадкових байт, зашифровані RSA-OAEP публічним ключем сервера');
        const premaster = crypto.randomBytes(P.PREMASTER_LEN);
        const encrypted = P.encryptPremaster(serverPublicKey, premaster);
        log(`premaster відбиток ${P.fingerprint(premaster)} → зашифровано: ${P.short(encrypted, 48)}`);
        const pm = { type: 'premaster', encrypted };
        transcript.push(pm);
        P.send(socket, pm, trace);

        log.step(5, 'Ключі сеансу: HKDF-SHA256(premaster, random_c ‖ random_s)');
        const k = P.deriveSessionKeys(premaster, clientRandom, msg.random);
        channel = new P.SecureChannel(k.clientWrite, k.serverWrite);
        log(`client_write_key ${P.fingerprint(k.clientWrite)}, server_write_key ${P.fingerprint(k.serverWrite)}`);

        log.step(6, 'Finished: «готовий», зашифроване ключем сеансу');
        const hash = P.transcriptHash(transcript);
        const fin = channel.encrypt('finished', JSON.stringify({ text: 'готовий', transcript: hash }));
        log(`hash рукостискання ${hash.slice(0, 16)}…, шифротекст ${P.short(fin.data, 32)}`);
        P.send(socket, fin, trace);
        return;
    }

    if (msg.type === 'finished') {
        const fin = JSON.parse(channel.decrypt(msg).toString());
        log(`від сервера (розшифровано): "${fin.text}", hash ${fin.transcript.slice(0, 16)}…`);
        if (fin.text !== 'готовий' || fin.transcript !== P.transcriptHash(transcript)) {
            throw new Error('finished сервера не збігається з рукостисканням');
        }
        log.ok('finished сервера перевірено');
        log.step(7, 'Рукостискання завершено: захищений канал AES-256-GCM');
        startSession();
        return;
    }

    if (msg.type === 'chat') {
        log(`↩ ${channel.decrypt(msg).toString()}`);
        if (!interactive && --pending === 0) socket.end();
        return;
    }
}

function sendChat(text) {
    const msg = channel.encrypt('chat', text);
    if (TAMPER && msg.seq === 1) {
        const data = Buffer.from(msg.data, 'base64');
        data[0] ^= 0x01;                       // змінюємо 1 біт шифротексту, як це міг би зробити атакувальник
        msg.data = data.toString('base64');
        log(`${P.C.r}--tamper: змінено 1 біт шифротексту повідомлення #${msg.seq}${P.C.n}`);
    }
    log(`💬 #${msg.seq} "${text}"  ${P.C.d}(на дроті: ${P.short(msg.data, 28)})${P.C.n}`);
    P.send(socket, msg, trace);
    pending++;
}

function sendFile(file) {
    const content = fs.readFileSync(file);
    const sha = crypto.createHash('sha256').update(content).digest('hex');
    const msg = channel.encrypt('file', JSON.stringify({ name: path.basename(file), content: content.toString('base64') }));
    log(`📄 надсилаю ${path.basename(file)}: ${content.length} байт, sha256 ${sha.slice(0, 16)}…`);
    P.send(socket, msg, trace);
    pending++;
}

function startSession() {
    if (!interactive) {
        for (const text of toSend) sendChat(text);
        if (fileToSend) sendFile(fileToSend);
        return;
    }
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: '> ' });
    console.log(`${P.C.d}Пишіть повідомлення. /file <шлях> — надіслати файл, /quit — вийти.${P.C.n}`);
    rl.prompt();
    rl.on('line', (line) => {
        const text = line.trim();
        if (text === '/quit') { rl.close(); socket.end(); return; }
        if (text.startsWith('/file ')) sendFile(text.slice(6).trim());
        else if (text) sendChat(text);
        rl.prompt();
    });
}

socket.on('close', () => { log("з'єднання закрито"); process.exit(0); });
socket.on('error', (e) => { log.err(e.message); process.exit(1); });
