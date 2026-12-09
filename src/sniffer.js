// Перехоплювач: TCP-проксі між клієнтом і сервером, що показує все, що бачить сторонній у мережі.
// Запуск: node src/sniffer.js [--listen 4434] [--target 4433], клієнт: node src/client.js --port 4434 ...
const net = require('net');
const P = require('./protocol');

const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(n); return i >= 0 ? Number(args[i + 1]) : d; };
const LISTEN = opt('--listen', 4434);
const TARGET = opt('--target', 4433);
const log = P.makeLogger('SNIFFER', P.C.r);

net.createServer((client) => {
    const server = net.connect(TARGET, 'localhost');
    log(`перехоплюю з'єднання клієнт ⇄ сервер (:${LISTEN} → :${TARGET})`);
    const show = (dir) => (chunk) => {
        for (const line of chunk.toString().split('\n').filter(Boolean)) {
            let m;
            try { m = JSON.parse(line); } catch { continue; }
            if (m.type === 'client_hello' || m.type === 'server_hello') {
                log(`${dir} ${m.type}: random ${m.random.slice(0, 16)}… ${m.public_key ? '+ публічний ключ (відкритий, нічого не дає)' : ''}`);
            } else if (m.type === 'premaster') {
                log(`${dir} premaster: ${P.short(m.encrypted, 40)} — без приватного ключа сервера не розшифрувати`);
            } else if (m.data) {
                log(`${dir} ${m.type} #${m.seq}: ${P.short(m.data, 40)} — бачу лише шифротекст`);
            } else {
                log(`${dir} ${m.type}`);
            }
        }
    };
    client.on('data', show('клієнт → сервер'));
    server.on('data', show('сервер → клієнт'));
    client.pipe(server); server.pipe(client);
    client.on('error', () => server.destroy()); server.on('error', () => client.destroy());
}).listen(LISTEN, () => log(`слухаю :${LISTEN}, пересилаю на :${TARGET}`));
