// Запуск усієї мережі: CA + вузли з mesh.json, кожен окремим процесом.
// Далі команди з клавіатури (або з файлу --script):
//   <вузол> send <кому> <текст>    наскрізне (e2e) повідомлення через мережу
//   <вузол> file <кому> <шлях>     файл через мережу
//   <вузол> bcast <текст>          бродкаст по дереву маршрутів
//   <вузол> hs <кому>              лише рукостискання e2e
//   <вузол> routes | links | stats
//   ca revoke <вузол>              відкликати сертифікат
//   rogue <режим> [--as X] [--target Y]   атака: fake-ca | stolen-cert | register
//   stop <вузол>                   вимкнути вузол (мережа перебудує маршрути)
//   sleep <с> · topology · quit
const { fork } = require('child_process');
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const P = require('../protocol');

const { C } = P;
const argv = process.argv.slice(2);
const arg = (n, d) => (argv.includes(n) ? argv[argv.indexOf(n) + 1] : d);
const TOPO = arg('--topology', path.join(__dirname, '../../mesh.json'));
const topo = JSON.parse(fs.readFileSync(TOPO, 'utf8'));
const passthrough = ['--topology', TOPO, ...(argv.includes('--verbose') ? ['--verbose'] : [])];
for (const k of ['--mtu', '--bps']) if (argv.includes(k)) passthrough.push(k, arg(k));
const ids = Object.keys(topo.nodes);
const say = (text) => console.log(`${C.b}${text}${C.n}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const procs = { };
const routes = Object.fromEntries(ids.map((id) => [id, 0]));

function printTopology() {
    say(`топологія: ${ids.length} вузлів, ${topo.links.length} ланок (не повнозв'язна), MTU ${arg('--mtu', topo.mtu)} Б, ${arg('--bps', topo.bps)} біт/с`);
    for (const id of ids) {
        const nb = topo.links.filter((l) => l.includes(id)).map((l) => (l[0] === id ? l[1] : l[0])).sort();
        console.log(`   ${id} (порт ${topo.nodes[id]}) — сусіди ${nb.join(', ')}`);
    }
}

function quit() {
    for (const p of Object.values(procs)) p.kill();
    setTimeout(() => process.exit(0), 200);
}

async function run(line) {
    line = line.trim();
    if (!line) return;
    if (line.startsWith('#')) { console.log(`\n${C.b}${C.c}━━━ ${line.slice(1).trim()} ━━━${C.n}`); return; }
    const [head, ...rest] = line.split(/\s+/);
    if (head === 'sleep') return sleep(Number(rest[0]) * 1000);
    console.log(`${C.b}> ${line}${C.n}`);
    if (head === 'quit' || head === 'exit') return quit();
    if (head === 'topology') return printTopology();
    if (head === 'stop' && procs[rest[0]]) { procs[rest[0]].kill(); delete procs[rest[0]]; say(`вузол ${rest[0]} вимкнено`); return; }
    if (head === 'ca') { procs.ca.send(rest.join(' ')); return sleep(100); }
    if (head === 'rogue') {
        const child = fork(path.join(__dirname, 'rogue.js'), [...rest, '--topology', TOPO], { stdio: 'inherit' });
        return new Promise((r) => child.on('exit', r));
    }
    if (procs[head]) { procs[head].send(rest.join(' ')); return sleep(100); }
    console.log(`${C.r}невідома команда${C.n}`);
}

async function main() {
    const t0 = Date.now();
    procs.ca = fork(path.join(__dirname, 'ca.js'), ['--topology', TOPO], { stdio: 'inherit' });
    await new Promise((r) => procs.ca.on('message', (m) => m.ev === 'ready' && r()));
    printTopology();

    const ready = ids.map((id) => new Promise((resolve) => {
        procs[id] = fork(path.join(__dirname, 'node.js'), ['--id', id, ...passthrough], { stdio: 'inherit' });
        procs[id].on('message', (m) => {
            if (m.ev === 'routes') { routes[id] = m.count; if (Object.values(routes).every((n) => n === ids.length - 1)) converged(); }
            if (m.ev === 'ready') resolve();
        });
    }));
    await Promise.all(ready);
    let done;
    const convergedP = new Promise((r) => { done = r; });
    function converged() { done(); }
    await convergedP;
    say(`\nмережа готова за ${((Date.now() - t0) / 1000).toFixed(1)} с: усі ${topo.links.length} ланок захищені, кожен вузол знає маршрути до ${ids.length - 1} інших`);

    const script = arg('--script');
    if (script) {
        for (const line of fs.readFileSync(script, 'utf8').split('\n')) await run(line);
        if (argv.includes('--exit')) { await sleep(500); quit(); return; }
    }
    const rl = readline.createInterface({ input: process.stdin });
    rl.on('line', (l) => run(l));
    rl.on('close', quit);
}

process.on('SIGINT', quit);
main();
