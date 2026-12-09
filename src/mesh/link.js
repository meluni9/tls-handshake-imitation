// «Повільне радіо» поверх TCP: кожне повідомлення ріжеться на кадри не більші за MTU,
// кадри йдуть по одному з затримкою, що відповідає швидкості каналу (біт/с).
// Отримувач збирає кадри назад у повідомлення.
//
// Кадр: | довжина u16 | id повідомлення u32 | номер кадру u16 | всього кадрів u16 | дані |
const EventEmitter = require('events');

const HDR = 10;

class Link extends EventEmitter {
    constructor(socket, { mtu = 128, bps = 19200 } = {}) {
        super();
        if (mtu <= HDR + 8) throw new Error(`MTU ${mtu} замалий`);
        Object.assign(this, { socket, mtu, bps });
        this.queue = [];
        this.busy = false;
        this.nextId = 1;
        this.rx = Buffer.alloc(0);
        this.parts = new Map();
        this.stats = { msgs: 0, frames: 0, bytes: 0 };
        socket.on('data', (d) => this.onData(d));
    }

    // Повертає кількість кадрів, на які розрізано повідомлення
    send(obj) {
        const data = Buffer.from(JSON.stringify(obj));
        const max = this.mtu - HDR;
        const total = Math.max(1, Math.ceil(data.length / max));
        if (total > 0xffff) throw new Error('повідомлення завелике');
        const id = this.nextId++ >>> 0;
        for (let i = 0; i < total; i++) {
            const chunk = data.subarray(i * max, (i + 1) * max);
            const frame = Buffer.alloc(HDR + chunk.length);
            frame.writeUInt16BE(frame.length - 2, 0);
            frame.writeUInt32BE(id, 2);
            frame.writeUInt16BE(i, 6);
            frame.writeUInt16BE(total, 8);
            chunk.copy(frame, HDR);
            this.queue.push(frame);
        }
        this.stats.msgs++;
        this.pump();
        return total;
    }

    pump() {
        if (this.busy) return;
        const frame = this.queue.shift();
        if (!frame || this.socket.destroyed) { this.queue = []; return; }
        this.busy = true;
        this.socket.write(frame);
        this.stats.frames++;
        this.stats.bytes += frame.length;
        setTimeout(() => { this.busy = false; this.pump(); }, (frame.length * 8 * 1000) / this.bps);
    }

    onData(d) {
        this.rx = Buffer.concat([this.rx, d]);
        while (this.rx.length >= 2) {
            const len = this.rx.readUInt16BE(0);
            if (len + 2 > this.mtu) {
                this.emit('violation', `кадр ${len + 2} байт більший за MTU ${this.mtu}`);
                this.socket.destroy();
                return;
            }
            if (this.rx.length < len + 2) break;
            const frame = this.rx.subarray(0, len + 2);
            this.rx = this.rx.subarray(len + 2);
            const id = frame.readUInt32BE(2);
            const i = frame.readUInt16BE(6);
            const total = frame.readUInt16BE(8);
            let p = this.parts.get(id);
            if (!p) { p = { got: 0, chunks: new Array(total) }; this.parts.set(id, p); }
            if (!p.chunks[i]) { p.chunks[i] = Buffer.from(frame.subarray(HDR)); p.got++; }
            if (p.got === total) {
                this.parts.delete(id);
                let msg;
                try { msg = JSON.parse(Buffer.concat(p.chunks)); } catch { continue; }
                this.emit('message', msg);
            }
        }
    }

    destroy() { this.socket.destroy(); }
}

module.exports = { Link, HDR };
