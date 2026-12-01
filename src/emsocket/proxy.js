// This code runs on a WebWorker wrapped inside a function body.
// To export a global symbol, assigned it through 'self'.
self.proxyUrl = "";
self.proxyWtUrl = "";
// The WebSocket URL is required. The WebTransport URL is optional, and when
// given (and the browser has WebTransport) it is preferred. See ProxyChannel.
function setProxy(url, wtUrl) {
    self.proxyUrl = url;
    self.proxyWtUrl = wtUrl || "";
    wtState = (self.proxyWtUrl && typeof WebTransport !== 'undefined') ? 'unknown' : 'ws';
    // An address is wanted as soon as there is a proxy to ask for one.
    requestAssignment().catch(() => { /* reported by whoever needs it */ });
}
self.setProxy = setProxy;

// The proxies a game can be opened to the internet on, by IP address. A
// datagram for one of these addresses goes over a connection straight to
// that proxy (see DirectRoute) rather than through this instance's own
// proxy, so that the host sees where this player really is. The proxies
// refuse the relayed way in.
//
// `peers` is a JSON array of {ws, wt, ips}: the proxy's WebSocket URL, its
// WebTransport URL (may be empty), and its addresses.
let peerProxies = new Map();
function setPeers(peers) {
    const map = new Map();
    for (const peer of JSON.parse(peers)) {
        for (const ip of peer.ips) {
            try {
                map.set(normalizeIp(ip), {ws: peer.ws, wt: peer.wt || ""});
            } catch (err) {
                console.log("emsocket: bad peer proxy address " + ip + ": " + err);
            }
        }
    }
    peerProxies = map;
}
self.setPeers = setPeers;

// One spelling for every address, so that "::ffff:1.2.3.4" and "1.2.3.4" are
// the same peer, as are any two ways of writing an IPv6 address.
function normalizeIp(ip) {
    return inet6_ntop(new Uint8Array(inet6_pton(ip)));
}

// The proxy at `ip`, if it is one of the peer proxies.
function peerProxyAt(ip) {
    if (peerProxies.size === 0) {
        return null;
    }
    try {
        return peerProxies.get(normalizeIp(ip)) || null;
    } catch (err) {
        return null;
    }
}

// How long a first WebTransport attempt may go without an answer from the
// proxy before WebSocket is used instead.
const WT_PROBE_TIMEOUT_MS = 3000;

// Whether WebTransport is used. 'unknown' until a first attempt hears back
// from the proxy, which makes it 'wt', or fails or times out, which makes it
// 'ws'. Once decided, it stays decided for the life of this instance.
let wtState = 'ws';
// Channels whose WebTransport attempt is waiting on that decision.
const wtProbes = new Set();

function wtDecide(state) {
    if (wtState !== 'unknown') {
        return;
    }
    wtState = state;
    console.log("emsocket: using " + (state === 'wt' ? "WebTransport" : "WebSocket"));
    const probes = Array.from(wtProbes);
    wtProbes.clear();
    for (const channel of probes) {
        channel._probeDone(state);
    }
}

function toArrayBuffer(u8) {
    return u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
}

// Proxy connection over a WebSocket. A command and its response are each a
// text message, and data travels in binary messages.
class WsTransport {
    constructor(url) {
        this.onopen = this.onmessage = this.onclose = null;
        const ws = new WebSocket(url);
        this.ws = ws;
        ws.binaryType = "arraybuffer";
        ws.onopen = () => { this.onopen(); };
        ws.onerror = ws.onclose = () => { this._closed(); };
        ws.onmessage = (e) => { this.onmessage(e.data); };
    }

    sendCommand(cmd) {
        this.ws.send(cmd);
    }

    sendData(data, datagram) {
        this.ws.send(data);
    }

    startData() {
    }

    _closed() {
        const cb = this.onclose;
        this.close();
        if (cb) {
            cb();
        }
    }

    close() {
        this.onopen = this.onmessage = this.onclose = null;
        const ws = this.ws;
        if (ws) {
            this.ws = null;
            ws.onopen = ws.onerror = ws.onclose = ws.onmessage = null;
            ws.close();
        }
    }
}

// Proxy connection over a WebTransport session, which carries a single
// bidirectional stream. Commands and their responses are lines on that
// stream. After that, a bound (UDP) link carries its traffic in datagrams,
// and a TCP link carries its bytes on the stream.
const WT_MAX_EARLY_DATAGRAMS = 64;
class WtTransport {
    constructor(url) {
        this.onopen = this.onmessage = this.onclose = null;
        this.dead = false;
        this.lineMode = true;
        this.lineBuf = new Uint8Array(0);
        // Datagrams that beat the response to BIND, held until it is read.
        this.earlyDatagrams = [];
        this.writer = null;
        this.dgWriter = null;
        this.wt = new WebTransport(url);
        this.wt.closed.then(() => this._closed(), () => this._closed());
        this._run();
    }

    async _run() {
        try {
            await this.wt.ready;
            if (this.dead) return;
            const stream = await this.wt.createBidirectionalStream();
            if (this.dead) return;
            this.writer = stream.writable.getWriter();
            this.dgWriter = this.wt.datagrams.writable.getWriter();
            this._readDatagrams();
            this.onopen();
            await this._readStream(stream.readable.getReader());
        } catch (err) {
            if (!this.dead) {
                console.log("WtTransport: " + err);
            }
        }
        this._closed();
    }

    async _readStream(reader) {
        while (!this.dead) {
            const {value, done} = await reader.read();
            if (done || this.dead) {
                return;
            }
            if (!this.lineMode) {
                this.onmessage(toArrayBuffer(value));
                continue;
            }
            const buf = new Uint8Array(this.lineBuf.length + value.length);
            buf.set(this.lineBuf);
            buf.set(value, this.lineBuf.length);
            let start = 0;
            while (this.lineMode && !this.dead) {
                const nl = buf.indexOf(10, start);
                if (nl === -1) {
                    break;
                }
                const line = new TextDecoder().decode(buf.subarray(start, nl));
                start = nl + 1;
                this.onmessage(line);
            }
            if (this.dead) {
                return;
            }
            this.lineBuf = buf.slice(start);
            if (!this.lineMode) {
                this._flushEarly();
            }
        }
    }

    // Once out of line mode, whatever was read past the last response is
    // data, and so are datagrams that arrived ahead of it.
    _flushEarly() {
        const rest = this.lineBuf;
        this.lineBuf = new Uint8Array(0);
        if (rest.length > 0) {
            this.onmessage(toArrayBuffer(rest));
        }
        const early = this.earlyDatagrams;
        this.earlyDatagrams = [];
        for (const dg of early) {
            if (this.dead) return;
            this.onmessage(dg);
        }
    }

    async _readDatagrams() {
        try {
            const reader = this.wt.datagrams.readable.getReader();
            while (!this.dead) {
                const {value, done} = await reader.read();
                if (done || this.dead) {
                    return;
                }
                const dg = toArrayBuffer(value);
                if (this.lineMode) {
                    if (this.earlyDatagrams.length < WT_MAX_EARLY_DATAGRAMS) {
                        this.earlyDatagrams.push(dg);
                    }
                } else {
                    this.onmessage(dg);
                }
            }
        } catch (err) {
            // The session going away ends this, and _run reports it.
        }
    }

    sendCommand(cmd) {
        this.writer.write(new TextEncoder().encode(cmd + "\n")).catch(() => { });
    }

    sendData(data, datagram) {
        const w = datagram ? this.dgWriter : this.writer;
        // A datagram that can not be sent is lost, as UDP would lose it. A
        // stream that can not be written to is closing, which _run reports.
        w.write(data).catch(() => { });
    }

    // Called from within onmessage, on the response that ends line mode.
    startData() {
        this.lineMode = false;
    }

    _closed() {
        if (this.dead) return;
        const cb = this.onclose;
        this.close();
        if (cb) {
            cb();
        }
    }

    close() {
        if (this.dead) return;
        this.dead = true;
        this.onopen = this.onmessage = this.onclose = null;
        try {
            this.wt.close();
        } catch (err) {
            // Already closed.
        }
    }
}

// A connection to the proxy, over WebTransport when that works and WebSocket
// otherwise.
//
// While it is not yet known whether WebTransport works, a channel tries it
// first. If the proxy answers over it, it is used from then on. If the
// attempt fails, or the proxy has not answered within WT_PROBE_TIMEOUT_MS,
// WebSocket is used from then on, and every channel still waiting on its
// first answer starts over on WebSocket. Starting over calls onopen again,
// so the request is sent again on the new connection.
//
// onmessage receives a string for a command response, and an ArrayBuffer for
// data. onclose is called once, when the connection is lost.
//
// For a DirectRoute, `urls` ({ws, wt}) specifies the other proxy to connect
// to. It uses the same protocol (ws or wt) that was previously decided upon.
class ProxyChannel {
    constructor(urls = null) {
        this.onopen = this.onmessage = this.onclose = null;
        this.home = !urls;
        this.urls = urls || {ws: proxyUrl, wt: proxyWtUrl};
        this.transport = null;
        this.kind = null;
        this.probeTimer = null;
        this.dead = false;
        let kind;
        if (this.home) {
            kind = (wtState === 'ws') ? 'ws' : 'wt';
        } else {
            kind = (wtState === 'wt' && this.urls.wt) ? 'wt' : 'ws';
        }
        this._connect(kind);
    }

    _connect(kind) {
        let t;
        try {
            t = (kind === 'wt') ? new WtTransport(this.urls.wt) : new WsTransport(this.urls.ws);
        } catch (err) {
            console.log("ProxyChannel: " + err);
            if (kind === 'wt') {
                if (this.home) {
                    wtDecide('ws');
                }
                this._connect('ws');
            } else {
                setTimeout(() => this._closed(), 0);
            }
            return;
        }
        this.transport = t;
        this.kind = kind;
        t.onopen = () => {
            if (this.onopen) this.onopen();
        };
        t.onmessage = (data) => {
            if (kind === 'wt' && typeof data === 'string') {
                // The proxy answered.
                wtDecide('wt');
            }
            if (this.onmessage) this.onmessage(data);
        };
        t.onclose = () => {
            if (wtProbes.has(this)) {
                // Failed before the proxy answered, which restarts this
                // channel on WebSocket.
                this.transport = null;
                wtDecide('ws');
                return;
            }
            this._closed();
        };
        if (kind === 'wt' && wtState === 'unknown' && this.home) {
            wtProbes.add(this);
            this.probeTimer = setTimeout(() => {
                this.probeTimer = null;
                console.log("ProxyChannel: no answer over WebTransport");
                wtDecide('ws');
            }, WT_PROBE_TIMEOUT_MS);
        }
    }

    // Called once whether WebTransport works has been decided, on each
    // channel that was waiting on it.
    _probeDone(state) {
        if (this.probeTimer) {
            clearTimeout(this.probeTimer);
            this.probeTimer = null;
        }
        if (this.dead || state === 'wt') {
            return;
        }
        if (this.transport) {
            this.transport.close();
            this.transport = null;
        }
        this._connect('ws');
    }

    sendCommand(cmd) {
        this.transport.sendCommand(cmd);
    }

    // `datagram` asks for unreliable delivery, where the transport has it.
    sendData(data, datagram) {
        this.transport.sendData(data, datagram);
    }

    // Must be called from onmessage, on the response after which everything
    // received is data.
    startData() {
        this.transport.startData();
    }

    _closed() {
        if (this.dead) return;
        const cb = this.onclose;
        this.close();
        if (cb) {
            cb();
        }
    }

    close() {
        if (this.dead) return;
        this.dead = true;
        this.onopen = this.onmessage = this.onclose = null;
        wtProbes.delete(this);
        if (this.probeTimer) {
            clearTimeout(this.probeTimer);
            this.probeTimer = null;
        }
        if (this.transport) {
            this.transport.close();
            this.transport = null;
        }
    }
}
self.ProxyChannel = ProxyChannel;

// Maximum number of datagrams held while a DirectRoute waits for DIAL OK.
// Anything past this is dropped.
const DIRECT_MAX_EARLY = 64;

// A connection straight to a peer proxy using DIAL.
class DirectRoute {
    constructor(urls, ip, port, ondata) {
        this.label = `${ip} port ${port}`;
        this.ready = false;
        this.dead = false;
        this.early = [];
        const ch = new ProxyChannel(urls);
        this.channel = ch;
        ch.onopen = () => { ch.sendCommand(`DIAL ${port}`); };
        ch.onclose = () => { this._fail("connection lost"); };
        ch.onmessage = (data) => {
            if (this.ready) {
                if (data instanceof ArrayBuffer) {
                    ondata(data);
                }
                return;
            }
            if (data !== 'DIAL OK') {
                this._fail(data === 'DIAL FAILED' ? "nothing open there" : "bad answer to DIAL");
                return;
            }
            this.ready = true;
            ch.startData();
            const early = this.early;
            this.early = [];
            for (const dg of early) {
                ch.sendData(dg, true);
            }
        };
    }

    send(data) {
        if (this.dead) {
            return;
        }
        if (this.ready) {
            this.channel.sendData(data, true);
        } else if (this.early.length < DIRECT_MAX_EARLY) {
            this.early.push(data);
        }
    }

    _fail(why) {
        if (this.dead) {
            return;
        }
        console.log(`DirectRoute ${this.label}: ${why}`);
        this.close();
    }

    close() {
        this.dead = true;
        this.early = [];
        if (this.channel) {
            const ch = this.channel;
            this.channel = null;
            ch.close();
        }
    }
}

// The address this instance was given, the passcode that lets it bind ports
// on that address, and the join code that opens it to the internet.
// The passcode stays in this worker and remains private.
self.assignment = null;
let assignmentPending = null;

// Asks the proxy for an address. Requests made while one is in flight share
// the answer, so an instance only ever holds one assignment.
function requestAssignment() {
    if (self.assignment) {
        return Promise.resolve(self.assignment);
    }
    if (assignmentPending) {
        return assignmentPending;
    }
    assignmentPending = new Promise((resolve, reject) => {
        const ch = new ProxyChannel();
        let settled = false;
        const settle = (assignment, err) => {
            if (settled) {
                return;
            }
            settled = true;
            assignmentPending = null;
            ch.close();
            if (assignment) {
                self.assignment = assignment;
                resolve(assignment);
            } else {
                reject(err);
            }
        };
        ch.onopen = () => { ch.sendCommand('NEWADDR'); };
        ch.onclose = () => { settle(null, new Error("Proxy closed before answering")); };
        ch.onmessage = (data) => {
            const parts = (typeof data === 'string') ? data.split(' ') : [];
            if (parts.length !== 4 || parts[0] !== 'ADDR') {
                settle(null, new Error("Invalid response to NEWADDR"));
                return;
            }
            settle({address: parts[1], passcode: parts[2], joincode: parts[3]}, null);
        };
    });
    return assignmentPending;
}
self.requestAssignment = requestAssignment;

// Called when the proxy refuses a bind, which means the assignment it was
// made with is gone: it expired, or the proxy was restarted.
function invalidateAssignment(stale) {
    if (self.assignment && stale && self.assignment.passcode === stale.passcode) {
        self.assignment = null;
    }
}
self.invalidateAssignment = invalidateAssignment;

// Network type token used in proxy requests, from an address literal.
// Only IPv6 literals contain a colon.
function ipFamily(ip) {
    return ip.indexOf(':') === -1 ? 'IPV4' : 'IPV6';
}
self.ipFamily = ipFamily;

// An IPv6 address literal as 16 bytes. Handles :: compression and the
// trailing IPv4 form, as inet_pton(AF_INET6) does.
function inet6_pton(ip) {
    if (ipFamily(ip) === 'IPV4') {
        // A peer out on the IPv4 internet travels as ::ffff:1.2.3.4
        ip = '::ffff:' + ip;
    }
    // A zone index means nothing here.
    const zone = ip.indexOf('%');
    if (zone !== -1) {
        ip = ip.slice(0, zone);
    }
    // Fold a trailing dotted-quad into the two groups it stands for.
    const lastColon = ip.lastIndexOf(':');
    const tail = ip.slice(lastColon + 1);
    if (tail.indexOf('.') !== -1) {
        const quad = tail.split('.');
        if (quad.length !== 4) {
            throw new Error("Invalid IPv6 address: " + ip);
        }
        const b = quad.map((part) => {
            const v = Number(part);
            if (!/^[0-9]{1,3}$/.test(part) || v > 255) {
                throw new Error("Invalid IPv6 address: " + ip);
            }
            return v;
        });
        ip = ip.slice(0, lastColon + 1) +
             ((b[0] << 8) | b[1]).toString(16) + ':' +
             ((b[2] << 8) | b[3]).toString(16);
    }
    const halves = ip.split('::');
    if (halves.length > 2) {
        throw new Error("Invalid IPv6 address: " + ip);
    }
    const head = halves[0] ? halves[0].split(':') : [];
    let groups;
    if (halves.length === 1) {
        groups = head;
    } else {
        const rest = halves[1] ? halves[1].split(':') : [];
        const missing = 8 - head.length - rest.length;
        if (missing < 1) {
            throw new Error("Invalid IPv6 address: " + ip);
        }
        groups = head.concat(new Array(missing).fill('0'), rest);
    }
    if (groups.length !== 8) {
        throw new Error("Invalid IPv6 address: " + ip);
    }
    const ret = new ArrayBuffer(16);
    const view = new DataView(ret);
    for (let i = 0; i < 8; i++) {
        if (!/^[0-9a-fA-F]{1,4}$/.test(groups[i])) {
            throw new Error("Invalid IPv6 address: " + ip);
        }
        view.setUint16(2 * i, parseInt(groups[i], 16));
    }
    return ret;
}
self.inet6_pton = inet6_pton;

// 16 bytes as an IPv6 address literal, compressing the longest run of zero
// groups the way RFC 5952 asks for.
function inet6_ntop(bytes) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, 16);
    const groups = [];
    for (let i = 0; i < 8; i++) {
        groups.push(view.getUint16(2 * i));
    }
    let bestStart = -1;
    let bestLen = 0;
    let start = -1;
    for (let i = 0; i < 8; i++) {
        if (groups[i] !== 0) {
            start = -1;
            continue;
        }
        if (start === -1) {
            start = i;
        }
        if (i - start + 1 > bestLen) {
            bestStart = start;
            bestLen = i - start + 1;
        }
    }
    if (bestLen === 5 && bestStart === 0 && groups[5] === 0xffff) {
        // An IPv4-mapped address is handed back as the IPv4 address it
        // stands for, so that nothing above here has to know about mapping.
        const b = new Uint8Array(bytes.buffer, bytes.byteOffset + 12, 4);
        return `${b[0]}.${b[1]}.${b[2]}.${b[3]}`;
    }
    const hex = groups.map((g) => g.toString(16));
    if (bestLen < 2) {
        return hex.join(':');
    }
    return hex.slice(0, bestStart).join(':') + '::' + hex.slice(bestStart + bestLen).join(':');
}
self.inet6_ntop = inet6_ntop;

self.EP_MAGIC = 0x778B4CF6;
self.EP_HEADER_LEN = 24;

// Data on a bound link is encapsulated with a 24 byte header.
// Magic      - 4 bytes EP_MAGIC
// Address    - 16 bytes, the other end of the datagram
// Port       - 2 bytes
// Packet Len - 2 bytes
function unencapsulate(data) {
    if (!(data instanceof ArrayBuffer)) {
        throw new Error("Received text over encapsulated channel");
    }
    if (data.byteLength < EP_HEADER_LEN) {
        throw new Error("Encapsulated header not present (short message)");
    }
    const view = new DataView(data);
    const magic = view.getUint32(0);
    if (magic != EP_MAGIC) {
        throw new Error("Encapsulated packet header corrupted");
    }
    const src_ip = inet6_ntop(new Uint8Array(data, 4, 16));
    const src_port = view.getUint16(20);
    const pktlen = view.getUint16(22);
    if (data.byteLength != EP_HEADER_LEN + pktlen) {
        throw new Error("Invalid encapsulated packet length");
    }
    return [src_ip, src_port, data.slice(EP_HEADER_LEN)];
}
self.unencapsulate = unencapsulate;

function encapsulate(dest_ip, dest_port, data) {
    const edata = new ArrayBuffer(EP_HEADER_LEN + data.byteLength);
    const view = new DataView(edata);
    view.setUint32(0, EP_MAGIC);
    (new Uint8Array(edata, 4, 16)).set(new Uint8Array(inet6_pton(dest_ip)));
    view.setUint16(20, dest_port);
    view.setUint16(22, data.byteLength);
    (new Uint8Array(edata, EP_HEADER_LEN)).set(data);
    return edata;
}
self.encapsulate = encapsulate;

class ProxyLink {
    constructor(bind_port, udp) {
        this.bind_port = bind_port;
        this.udp = udp;
        this.onopen = null;
        this.onerror = null;
        this.onclose = null;
        this.onmessage = null;
        this.expectHandshake = null;
        this.userEnabled = false;
        this.userBuffer = [];
        this.index = ProxyLink.links.length;
        ProxyLink.links.push(this);
        this.channel = null;
        this.activated = false;
        this.dead = false;
        // Every UDP socket is bound on this instance's own address, so its
        // traffic carries the address of the other end. TCP reaches only the
        // proxy's own services, which are asked for by name.
        this.encapsulated = udp;
        this.assignment = null;
        this.rebound = false;
        this.receive_info = null;
        // DirectRoutes to peer proxies, by "ip|port", made as they are first
        // sent to.
        this.direct = new Map();
        if (this.encapsulated) {
            this._activate();
        }
    }

    connect(ip, port) {
        if (this.udp)
            throw new Error('ProxyLink: connect() called on udp socket');
        this.connect_info = [ip, port];
        this._activate();
    }

    async _activate() {
        if (this.activated)
            throw new Error('ProxyLink activated twice');
        this.activated = true;
        if (this.encapsulated) {
            // Nothing can be bound before this instance has an address.
            try {
                this.assignment = await requestAssignment();
            } catch (err) {
                console.log("ProxyLink: no address assigned: " + err);
                this._close();
                return;
            }
            if (this.dead) {
                return;
            }
        }
        const channel = new ProxyChannel();
        this.channel = channel;
        channel.onopen = this.handleOpen.bind(this);
        channel.onclose = this.handleClose.bind(this);
        channel.onmessage = this.handleMessage.bind(this);
    }

    handleOpen() {
        var req;
        // Send proxy request
        if (this.encapsulated) {
            req = `BIND ${this.assignment.passcode} UDP ${this.bind_port}`;
            this.expectHandshake = 'BIND OK';
        } else {
            const [ip, port] = this.connect_info;
            req = `PROXY ${ipFamily(ip)} TCP ${ip} ${port}`;
            this.expectHandshake = 'PROXY OK';
        }
        this.channel.sendCommand(req);
    }

    handleClose() {
        this._close();
    }

    handleMessage(data) {
        try {
            this._handleMessage(data);
        } catch (err) {
            console.log("ProxyLink javascript exception");
            console.log(err);
            this._close();
        }
    }

    _handleMessage(data) {
        if (!this.userEnabled) {
            // Waiting for proxy auth message
            if (!this.expectHandshake) {
                throw new Error("Invalid message before proxy request");
            }
            if (data === 'BIND FAILED' && !this.rebound) {
                // The assignment is gone. Take a new address and bind again
                // on this same connection, which the proxy left open for it.
                this.rebound = true;
                invalidateAssignment(this.assignment);
                requestAssignment().then((assignment) => {
                    if (this.dead) {
                        return;
                    }
                    this.assignment = assignment;
                    this.handleOpen();
                }).catch((err) => {
                    console.log("ProxyLink: no address assigned: " + err);
                    this._close();
                });
                return;
            }
            if (data != this.expectHandshake) {
                throw new Error("Invalid handshake response");
            }
            this._enable();
            this.onopen();
            return;
        }
        if (this.encapsulated) {
            const [src_ip, src_port, rdata] = unencapsulate(data);
            this.onmessage(rdata, src_ip, src_port);
        } else {
            const [src_ip, src_port] = this.connect_info;
            this.onmessage(data, src_ip, src_port);
        }
    }

    sendto(data, ip, port) {
        if (this.dead) return;
        if (this.encapsulated) {
            const peer = peerProxyAt(ip);
            if (peer) {
                this._sendDirect(peer, data, ip, port);
                return;
            }
        }
        if (!this.activated) {
            this.connect_info = [ip, port];
            this._activate();
        }
        if (this.encapsulated) {
            const edata = encapsulate(ip, port, data);
            this._send(edata);
        } else {
            if (this.connect_info[0] !== ip || this.connect_info[1] !== port) {
                throw new Error('ProxyLink: Address mismatch on non-encapsulated link');
            }
            this._send(data);
        }
    }

    // A datagram for an open port on a peer proxy. Replies are handed up as
    // coming from exactly where it was sent, so Luanti can not tell this
    // apart from any other UDP peer.
    _sendDirect(peer, data, ip, port) {
        const key = `${ip}|${port}`;
        let route = this.direct.get(key);
        if (!route) {
            route = new DirectRoute(peer, ip, port, (rdata) => {
                if (this.onmessage) {
                    this.onmessage(rdata, ip, port);
                }
            });
            this.direct.set(key, route);
        }
        // Copied for the same reason as in _send().
        route.send(new Uint8Array(data));
    }

    send(data) {
        if (this.dead) return;
        if (!this.activated) {
            throw new Error('ProxyLink: send before connect');
        }
        if (this.encapsulated) {
            throw new Error('ProxyLink: Encapsulated send not supported');
        }
        this._send(data);
    }

    _send(data) {
        if (typeof data !== 'string') {
            // If this copy isn't done, send fails with:
            //   "The provided ArrayBufferView value must not be shared."
            data = new Uint8Array(data);
        }
        if (this.userEnabled) {
            this.channel.sendData(data, this.encapsulated);
        } else {
            this.userBuffer.push(data);
        }
    }

    _enable() {
        this.userEnabled = true;
        this.channel.startData();
        for (const data of this.userBuffer) {
            this.channel.sendData(data, this.encapsulated);
        }
        this.userBuffer = null;
    }

    // Call this internally to dispatch the onclose callback but leave
    // this link on the list.
    _close() {
        this.dead = true;
        for (const route of this.direct.values()) {
            route.close();
        }
        this.direct.clear();
        const channel = this.channel;
        if (channel) {
            this.channel = null;
            channel.close();
        }
        if (this.onclose) {
            this.onclose();
        }
    }

    // This should only be called externally, because it does not
    // invoke onclose(), and immediately removes this link from the list.
    close() {
        this.onopen = null;
        this.onerror = null;
        this.onclose = null;
        this.onmessage = null;
        this._close();
        delete ProxyLink.links[this.index];
    }

    static get(index) {
        return ProxyLink.links[index];
    }
}
self.ProxyLink = ProxyLink;
// minify can't handle inline static members, so declare it here.
self.ProxyLink.links = [null]; // 0 considered an invalid index
