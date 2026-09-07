// This code runs on a WebWorker wrapped inside a function body.
// To export a global symbol, assigned it through 'self'.
self.proxyUrl = "";
function setProxy(url) {
    self.proxyUrl = url;
    // An address is wanted as soon as there is a proxy to ask for one.
    requestAssignment().catch(() => { /* reported by whoever needs it */ });
}
self.setProxy = setProxy;

// The address this instance was given, the passcode that lets it bind ports
// on that address, and the join code that invites a desktop player in. The
// address and the join code are what a player shares to be joined. The
// passcode is not: it stays in this worker and goes no further.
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
        const ws = new WebSocket(proxyUrl);
        let settled = false;
        const settle = (assignment, err) => {
            if (settled) {
                return;
            }
            settled = true;
            assignmentPending = null;
            ws.onopen = ws.onerror = ws.onclose = ws.onmessage = null;
            ws.close();
            if (assignment) {
                self.assignment = assignment;
                resolve(assignment);
            } else {
                reject(err);
            }
        };
        ws.onopen = () => { ws.send('NEWADDR'); };
        ws.onerror = () => { settle(null, new Error("Proxy connection failed")); };
        ws.onclose = () => { settle(null, new Error("Proxy closed before answering")); };
        ws.onmessage = (e) => {
            const parts = (typeof e.data === 'string') ? e.data.split(' ') : [];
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
        this.ws = null;
        this.activated = false;
        this.dead = false;
        // Every UDP socket is bound on this instance's own address, so its
        // traffic carries the address of the other end. TCP reaches only the
        // proxy's own services, which are asked for by name.
        this.encapsulated = udp;
        this.assignment = null;
        this.rebound = false;
        this.receive_info = null;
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
        const ws = new WebSocket(proxyUrl);
        this.ws = ws;
        ws.binaryType = "arraybuffer";
        ws.onopen = this.handleOpen.bind(this);
        ws.onerror = this.handleError.bind(this);
        ws.onclose = this.handleClose.bind(this);
        ws.onmessage = this.handleMessage.bind(this);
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
        this.ws.send(req);
    }

    handleError() {
        if (this.onerror) {
            this.onerror();
        }
    }

    handleClose() {
        this._close();
    }

    handleMessage(e) {
        try {
            this._handleMessage(e);
        } catch (err) {
            console.log("ProxyLink javascript exception");
            console.log(err);
            this._close();
        }
    }

    _handleMessage(e) {
        const data = e.data;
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
            this.ws.send(data);
        } else {
            this.userBuffer.push(data);
        }
    }

    _enable() {
        this.userEnabled = true;
        for (const data of this.userBuffer) {
            this.ws.send(data);
        }
        this.userBuffer = null;
    }

    // Call this internally to dispatch the onclose callback but leave
    // this link on the list.
    _close() {
        this.dead = true;
        const ws = this.ws;
        if (ws) {
            ws.onopen = ws.onerror = ws.onclose = ws.onmessage = null;
            ws.close();
            this.ws = null;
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
