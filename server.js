// gkvc backend: serves the page and fetches websites for it server-side (no CORS limits).
// Zero dependencies. Works on Node 10 and newer.
//   node server.js            -> http://localhost:3000
// Optional env vars:  PORT, ACCESS_KEY (if set, /fetch requires the key)

const http = require('http');
const https = require('https');
const zlib = require('zlib');
const fs = require('fs');
const path = require('path');
const net = require('net');
const dns = require('dns');
const util = require('util');

const dnsLookup = util.promisify(dns.lookup);
const PORT = process.env.PORT || 3000;
const ACCESS_KEY = process.env.ACCESS_KEY || '';
const MAX_BYTES = 8 * 1024 * 1024;
const MAX_REDIRECTS = 6;

const CHROME_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';
// Google serves its simple no-JavaScript results page to text-browser user agents.
const TEXT_UA = 'Lynx/2.8.9rel.1 libwww-FM/2.14 SSL-MM/1.4.1 OpenSSL/3.0.0';

function err(status, message) {
    const e = new Error(message);
    e.status = status;
    return e;
}

function isPrivateIP(ip) {
    if (net.isIPv4(ip)) {
        const p = ip.split('.').map(Number);
        const a = p[0], b = p[1];
        return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) ||
               (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
               (a === 100 && b >= 64 && b <= 127) || a >= 224;
    }
    if (net.isIPv6(ip)) {
        const x = ip.toLowerCase();
        if (x === '::1' || x === '::') return true;
        if (x.startsWith('fc') || x.startsWith('fd') || x.startsWith('fe80')) return true;
        const m = x.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
        return m ? isPrivateIP(m[1]) : false;
    }
    return true;
}

// Resolve the host and refuse internal addresses. Returns the validated address so the
// request can be pinned to it (prevents DNS-rebinding tricks).
async function resolvePublic(u) {
    if (u.protocol !== 'http:' && u.protocol !== 'https:') throw err(400, 'Only http(s) URLs are allowed');
    const host = u.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(host)) {
        if (isPrivateIP(host)) throw err(403, 'Blocked address');
        return { address: host, family: net.isIP(host) };
    }
    let addrs;
    try { addrs = await dnsLookup(host, { all: true }); } catch (_) { throw err(502, 'Could not resolve ' + host); }
    if (!addrs.length || addrs.some(function (a) { return isPrivateIP(a.address); })) throw err(403, 'Blocked address');
    return addrs[0];
}

function requestOnce(u, headers, pinned) {
    return new Promise(function (resolve, reject) {
        const lib = u.protocol === 'https:' ? https : http;
        const req = lib.request({
            protocol: u.protocol,
            hostname: u.hostname.replace(/^\[|\]$/g, ''),
            port: u.port || undefined,
            path: u.pathname + u.search,
            method: 'GET',
            headers: headers,
            timeout: 15000,
            lookup: function (hostname, opts, cb) {
                if (typeof opts === 'function') cb = opts;
                if (opts && opts.all) cb(null, [{ address: pinned.address, family: pinned.family }]);
                else cb(null, pinned.address, pinned.family);
            },
        }, resolve);
        req.on('timeout', function () { req.destroy(new Error('timeout')); });
        req.on('error', reject);
        req.end();
    });
}

function readCapped(stream) {
    return new Promise(function (resolve, reject) {
        const chunks = [];
        let total = 0;
        stream.on('data', function (c) {
            total += c.length;
            if (total > MAX_BYTES) { stream.destroy(); return reject(err(413, 'Response too large')); }
            chunks.push(c);
        });
        stream.on('end', function () { resolve(Buffer.concat(chunks)); });
        stream.on('error', reject);
    });
}

async function upstream(urlStr) {
    let u;
    try { u = new URL(urlStr); } catch (_) { throw err(400, 'Bad URL'); }
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
        const pinned = await resolvePublic(u);
        const isGoogle = /(^|\.)google\.[a-z.]+$/i.test(u.hostname);
        let up;
        try {
            up = await requestOnce(u, {
                'user-agent': isGoogle ? TEXT_UA : CHROME_UA,
                'accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'accept-language': 'en-US,en;q=0.9',
                'accept-encoding': 'gzip, deflate',
            }, pinned);
        } catch (e) {
            throw err(502, 'Upstream request failed: ' + (e.code || e.message));
        }
        const loc = up.headers.location;
        if (up.statusCode >= 300 && up.statusCode < 400 && loc) { up.resume(); u = new URL(loc, u); continue; }

        let stream = up;
        const enc = (up.headers['content-encoding'] || '').toLowerCase();
        if (enc === 'gzip') stream = up.pipe(zlib.createGunzip());
        else if (enc === 'deflate') stream = up.pipe(zlib.createInflate());
        up.on('error', function () {});
        let body;
        try { body = await readCapped(stream); } catch (e) { throw e.status ? e : err(502, 'Failed reading upstream response'); }
        return { up: up, body: body, finalUrl: u.href };
    }
    throw err(508, 'Too many redirects');
}

const CORS = {
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'x-key',
    'access-control-expose-headers': 'x-final-url, x-upstream-status',
};

function sendJSON(res, status, obj) {
    res.writeHead(status, Object.assign({ 'content-type': 'application/json' }, CORS));
    res.end(JSON.stringify(obj));
}

const server = http.createServer(async function (req, res) {
    try {
        const u = new URL(req.url, 'http://localhost');

        if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }

        if (u.pathname === '/health') return sendJSON(res, 200, { ok: true });

        if (u.pathname === '/fetch') {
            if (ACCESS_KEY && req.headers['x-key'] !== ACCESS_KEY) throw err(401, 'Access key required');
            const target = u.searchParams.get('url');
            if (!target) throw err(400, 'Missing url');
            const r = await upstream(target);
            res.writeHead(200, Object.assign({
                'content-type': r.up.headers['content-type'] || 'text/html; charset=utf-8',
                'x-final-url': r.finalUrl,
                'x-upstream-status': String(r.up.statusCode),
                'cache-control': 'no-store',
            }, CORS));
            return res.end(r.body);
        }

        if (u.pathname === '/' || u.pathname === '/index.html') {
            res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
            return res.end(fs.readFileSync(path.join(__dirname, 'index.html')));
        }

        throw err(404, 'Not found');
    } catch (e) {
        sendJSON(res, e.status || 500, { error: e.message });
    }
});

server.listen(PORT, function () {
    console.log('gkvc running on http://localhost:' + PORT + (ACCESS_KEY ? ' (access key required)' : ' (no access key set)'));
});
