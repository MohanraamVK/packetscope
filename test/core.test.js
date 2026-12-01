const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const Core = require('../src/core.js');

const load = f => { const b = readFileSync(join(__dirname, '../samples', f)); return b.buffer.slice(b.byteOffset, b.byteOffset + b.length); };
const cap = Core.analyze(Core.parseCapture(load('demo.pcap')).packets);
const count = f => cap.packets.filter(Core.compile(f)).length;

test('reads pcap and pcapng into the same packets', () => {
  const ng = Core.parseCapture(load('demo.pcapng'));
  assert.equal(ng.format, 'pcapng');
  assert.equal(ng.packets.length, cap.packets.length);
  assert.equal(cap.packets.filter(p => p.malformed).length, 0);
});

test('rejects files that are not captures', () => {
  assert.throws(() => Core.parseCapture(new TextEncoder().encode('hello world, not a capture at all').buffer), /not a pcap/);
});

test('dissects DNS, TLS SNI and HTTP', () => {
  const dns = cap.packets.find(p => p.dns && p.dns.qr);
  assert.equal(dns.dns.ans[0].val, '129.16.71.10');
  assert.ok(cap.packets.some(p => p.tls && p.tls.sni === 'api.github.com'));
  assert.ok(cap.packets.some(p => p.http && p.http.method === 'POST' && p.http.uri === '/login'));
});

test('uses relative TCP sequence numbers', () => {
  const syn = cap.packets.find(p => p.tcp && p.tcp.fs.join() === 'SYN');
  assert.match(syn.info, /Seq=0/);
});

test('finds every planted attack', () => {
  const kinds = cap.insights.map(x => x.kind).sort();
  assert.deepEqual(kinds, ['arp', 'creds', 'dnstunnel', 'plain', 'scan']);
  const scan = cap.insights.find(x => x.kind === 'scan');
  assert.match(scan.title, /28 ports/);
  const creds = cap.insights.find(x => x.kind === 'creds').creds;
  assert.deepEqual(creds.map(c => c.user), ['admin', 'mohan', 'backup']);
  assert.ok(creds.every(c => !c.masked.includes(c.secret.slice(1, -1))));
});

test('display filters', () => {
  assert.equal(count('dns'), 24);
  assert.equal(count('http && ip.addr==192.168.1.10'), 4);
  assert.equal(count('tls.sni contains github'), 1);
  assert.equal(count('frame.number in {1 2 3}'), 3);
  assert.equal(count('ip.src==192.168.1.66 && tcp.flags.syn==1'), 28);
  assert.ok(count('ip.addr==192.168.1.0/24') > 100);
  for (const bad of ['tcp.port==', 'nonsense', '(tcp', 'tcp ===']) assert.throws(() => Core.compile(bad));
});

test('AI digest carries the findings but never a password', () => {
  const d = Core.summarize(cap, 'demo.pcap');
  assert.match(d, /Port scan/);
  assert.match(d, /exfil-cdn\.net/);
  for (const secret of ['camera123', 'letmein2026', 'Summer2026!']) assert.ok(!d.includes(secret), secret);
  assert.ok(d.length < 15000);
});

test('plain-English explanations', () => {
  assert.match(Core.explain(cap.packets[0]), /Who has 192\.168\.1\.1/);
  assert.match(Core.explain(cap.packets[2]), /www\.chalmers\.se/);
});
