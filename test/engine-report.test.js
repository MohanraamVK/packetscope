const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const Core = require('../src/core.js');
global.Core = Core;
global.Report = require('../src/report.js');
const Engine = require('../src/engine.js');
const Report = global.Report;

const load = f => { const b = readFileSync(join(__dirname, '../samples', f)); return b.buffer.slice(b.byteOffset, b.byteOffset + b.length); };
const latin1 = u8 => Buffer.from(u8).toString('latin1');

test('engine returns light display columns and keeps packets inside', () => {
  const r = Engine.load(load('demo.pcap'), 'demo.pcap');
  assert.equal(r.n, 160);
  assert.equal(r.info.split('\n').length, 160);
  assert.ok(r.rel instanceof Float64Array && r.flag instanceof Uint8Array);
  assert.ok(!('frames' in r.insights[0]) && r.insights[0].nframes > 0);
  assert.ok(!r.digest.includes('camera123'));
});

test('engine answers filters, packets and streams', () => {
  Engine.load(load('demo.pcap'), 'demo.pcap');
  assert.equal(Engine.filter('finding==1').length, 8);
  assert.equal(Engine.filter('').length, 160);
  assert.throws(() => Engine.filter('nonsense'));
  const p = Engine.packet(37);
  assert.equal(p.no, 38);
  assert.ok(p.layers.some(l => l.name === 'HTTP'));
  assert.ok(p.findings.length >= 1);
  const s = Engine.stream(p.conv);
  assert.match(s.segs.map(x => x.text).join(''), /GET \/snapshot\.jpg/);
});

test('PDF report is a well-formed file with the findings and no passwords', () => {
  Engine.load(load('demo.pcap'), 'demo.pcap');
  const pdf = Engine.pdf('### In one sentence\nAn attacker scanned the camera.');
  const s = latin1(pdf);
  assert.ok(s.startsWith('%PDF-1.4'));
  assert.ok(s.trimEnd().endsWith('%%EOF'));
  // every xref offset must point at its object
  const xref = +s.match(/startxref\n(\d+)/)[1];
  const offs = s.slice(xref).split('\n').slice(3).filter(l => / n $/.test(l)).map(l => +l.slice(0, 10));
  offs.forEach((o, i) => assert.ok(s.startsWith(`${i + 1} 0 obj`, o), `object ${i + 1}`));
  assert.match(s, /Port scan/);
  assert.match(s, /AI analysis/);
  for (const secret of ['camera123', 'letmein2026', 'Summer2026!']) assert.ok(!s.includes(secret), secret);
});

test('text wrapping respects the line width', () => {
  const lines = Report.wrap('The quick brown fox jumps over the lazy dog '.repeat(8), 'F1', 10, 200);
  assert.ok(lines.length > 3);
  lines.forEach(l => assert.ok(Report.width(l, 'F1', 10) <= 200.01));
  assert.equal(Report.enc('a → b • c ⇄ d'), 'a -> b \x95 c <-> d');
});
