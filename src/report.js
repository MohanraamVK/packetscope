/* Packetscope report: builds a PDF of the findings with no libraries.
   It writes PDF 1.4 objects by hand using the three built-in fonts every PDF
   reader ships (Helvetica, Helvetica-Bold, Courier), so nothing is embedded
   and the file stays small. Pure function: works in the browser and in Node. */
const Report = (() => {
  'use strict';
  // Glyph widths (1/1000 em) for ASCII 32..126, from the standard Adobe metrics.
  const WH = [278,278,355,556,556,889,667,191,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,278,278,584,584,584,556,1015,667,667,722,722,667,611,778,722,278,500,667,556,833,722,778,667,778,722,667,611,722,667,944,667,667,611,278,278,278,469,556,333,556,556,500,556,556,278,556,556,222,222,500,222,833,556,556,556,556,333,500,278,556,500,722,500,500,500,334,260,334,584];
  const WB = [278,333,474,556,556,889,722,238,333,333,389,584,278,333,278,278,556,556,556,556,556,556,556,556,556,556,333,333,584,584,584,611,975,722,722,722,722,667,611,778,722,278,556,722,611,833,722,778,667,778,722,667,611,722,667,944,667,667,611,333,278,333,584,556,333,556,611,556,611,556,333,611,611,278,278,556,278,889,611,611,611,611,389,556,333,611,556,778,556,556,500,389,280,389,584];
  const WIN = { '•': 0x95, '–': 0x96, '—': 0x97, '…': 0x85, '‘': 0x91, '’': 0x92, '“': 0x93, '”': 0x94, '€': 0x80, '™': 0x99 };
  const EXTRA = { 0x95: 350, 0x96: 556, 0x97: 1000, 0x85: 1000, 0x91: 222, 0x92: 222, 0x93: 333, 0x94: 333, 0x80: 556, 0x99: 1000 };
  const C = { ink: [16, 19, 26], mute: [89, 97, 115], line: [222, 226, 233], panel: [244, 246, 249], pr: [11, 79, 138], prl: [214, 228, 243], cr: [193, 18, 31], crl: [251, 228, 230], amb: [138, 90, 0], ambl: [247, 236, 214], white: [255, 255, 255] };
  const SEV = { critical: ['Critical', C.cr, C.white], high: ['High', C.crl, C.cr], medium: ['Worth a look', C.ambl, C.amb], info: ['Note', C.prl, C.pr] };

  /* Turn any string into single-byte WinAnsi text the built-in fonts can show. */
  function enc(s) {
    let o = '';
    for (const ch of String(s == null ? '' : s)) {
      const c = ch.codePointAt(0);
      if (c >= 32 && c < 127) o += ch;
      else if (WIN[ch]) o += String.fromCharCode(WIN[ch]);
      else if (c >= 0xa0 && c <= 0xff) o += ch;
      else if (ch === '→') o += '->';
      else if (ch === '⇄' || ch === '↔') o += '<->';
      else if (ch === '\t' || ch === '\n' || ch === '\r') o += ' ';
      else o += '?';
    }
    return o;
  }
  const charW = (c, f) => f === 'F3' ? 600 : c >= 32 && c <= 126 ? (f === 'F2' ? WB : WH)[c - 32] : (EXTRA[c] || 556);
  function width(s, f, size) { let w = 0; for (let i = 0; i < s.length; i++) w += charW(s.charCodeAt(i), f); return w * size / 1000; }
  function wrap(str, f, size, max) {
    const words = enc(str).split(/ +/), out = []; let cur = '';
    for (let w of words) {
      const t = cur ? cur + ' ' + w : w;
      if (width(t, f, size) <= max) { cur = t; continue; }
      if (cur) out.push(cur);
      while (width(w, f, size) > max) { let k = w.length; while (k > 1 && width(w.slice(0, k), f, size) > max) k--; out.push(w.slice(0, k)); w = w.slice(k); }
      cur = w;
    }
    if (cur || !out.length) out.push(cur);
    return out;
  }
  function fit(s, f, size, max) {
    s = enc(s); if (width(s, f, size) <= max) return s;
    while (s.length > 1 && width(s + '\x85', f, size) > max) s = s.slice(0, -1);
    return s + '\x85';
  }
  const pdfStr = s => '(' + s.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)') + ')';
  const n2 = v => (Math.round(v * 100) / 100).toString();
  const rgb = c => c.map(v => n2(v / 255)).join(' ');
  const fmtB = n => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : n < 1073741824 ? (n / 1048576).toFixed(1) + ' MB' : (n / 1073741824).toFixed(2) + ' GB';
  const fmtDur = s => s < 1 ? Math.round(s * 1000) + ' ms' : s < 120 ? s.toFixed(2) + ' s' : s < 7200 ? (s / 60).toFixed(1) + ' min' : (s / 3600).toFixed(1) + ' h';
  const iso = t => t ? new Date(t * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC' : 'unknown';

  /* ---------- a tiny page-layout engine ---------- */
  function Doc() {
    const PW = 595.28, PH = 841.89, M = 50, TOP = PH - M, BOT = M + 30, CW = PW - 2 * M;
    const pages = []; let ops = null, y = TOP;
    const page = () => { ops = []; pages.push(ops); y = TOP; };
    const need = h => { if (!ops || y - h < BOT) page(); };
    const text = (s, x, yy, f = 'F1', size = 10, col = C.ink) => ops.push(`BT /${f} ${size} Tf ${rgb(col)} rg ${n2(x)} ${n2(yy)} Td ${pdfStr(s)} Tj ET`);
    const rect = (x, yy, w, h, col) => ops.push(`${rgb(col)} rg ${n2(x)} ${n2(yy)} ${n2(w)} ${n2(h)} re f`);
    const rule = (yy, col = C.line, w = 0.6) => ops.push(`${rgb(col)} RG ${w} w ${M} ${n2(yy)} m ${n2(M + CW)} ${n2(yy)} l S`);
    function para(s, o = {}) {
      const f = o.font || 'F1', size = o.size || 10, lead = o.lead || size * 1.42, ind = o.indent || 0, col = o.color || C.ink;
      const lines = wrap(s, f, size, CW - ind - (o.right || 0));
      lines.forEach((ln, i) => {
        need(lead);
        if (i === 0 && o.bullet) text('\x95', M + ind - 10, y - size, 'F1', size, o.bulletColor || C.mute);
        text(ln, M + ind, y - size, f, size, col); y -= lead;
      });
      y -= o.after == null ? 4 : o.after;
    }
    function labelled(label, s, o = {}) {
      need(30);
      text(enc(label), M + (o.indent || 0), y - 9, 'F2', 9, C.mute); y -= 13;
      para(s, { ...o, size: 10 });
    }
    function heading(s) {
      need(60); y -= 10;
      text(enc(s), M, y - 15, 'F2', 15, C.ink); y -= 22; rule(y, C.ink, 0.8); y -= 12;
    }
    function table(cols, rows, o = {}) {
      const size = o.size || 9, rh = size + 8, total = cols.reduce((a, c) => a + c.w, 0), sc = CW / total;
      const head = () => {
        need(rh * 2); rect(M, y - rh, CW, rh, C.panel);
        let x = M; cols.forEach(c => { const w = c.w * sc, t = fit(c.h, 'F2', size, w - 10); text(t, c.right ? x + w - 5 - width(t, 'F2', size) : x + 5, y - rh + 5, 'F2', size, C.ink); x += w; });
        y -= rh;
      };
      head();
      rows.forEach(r => {
        if (y - rh < BOT) { page(); head(); }
        let x = M;
        cols.forEach((c, i) => {
          const w = c.w * sc, f = c.font || 'F1';
          if (c.bar != null && typeof r[i] === 'number') { rect(x + 5, y - rh + 5, Math.max(1, (w - 10) * r[i]), size - 1, C.pr); }
          else { const t = fit(r[i], f, size, w - 10); text(t, c.right ? x + w - 5 - width(t, f, size) : x + 5, y - rh + 5, f, size, c.color || C.ink); }
          x += w;
        });
        y -= rh; rule(y);
      });
      y -= o.after == null ? 10 : o.after;
    }
    function pill(label, bg, fg, x, yy) { const w = width(label, 'F2', 8.5) + 12; rect(x, yy - 3, w, 13, bg); text(label, x + 6, yy, 'F2', 8.5, fg); return w; }
    function finish(meta) {
      const N = pages.length;
      pages.forEach((p, i) => {
        p.push(`${rgb(C.line)} RG 0.6 w ${M} ${M + 14} m ${n2(M + CW)} ${M + 14} l S`);
        p.push(`BT /F1 8 Tf ${rgb(C.mute)} rg ${M} ${M} Td ${pdfStr(fit('Packetscope report  •  ' + meta.file, 'F1', 8, CW - 80))} Tj ET`);
        const pg = `Page ${i + 1} of ${N}`;
        p.push(`BT /F1 8 Tf ${rgb(C.mute)} rg ${n2(M + CW - width(pg, 'F1', 8))} ${M} Td ${pdfStr(pg)} Tj ET`);
      });
      const objs = [];
      const add = s => { objs.push(s); return objs.length; };
      add('<< /Type /Catalog /Pages 2 0 R >>');
      add(null); // Pages, filled in below
      ['Helvetica', 'Helvetica-Bold', 'Courier'].forEach(b => add(`<< /Type /Font /Subtype /Type1 /BaseFont /${b} /Encoding /WinAnsiEncoding >>`));
      const d = meta.date, pad = v => String(v).padStart(2, '0');
      add(`<< /Title ${pdfStr(enc(meta.title))} /Producer (Packetscope) /Creator (Packetscope) /CreationDate (D:${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z) >>`);
      const kids = [];
      for (const p of pages) {
        const body = p.join('\n');
        const c = add(`<< /Length ${body.length} >>\nstream\n${body}\nendstream`);
        kids.push(add(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PW} ${PH}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${c} 0 R >>`));
      }
      objs[1] = `<< /Type /Pages /Kids [${kids.map(k => k + ' 0 R').join(' ')}] /Count ${kids.length} >>`;
      let out = '%PDF-1.4\n%\xe2\xe3\xcf\xd3\n'; const off = [];
      objs.forEach((o, i) => { off.push(out.length); out += `${i + 1} 0 obj\n${o}\nendobj\n`; });
      const xref = out.length;
      out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n` + off.map(o => String(o).padStart(10, '0') + ' 00000 n \n').join('');
      out += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R /Info 6 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
      const bytes = new Uint8Array(out.length);
      for (let i = 0; i < out.length; i++) bytes[i] = out.charCodeAt(i) & 255;
      return bytes;
    }
    return { M, CW, page, need, text, rect, rule, para, labelled, heading, table, pill, finish, get y() { return y; }, set y(v) { y = v; } };
  }

  function stripMd(t) {
    return String(t).split('\n').map(l => l.replace(/\*\*([^*]+)\*\*/g, '$1').replace(/`([^`]+)`/g, '$1')).map(l => l.trimEnd());
  }

  /* opts: { ai: string (optional AI write-up), date: Date } */
  function build(cap, file, opts = {}) {
    const date = opts.date || new Date(), d = Doc(), P = cap.packets;
    d.page();
    d.text(enc('Packetscope capture report'), d.M, d.y - 22, 'F2', 22, C.ink); d.y -= 32;
    d.para(file, { font: 'F3', size: 11, color: C.pr, after: 2 });
    d.para(`Generated ${iso(date.getTime() / 1000)}. Analysed entirely in the browser; passwords are masked in this report.`, { size: 9, color: C.mute, after: 14 });
    const hosts = cap.stats.hosts.length, sev = {};
    cap.insights.forEach(x => { sev[x.sev] = (sev[x.sev] || 0) + 1; });
    const facts = [['Packets', P.length.toLocaleString('en-US')], ['Duration', fmtDur(cap.duration)], ['Traffic', fmtB(cap.stats.bytes)], ['IP addresses', String(hosts)],
      ['Conversations', cap.convs.length.toLocaleString('en-US')], ['Format', cap.format || 'pcap'], ['Packets in findings', P.filter(p => p.flag).length.toLocaleString('en-US')], ['Average packet', fmtB(Math.round(cap.stats.bytes / Math.max(1, P.length)))]];
    const colW = d.CW / 4;
    for (let r = 0; r < facts.length; r += 4) {
      d.need(34);
      facts.slice(r, r + 4).forEach(([k, v], i) => { const x = d.M + i * colW; d.text(enc(k), x, d.y - 9, 'F1', 8.5, C.mute); d.text(fit(v, 'F2', 11, colW - 10), x, d.y - 24, 'F2', 11, C.ink); });
      d.y -= 36;
    }
    d.para(`Captured from ${iso(P[0] && P[0].ts)} to ${iso(P.length && P[P.length - 1].ts)}.`, { size: 9, color: C.mute, after: 0 });

    d.heading('Findings');
    if (!cap.insights.length) d.para('No red flags found. Packetscope checked for port scans, ping sweeps, ARP spoofing, SYN floods, passwords sent in plain text, unencrypted services and data hidden in DNS lookups.');
    else d.para(['critical', 'high', 'medium', 'info'].filter(k => sev[k]).map(k => `${sev[k]} ${SEV[k][0].toLowerCase()}`).join(', ') + '.', { color: C.mute, after: 8 });
    cap.insights.forEach((x, i) => {
      d.need(70);
      const [label, bg, fg] = SEV[x.sev] || SEV.info;
      const pw = d.pill(enc(label), bg, fg, d.M, d.y - 11);
      const tl = wrap(`${i + 1}. ${x.title}`, 'F2', 12, d.CW - pw - 10);
      tl.forEach((ln, k) => { d.need(17); d.text(ln, d.M + pw + 10, d.y - 12, 'F2', 12, C.ink); d.y -= 17; });
      d.y -= 4;
      d.para(x.what, { after: 6 });
      d.labelled('Why it matters', x.why, { after: 6 });
      d.labelled('What to do', x.todo, { after: 6 });
      (x.evidence || []).forEach(e => d.para(e, { indent: 14, bullet: true, size: 9.5, after: 1 }));
      if (x.creds && x.creds.length) {
        d.y -= 4;
        d.table([{ h: 'Service', w: 3 }, { h: 'Server', w: 2.4, font: 'F3' }, { h: 'Username', w: 2, font: 'F3' }, { h: 'Password', w: 2, font: 'F3', color: C.cr }],
          x.creds.map(c => [c.proto + (c.where ? ' ' + c.where : ''), c.host || '', c.user || '(not captured)', c.secret ? c.masked : '(not captured)']), { size: 9, after: 4 });
      }
      const fr = [...new Set(x.frames)], shown = fr.slice(0, 40).join(', ');
      d.para(`Packets: ${shown}${fr.length > 40 ? ` and ${fr.length - 40} more` : ''}`, { size: 8.5, color: C.mute, after: 10 });
      d.need(8); d.rule(d.y + 4); d.y -= 6;
    });

    if (opts.ai && String(opts.ai).trim()) {
      d.heading('AI analysis');
      d.para('Written by Claude from a password-free digest of this capture. Check important claims against the packets.', { size: 8.5, color: C.mute, after: 8 });
      for (const ln of stripMd(opts.ai)) {
        let m;
        if (!ln.trim()) { d.y -= 3; continue; }
        if (m = ln.match(/^#{1,4}\s+(.*)/)) { d.need(28); d.y -= 4; d.para(m[1], { font: 'F2', size: 11, after: 2 }); }
        else if (m = ln.match(/^\s*[-*•]\s+(.*)/)) d.para(m[1], { indent: 14, bullet: true, after: 1 });
        else if (m = ln.match(/^\s*(\d+)[.)]\s+(.*)/)) d.para(`${m[1]}. ${m[2]}`, { indent: 14, after: 1 });
        else d.para(ln, { after: 3 });
      }
    }

    d.heading('Protocols');
    const prot = cap.stats.protocols.slice(0, 12), mp = prot[0] ? prot[0].pkts : 1;
    d.table([{ h: 'Protocol', w: 2 }, { h: 'Packets', w: 1.4, right: true }, { h: 'Share', w: 1.1, right: true }, { h: 'Bytes', w: 1.4, right: true }, { h: '', w: 4, bar: true }],
      prot.map(p => [p.name, p.pkts.toLocaleString('en-US'), (p.pkts / P.length * 100).toFixed(1) + '%', fmtB(p.bytes), p.pkts / mp]));

    d.heading('Top talkers');
    if (cap.stats.hosts.length) d.table([{ h: 'IP address', w: 4, font: 'F3' }, { h: 'Sent', w: 1.6, right: true }, { h: 'Received', w: 1.6, right: true }, { h: 'Total', w: 1.6, right: true }],
      cap.stats.hosts.slice(0, 12).map(h => [h.ip, fmtB(h.tx), fmtB(h.rx), fmtB(h.tx + h.rx)]));
    else d.para('No IP traffic in this capture.');

    d.heading('Largest conversations');
    d.table([{ h: 'Type', w: 1.2 }, { h: 'Address A', w: 3.4, font: 'F3' }, { h: 'Address B', w: 3.4, font: 'F3' }, { h: 'Packets', w: 1.3, right: true }, { h: 'Bytes', w: 1.4, right: true }],
      [...cap.convs].sort((a, b) => b.bytes - a.bytes).slice(0, 15).map(c => [c.kind, c.a, c.b, c.pkts.toLocaleString('en-US'), fmtB(c.bytes)]), { size: 8.5 });

    return d.finish({ file, title: `Packetscope report: ${file}`, date });
  }

  return { build, wrap, enc, width };
})();
if (typeof module !== 'undefined') module.exports = Report;
