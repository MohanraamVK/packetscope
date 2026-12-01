/* Packetscope engine: owns the parsed capture and answers questions about it.
   It runs inside the background worker, so the page never holds the heavy
   per-packet objects; the page only gets what it draws. If Workers are not
   available the page runs this same engine on the main thread instead.
   Needs Core and Report to be defined before it. */
const Engine = (() => {
  'use strict';
  let cap = null, file = '';
  const clean = s => String(s).replace(/[\r\n]/g, ' ');

  /* Parse + analyse. Returns only what the page needs to draw: four joined text
     columns and three typed arrays for the packet list, plus the summaries. */
  function load(buf, name, onProgress) {
    const r = Core.parseCapture(buf);
    if (!r.packets.length) throw new Error('This capture contains no packets.');
    cap = Core.analyze(r.packets, onProgress); file = name;
    cap.format = r.format; cap.truncated = r.truncated;
    const P = cap.packets, n = P.length;
    for (const p of P) delete p.layers; // rebuilt per packet by Core.layersOf
    const rel = new Float64Array(n), len = new Uint32Array(n), flag = new Uint8Array(n);
    P.forEach((p, i) => { rel[i] = p.rel; len[i] = p.len; flag[i] = p.flag ? 1 : 0; });
    return {
      n, format: r.format, truncated: r.truncated, duration: cap.duration, stats: cap.stats,
      rel, len, flag,
      src: P.map(p => clean(p.src)).join('\n'), dst: P.map(p => clean(p.dst)).join('\n'),
      proto: P.map(p => clean(p.proto)).join('\n'), info: P.map(p => clean(p.info)).join('\n'),
      insights: cap.insights.map(({ frames, ...x }) => ({ ...x, nframes: new Set(frames).size })),
      convs: cap.convs.map(({ frames, ...c }) => c),
      digest: Core.summarize(cap, name),
    };
  }
  /* Display filter -> indexes of matching packets (null filter = all). */
  function filter(expr) {
    const fn = Core.compile(expr), P = cap.packets, out = new Int32Array(P.length); let k = 0;
    for (let i = 0; i < P.length; i++) if (!fn || fn(P[i])) out[k++] = i;
    return out.slice(0, k);
  }
  /* Everything the details panel needs for one packet. */
  function packet(i) {
    const p = cap.packets[i]; if (!p) return null;
    const layers = Core.layersOf(p);
    const out = {
      i, no: p.no, flag: !!p.flag, conv: p.conv, stream: p.stream, isTcp: !!p.tcp, risky: p.creds.length > 0,
      layers, data: p.data.slice(), explain: Core.explain(p),
      findings: cap.insights.filter(x => x.frames.includes(p.no)).map(x => x.title),
      digest: Core.packetDigest(p),
    };
    delete p.layers; // keep the worker lean too
    return out;
  }
  function stream(convId) {
    const c = cap.convs[convId], p = cap.packets[c.frames[0] - 1];
    return { a: c.a, b: c.b, stream: p.stream, segs: Core.followStream(cap, convId) };
  }
  function pdf(ai) { return Report.build(cap, file, { ai }); }

  return { load, filter, packet, stream, pdf };
})();
if (typeof module !== 'undefined') module.exports = Engine;
