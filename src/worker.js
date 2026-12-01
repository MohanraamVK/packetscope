/* Packetscope background worker. The page builds it from a Blob made of
   src/core.js + src/report.js + src/engine.js + this file.
   Messages:
     worker -> page  {type:'ready'}                               once started
     page -> worker  {id, op:'load', buf, name}                   buf is transferred
     page -> worker  {id, op:'filter'|'packet'|'stream'|'pdf', arg}
     worker -> page  {type:'progress', done, total, stage}        while loading
     worker -> page  {id, ok:true, result} | {id, ok:false, error} */
self.onmessage = e => {
  const { id, op, arg, buf, name } = e.data || {};
  try {
    let result, transfer = [];
    if (op === 'load') {
      let last = 0;
      result = Engine.load(buf, name, (done, total, stage) => {
        const now = Date.now();
        if (now - last > 60 || done === total) { last = now; self.postMessage({ type: 'progress', done, total, stage }); }
      });
      transfer = [result.rel.buffer, result.len.buffer, result.flag.buffer];
    } else if (op === 'filter') { result = Engine.filter(arg); transfer = [result.buffer]; }
    else if (op === 'packet') { result = Engine.packet(arg); if (result) transfer = [result.data.buffer]; }
    else if (op === 'stream') result = Engine.stream(arg);
    else if (op === 'pdf') { result = Engine.pdf(arg); transfer = [result.buffer]; }
    else throw new Error('Unknown request: ' + op);
    self.postMessage({ id, ok: true, result }, transfer);
  } catch (err) {
    self.postMessage({ id, ok: false, error: (err && err.message) || String(err) });
  }
};
self.postMessage({ type: 'ready' });
