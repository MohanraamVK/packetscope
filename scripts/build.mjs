// Bundles src/app.html + src/core.js, report.js, engine.js, worker.js + the demo capture into one
// self-contained index.html that runs from GitHub Pages or a local file.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const app = readFileSync(join(root, 'src/app.html'), 'utf8');
const core = readFileSync(join(root, 'src/core.js'), 'utf8');
const report = readFileSync(join(root, 'src/report.js'), 'utf8');
const engine = readFileSync(join(root, 'src/engine.js'), 'utf8');
const worker = readFileSync(join(root, 'src/worker.js'), 'utf8');
const demo = readFileSync(join(root, 'samples/demo.pcap')).toString('base64');

if (!['/*CORE*/', '/*REPORT*/', '/*ENGINE*/', '/*WORKER*/', '__DEMO__'].every(k => app.includes(k))) throw new Error('src/app.html is missing its build placeholders');
for (const [name, src] of [['core', core], ['report', report], ['engine', engine], ['worker', worker]]) if (src.includes('</script')) throw new Error(`src/${name}.js must not contain "</script"`);
const out = app.replace('/*CORE*/', () => core).replace('/*REPORT*/', () => report).replace('/*ENGINE*/', () => engine).replace('/*WORKER*/', () => worker).replace('__DEMO__', () => demo);
writeFileSync(join(root, 'index.html'), out);
console.log(`index.html written (${(out.length / 1024).toFixed(0)} KB)`);
