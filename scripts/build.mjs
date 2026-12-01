// Bundles src/app.html + src/core.js + the demo capture into one
// self-contained index.html that runs from GitHub Pages or a local file.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const app = readFileSync(join(root, 'src/app.html'), 'utf8');
const core = readFileSync(join(root, 'src/core.js'), 'utf8');
const demo = readFileSync(join(root, 'samples/demo.pcap')).toString('base64');

if (!app.includes('/*CORE*/') || !app.includes('__DEMO__')) throw new Error('src/app.html is missing its build placeholders');
const out = app.replace('/*CORE*/', () => core).replace('__DEMO__', () => demo);
writeFileSync(join(root, 'index.html'), out);
console.log(`index.html written (${(out.length / 1024).toFixed(0)} KB)`);
