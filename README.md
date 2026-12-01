# Packetscope

**A Wireshark-style packet capture analyzer that runs entirely in your browser.** Drop in a `.pcap` or `.pcapng` file and Packetscope dissects every packet, flags attacks, explains each packet in plain English, and can have an AI write up what happened. The capture never leaves your machine; only an optional, password-free digest goes to the AI.

**Live demo:** https://mohanraamvk.github.io/packetscope/ (click *Try the demo capture*)

![Findings view](docs/insights.png)

## Features

- **Capture formats:** pcap (µs and ns), pcapng; Ethernet, 802.1Q VLAN, Linux cooked (SLL/SLL2), raw IP and loopback link types
- **Protocol dissectors:** ARP, IPv4, IPv6 (with extension headers), TCP (relative sequence numbers), UDP, ICMP/ICMPv6, DNS/mDNS/LLMNR (with name compression), HTTP/1.x, TLS (record parsing, SNI and ALPN from the Client Hello), FTP, SMTP, POP3, IMAP, Telnet, DHCP, plus QUIC/SSH/NTP/SSDP labelling
- **Attack detection:** port scans (with the open ports found), ARP spoofing, credentials sent in clear text (HTTP Basic, login forms, FTP, POP3, IMAP, SMTP AUTH), DNS tunnelling/exfiltration (label length + Shannon entropy), ping sweeps, SYN floods, unencrypted services. Each finding explains *what happened*, *why it matters* and *what to do*
- **Display filters:** a small Wireshark-like language with a hand-written recursive-descent parser: `&&`, `||`, `!`, parentheses, `== != > < >= <=`, `contains`, `matches` (regex), `in {…}` sets and CIDR (`ip.addr==10.0.0.0/8`)
- **Packet inspector:** virtualised packet list (stays fast on large files), layer tree linked both ways to a hex/ASCII view, and a one-line plain-English explanation of every packet
- **Conversations, Follow TCP stream, Statistics:** protocol mix, top talkers, traffic over time
- **Background parsing:** a Web Worker parses and analyses the capture and keeps it there; the page only receives the columns it draws and asks the worker for filters, packet details, streams and reports. On a 240,000-packet capture the longest UI freeze drops from 9.6 s to 0.3 s, with a live progress bar and Cancel
- **PDF report:** one click exports the findings, the AI write-up (if you asked for one), protocols, top talkers and largest conversations as a PDF. The PDF is written byte by byte by a small built-in writer, with no libraries, and passwords are always masked
- **Explain with AI:** sends a compact digest (hosts, conversations, DNS names, TLS server names, findings, with passwords removed) to Claude and streams back a structured explanation; follow-up questions and "ask about this packet" supported

![Packet inspector](docs/packets.png)

## PDF report

![First page of a report](docs/report.png)

## Explain with AI

![AI explanation](docs/ai.png)

On GitHub Pages the AI uses **your own Anthropic API key**, called straight from the browser (`anthropic-dangerous-direct-browser-access`). The key lives only in memory, or in `sessionStorage` if you tick *remember*, and goes only to `api.anthropic.com`. Expand *What gets sent to the AI* to see the exact text. Passwords and packet payloads are never included (covered by a unit test).

## Run it

No dependencies. Open `index.html` directly, or:

```bash
npm run build   # bundles src/ + the demo capture into index.html
npm test        # node:test suite for the parser, detectors, filters and AI digest
```

`npm run demo-pcap` regenerates the synthetic demo capture (`scripts/make_demo_pcap.py`, pure Python, no Scapy). Every address and password in it is made up.

## Project layout

```
src/core.js        parsing, dissection, filters, detection, AI digest (pure JS, no DOM)
src/engine.js      owns the parsed capture; answers filter / packet / stream / pdf requests
src/worker.js      Web Worker wrapper around the engine (message protocol)
src/report.js      dependency-free PDF writer and report layout
src/app.html       UI: packet list, inspector, findings, stats, AI panel
scripts/build.mjs  bundles everything into a single self-contained index.html
scripts/make_demo_pcap.py  builds the demo capture byte by byte
test/              node:test unit tests
samples/           demo.pcap and demo.pcapng
```

## How it works

1. `parseCapture` reads the pcap/pcapng container (both byte orders, per-interface timestamp resolution).
2. `dissect` walks each frame layer by layer and records every field with its **byte offset and length**. That is what links the tree to the hex view.
3. `analyze` groups packets into conversations, computes relative TCP sequence numbers, and runs the detectors over the whole capture.
4. `compile` turns a filter string into a predicate over the per-packet field index.
5. All of this runs in a Web Worker built from a Blob of the same sources. Copying 240k packet objects back to the page would itself freeze it (structured clone took as long as the parse), so the worker keeps the packets and sends only typed arrays plus four newline-joined text columns. Packet layer trees are rebuilt on demand for the one packet being inspected. Without Worker support, the same engine runs on the main thread.

## Roadmap

- TCP reassembly with out-of-order handling for HTTP bodies spanning segments
- Streaming parse for captures larger than browser memory

## License

MIT
