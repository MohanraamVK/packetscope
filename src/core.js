/* Packetscope core: capture parsing, protocol dissection, filtering and
   analysis. Pure functions, no DOM, so it runs in the browser and in Node. */
const Core = (() => {
  'use strict';
  const hex2 = b => b.toString(16).padStart(2, '0');
  const u16 = (d, o) => { if (o + 2 > d.length) throw new RangeError('short'); return (d[o] << 8) | d[o + 1]; };
  const u32 = (d, o) => { if (o + 4 > d.length) throw new RangeError('short'); return ((d[o] << 24) >>> 0) + (d[o + 1] << 16) + (d[o + 2] << 8) + d[o + 3]; };
  const macStr = (d, o) => { if (o + 6 > d.length) throw new RangeError('short'); return Array.from(d.subarray(o, o + 6), hex2).join(':'); };
  const ip4Str = (d, o) => { if (o + 4 > d.length) throw new RangeError('short'); return d[o] + '.' + d[o + 1] + '.' + d[o + 2] + '.' + d[o + 3]; };
  function ip6Str(d, o) {
    if (o + 16 > d.length) throw new RangeError('short');
    const g = [];
    for (let i = 0; i < 8; i++) g.push(((d[o + 2 * i] << 8) | d[o + 2 * i + 1]).toString(16));
    let bs = -1, bl = 0;
    for (let i = 0; i < 8;) {
      if (g[i] === '0') { let j = i; while (j < 8 && g[j] === '0') j++; if (j - i > bl && j - i > 1) { bs = i; bl = j - i; } i = j; } else i++;
    }
    return bs < 0 ? g.join(':') : g.slice(0, bs).join(':') + '::' + g.slice(bs + bl).join(':');
  }
  const latin1 = (d, o, n) => { let s = ''; const e = Math.min(d.length, o + n); for (let i = o; i < e; i++) s += String.fromCharCode(d[i]); return s; };
  const printable = s => s.replace(/[^\x20-\x7e\t]/g, '.');
  const b64dec = s => { try { return atob(s.trim()); } catch (e) { return null; } };

  const LINK = { 0: 'Null/Loopback', 1: 'Ethernet', 12: 'Raw IP', 14: 'Raw IP', 101: 'Raw IP', 108: 'OpenBSD loopback', 113: 'Linux cooked (SLL)', 228: 'Raw IPv4', 229: 'Raw IPv6', 276: 'Linux cooked v2 (SLL2)' };
  const ETYPES = { 0x0800: 'IPv4', 0x0806: 'ARP', 0x86dd: 'IPv6', 0x8100: '802.1Q VLAN', 0x88a8: '802.1ad', 0x88cc: 'LLDP', 0x8863: 'PPPoE discovery', 0x8864: 'PPPoE session', 0x888e: '802.1X (EAPOL)' };
  const IPPROTO = { 1: 'ICMP', 2: 'IGMP', 6: 'TCP', 17: 'UDP', 41: 'IPv6-in-IPv4', 47: 'GRE', 50: 'ESP', 58: 'ICMPv6', 89: 'OSPF', 132: 'SCTP' };
  const PORTS = { 20: 'FTP data', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 67: 'DHCP', 68: 'DHCP', 80: 'HTTP', 110: 'POP3', 123: 'NTP', 137: 'NetBIOS', 143: 'IMAP', 161: 'SNMP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 554: 'RTSP', 587: 'SMTP submission', 993: 'IMAPS', 995: 'POP3S', 1900: 'SSDP', 3306: 'MySQL', 3389: 'Remote Desktop', 5353: 'mDNS', 5432: 'PostgreSQL', 5900: 'VNC', 8080: 'HTTP (alt)', 8443: 'HTTPS (alt)' };
  const portName = p => PORTS[p] ? `${p} (${PORTS[p]})` : String(p);
  const DNSTYPE = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS', 255: 'ANY' };
  const ICMP = { 0: 'Echo (ping) reply', 3: 'Destination unreachable', 5: 'Redirect', 8: 'Echo (ping) request', 11: 'Time exceeded' };
  const ICMP6 = { 1: 'Destination unreachable', 3: 'Time exceeded', 128: 'Echo (ping) request', 129: 'Echo (ping) reply', 133: 'Router Solicitation', 134: 'Router Advertisement', 135: 'Neighbor Solicitation', 136: 'Neighbor Advertisement' };
  const TCPF = ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG', 'ECE', 'CWR'];

  /* ---------- capture files ---------- */
  function parseCapture(ab) {
    const d = new Uint8Array(ab), dv = new DataView(ab);
    if (d.length < 24) throw new Error('This file is too small to be a capture.');
    const m = dv.getUint32(0, true);
    if (m === 0x0A0D0D0A) return parsePcapng(d, dv);
    let le, nano;
    if (m === 0xa1b2c3d4) { le = true; nano = false; }
    else if (m === 0xd4c3b2a1) { le = false; nano = false; }
    else if (m === 0xa1b23c4d) { le = true; nano = true; }
    else if (m === 0x4d3cb2a1) { le = false; nano = true; }
    else throw new Error('This is not a pcap or pcapng file. Save captures from Wireshark or tcpdump in one of those formats.');
    const link = dv.getUint32(20, le) & 0x0fffffff;
    const out = []; let o = 24, trunc = false;
    while (o + 16 <= d.length) {
      const s = dv.getUint32(o, le), f = dv.getUint32(o + 4, le), cl = dv.getUint32(o + 8, le), ol = dv.getUint32(o + 12, le);
      if (cl > 0x1000000 || o + 16 + cl > d.length) { trunc = true; break; }
      o += 16;
      out.push({ ts: s + f / (nano ? 1e9 : 1e6), len: ol, data: d.subarray(o, o + cl), link });
      o += cl;
    }
    if (o < d.length) trunc = true;
    return { format: nano ? 'pcap (nanosecond)' : 'pcap', packets: out, truncated: trunc };
  }
  function parsePcapng(d, dv) {
    const out = [], ifs = []; let o = 0, le = true, trunc = false;
    while (o + 12 <= d.length) {
      const type = dv.getUint32(o, le);
      if (type === 0x0A0D0D0A) {
        if (dv.getUint32(o + 8, true) === 0x1A2B3C4D) le = true;
        else if (dv.getUint32(o + 8, false) === 0x1A2B3C4D) le = false;
        else throw new Error('Damaged pcapng section header.');
        ifs.length = 0;
      }
      const len = dv.getUint32(o + 4, le);
      if (len < 12 || o + len > d.length) { trunc = true; break; }
      if (type === 1) {
        const link = dv.getUint16(o + 8, le); let res = 1e6, p = o + 16; const end = o + len - 4;
        while (p + 4 <= end) {
          const code = dv.getUint16(p, le), ol = dv.getUint16(p + 2, le);
          if (code === 0) break;
          if (code === 9 && ol >= 1) { const v = d[p + 4]; res = v & 0x80 ? 2 ** (v & 0x7f) : 10 ** v; }
          p += 4 + ((ol + 3) & ~3);
        }
        ifs.push({ link, res });
      } else if (type === 6) {
        const id = dv.getUint32(o + 8, le), hi = dv.getUint32(o + 12, le), lo = dv.getUint32(o + 16, le);
        const cl = Math.min(dv.getUint32(o + 20, le), len - 32), ol = dv.getUint32(o + 24, le);
        const itf = ifs[id] || { link: 1, res: 1e6 };
        out.push({ ts: (hi * 4294967296 + lo) / itf.res, len: ol, data: d.subarray(o + 28, o + 28 + cl), link: itf.link });
      } else if (type === 3) {
        const ol = dv.getUint32(o + 8, le), itf = ifs[0] || { link: 1 };
        out.push({ ts: 0, len: ol, data: d.subarray(o + 12, o + 12 + Math.min(ol, len - 16)), link: itf.link });
      }
      o += len;
    }
    return { format: 'pcapng', packets: out, truncated: trunc };
  }

  /* ---------- dissection ---------- */
  const F = (label, value, off, len, kids) => ({ label, value: value == null ? '' : String(value), off, len, kids });
  function put(p, k, v) { (p.f[k] || (p.f[k] = [])).push(v); }

  function dissect(r, i) {
    const d = r.data;
    const p = { no: i + 1, ts: r.ts, len: r.len, link: r.link, data: d, layers: [], protos: new Set(['frame']), src: '', dst: '', proto: '', info: '', f: {}, creds: [] };
    put(p, 'frame.number', p.no); put(p, 'frame.len', r.len);
    p.layers.push({ name: 'Frame', title: `Frame ${p.no}: ${r.len} bytes on wire, ${d.length} bytes captured`, off: 0, len: d.length,
      fields: [F('Arrival time', r.ts ? new Date(r.ts * 1000).toISOString().replace('T', ' ').replace('Z', ' UTC') : 'unknown', 0, 0),
        F('Frame length', r.len + ' bytes', 0, 0), F('Captured length', d.length + ' bytes', 0, 0), F('Link type', LINK[r.link] || r.link, 0, 0)] });
    try {
      switch (r.link) {
        case 1: ethernet(p, d, 0); break;
        case 0: case 108: {
          const fam = d[0] === 0 ? d[3] : d[0];
          p.layers.push({ name: 'Loopback', title: 'Null/Loopback', off: 0, len: 4, fields: [F('Family', fam, 0, 4)] });
          if (fam === 2) ipv4(p, d, 4); else if (fam === 24 || fam === 28 || fam === 30) ipv6(p, d, 4);
          break;
        }
        case 12: case 14: case 101: case 228: case 229: (d[0] >> 4) === 6 ? ipv6(p, d, 0) : ipv4(p, d, 0); break;
        case 113: {
          const t = u16(d, 14);
          p.layers.push({ name: 'SLL', title: 'Linux cooked capture', off: 0, len: 16, fields: [F('Protocol', ETYPES[t] || '0x' + t.toString(16), 14, 2)] });
          l3(p, d, 16, t); break;
        }
        case 276: {
          const t = u16(d, 0);
          p.layers.push({ name: 'SLL2', title: 'Linux cooked capture v2', off: 0, len: 20, fields: [F('Protocol', ETYPES[t] || '0x' + t.toString(16), 0, 2)] });
          l3(p, d, 20, t); break;
        }
        default: p.proto = 'Unknown'; p.info = `Link type ${r.link} is not supported yet`;
      }
    } catch (e) {
      p.malformed = true;
      p.layers.push({ name: 'Malformed', title: 'Malformed or truncated packet', off: 0, len: 0, fields: [] });
      if (!p.info) p.info = 'Malformed packet';
    }
    if (!p.proto) p.proto = 'Frame';
    return p;
  }

  function l3(p, d, o, t) {
    if (t === 0x0800) return ipv4(p, d, o);
    if (t === 0x86dd) return ipv6(p, d, o);
    if (t === 0x0806) return arp(p, d, o);
    if (t === 0x8100 || t === 0x88a8) return vlan(p, d, o, t);
    p.proto = ETYPES[t] || 'Ethertype 0x' + t.toString(16).padStart(4, '0');
    p.info = p.info || `${p.proto} frame`;
  }

  function ethernet(p, d, o) {
    const dst = macStr(d, o), src = macStr(d, o + 6), t = u16(d, o + 12);
    p.layers.push({ name: 'Ethernet', title: `Ethernet II, Src: ${src}, Dst: ${dst}`, off: o, len: 14,
      fields: [F('Destination', dst + (dst === 'ff:ff:ff:ff:ff:ff' ? ' (broadcast)' : ''), o, 6), F('Source', src, o + 6, 6), F('Type', `${ETYPES[t] || 'Unknown'} (0x${t.toString(16).padStart(4, '0')})`, o + 12, 2)] });
    p.protos.add('eth'); put(p, 'eth.src', src); put(p, 'eth.dst', dst); put(p, 'eth.addr', src); put(p, 'eth.addr', dst);
    p.src = src; p.dst = dst; p.proto = 'Ethernet'; p.mac = { src, dst };
    l3(p, d, o + 14, t);
  }
  function vlan(p, d, o) {
    const tci = u16(d, o), t = u16(d, o + 2);
    p.layers.push({ name: '802.1Q', title: `802.1Q Virtual LAN, ID: ${tci & 0xfff}`, off: o, len: 4,
      fields: [F('Priority', tci >> 13, o, 2), F('VLAN ID', tci & 0xfff, o, 2), F('Type', ETYPES[t] || '0x' + t.toString(16), o + 2, 2)] });
    p.protos.add('vlan'); put(p, 'vlan.id', tci & 0xfff);
    l3(p, d, o + 4, t);
  }
  function arp(p, d, o) {
    const op = u16(d, o + 6);
    if (d[o + 4] !== 6 || d[o + 5] !== 4) { p.proto = 'ARP'; p.info = 'ARP (non-Ethernet/IPv4)'; return; }
    const sm = macStr(d, o + 8), si = ip4Str(d, o + 14), tm = macStr(d, o + 18), ti = ip4Str(d, o + 24);
    p.layers.push({ name: 'ARP', title: `Address Resolution Protocol (${op === 1 ? 'request' : op === 2 ? 'reply' : 'op ' + op})`, off: o, len: 28,
      fields: [F('Opcode', op === 1 ? 'request (1)' : op === 2 ? 'reply (2)' : op, o + 6, 2), F('Sender MAC', sm, o + 8, 6), F('Sender IP', si, o + 14, 4), F('Target MAC', tm, o + 18, 6), F('Target IP', ti, o + 24, 4)] });
    p.protos.add('arp'); p.arp = { op, sm, si, tm, ti };
    put(p, 'arp.src.ip', si); put(p, 'arp.dst.ip', ti); put(p, 'arp.opcode', op);
    p.proto = 'ARP';
    p.info = op === 1 ? (si === ti ? `Gratuitous ARP for ${si} (Request)` : `Who has ${ti}? Tell ${si}`) : op === 2 ? `${si} is at ${sm}` : `ARP opcode ${op}`;
  }
  function ipv4(p, d, o) {
    const ihl = (d[o] & 15) * 4, tl = u16(d, o + 2), id = u16(d, o + 4), ff = u16(d, o + 6), ttl = d[o + 8], pr = d[o + 9], ck = u16(d, o + 10);
    const src = ip4Str(d, o + 12), dst = ip4Str(d, o + 16);
    if (ihl < 20) throw new Error('bad ihl');
    const end = tl >= ihl ? Math.min(d.length, o + tl) : d.length;
    const fo = (ff & 0x1fff) * 8, flags = [ff & 0x4000 ? "Don't fragment" : '', ff & 0x2000 ? 'More fragments' : ''].filter(Boolean).join(', ') || 'none';
    p.layers.push({ name: 'IPv4', title: `Internet Protocol Version 4, Src: ${src}, Dst: ${dst}`, off: o, len: ihl,
      fields: [F('Version', 4, o, 1), F('Header length', ihl + ' bytes', o, 1), F('Differentiated services', '0x' + hex2(d[o + 1]), o + 1, 1), F('Total length', tl, o + 2, 2),
        F('Identification', '0x' + id.toString(16).padStart(4, '0') + ` (${id})`, o + 4, 2), F('Flags', flags, o + 6, 2), F('Fragment offset', fo, o + 6, 2),
        F('Time to live', ttl, o + 8, 1), F('Protocol', `${IPPROTO[pr] || 'Unknown'} (${pr})`, o + 9, 1), F('Header checksum', '0x' + ck.toString(16).padStart(4, '0'), o + 10, 2),
        F('Source address', src, o + 12, 4), F('Destination address', dst, o + 16, 4)] });
    p.protos.add('ip'); p.ip = { v: 4, src, dst, ttl, pr };
    put(p, 'ip.src', src); put(p, 'ip.dst', dst); put(p, 'ip.addr', src); put(p, 'ip.addr', dst); put(p, 'ip.ttl', ttl); put(p, 'ip.proto', pr);
    p.src = src; p.dst = dst; p.proto = 'IPv4';
    if (fo > 0) { p.info = `Fragmented IP packet (protocol ${IPPROTO[pr] || pr}, offset ${fo})`; return; }
    l4(p, d, o + ihl, end, pr);
  }
  function ipv6(p, d, o) {
    const plen = u16(d, o + 4); let nh = d[o + 6]; const hl = d[o + 7];
    const src = ip6Str(d, o + 8), dst = ip6Str(d, o + 24);
    const end = Math.min(d.length, o + 40 + plen);
    p.layers.push({ name: 'IPv6', title: `Internet Protocol Version 6, Src: ${src}, Dst: ${dst}`, off: o, len: 40,
      fields: [F('Version', 6, o, 1), F('Payload length', plen, o + 4, 2), F('Next header', `${IPPROTO[nh] || nh} (${nh})`, o + 6, 1), F('Hop limit', hl, o + 7, 1), F('Source address', src, o + 8, 16), F('Destination address', dst, o + 24, 16)] });
    p.protos.add('ipv6'); p.ip = { v: 6, src, dst, ttl: hl, pr: nh };
    put(p, 'ipv6.src', src); put(p, 'ipv6.dst', dst); put(p, 'ipv6.addr', src); put(p, 'ipv6.addr', dst); put(p, 'ip.addr', src); put(p, 'ip.addr', dst);
    p.src = src; p.dst = dst; p.proto = 'IPv6';
    let q = o + 40, guard = 0;
    while ([0, 43, 60, 51].includes(nh) && guard++ < 8) { const n = d[q]; q += nh === 51 ? (d[q + 1] + 2) * 4 : (d[q + 1] + 1) * 8; nh = n; }
    if (nh === 44) { p.info = 'IPv6 fragment'; return; }
    p.ip.pr = nh;
    l4(p, d, q, end, nh);
  }
  function l4(p, d, o, end, pr) {
    if (pr === 6) return tcp(p, d, o, end);
    if (pr === 17) return udp(p, d, o, end);
    if (pr === 1) return icmp(p, d, o, end, false);
    if (pr === 58) return icmp(p, d, o, end, true);
    p.proto = IPPROTO[pr] || 'IP proto ' + pr; p.protos.add(p.proto.toLowerCase());
    p.info = `${p.proto} packet`;
  }
  function tcp(p, d, o, end) {
    const sp = u16(d, o), dp = u16(d, o + 2), seq = u32(d, o + 4), ack = u32(d, o + 8), hl = (d[o + 12] >> 4) * 4, fl = d[o + 13], win = u16(d, o + 14);
    if (hl < 20) throw new Error('bad tcp');
    const pl = d.subarray(Math.min(o + hl, end), end);
    const fs = TCPF.filter((_, b) => fl & (1 << b));
    p.layers.push({ name: 'TCP', title: `Transmission Control Protocol, Src Port: ${sp}, Dst Port: ${dp}, Len: ${pl.length}`, off: o, len: hl,
      fields: [F('Source port', portName(sp), o, 2), F('Destination port', portName(dp), o + 2, 2), F('Sequence number (raw)', seq, o + 4, 4), F('Acknowledgment number (raw)', ack, o + 8, 4),
        F('Header length', hl + ' bytes', o + 12, 1), F('Flags', fs.join(', ') || 'none', o + 13, 1, TCPF.map((n, b) => F(n, fl & (1 << b) ? 'Set' : 'Not set', o + 13, 1))),
        F('Window', win, o + 14, 2), F('Checksum', '0x' + u16(d, o + 16).toString(16).padStart(4, '0'), o + 16, 2), F('Payload', pl.length + ' bytes', o + hl, pl.length)] });
    p.protos.add('tcp'); p.tcp = { sp, dp, seq, ack, fl, fs, win, plen: pl.length, payOff: o + hl, pl };
    put(p, 'tcp.srcport', sp); put(p, 'tcp.dstport', dp); put(p, 'tcp.port', sp); put(p, 'tcp.port', dp); put(p, 'port', sp); put(p, 'port', dp); put(p, 'tcp.len', pl.length);
    TCPF.forEach((n, b) => put(p, 'tcp.flags.' + n.toLowerCase(), fl & (1 << b) ? 1 : 0));
    p.proto = 'TCP';
    p.info = `${sp} → ${dp} [${fs.join(', ')}] Seq=${seq} Ack=${ack} Win=${win} Len=${pl.length}`;
    if (pl.length) app(p, d, o + hl, pl, sp, dp, 'tcp');
  }
  function udp(p, d, o, end) {
    const sp = u16(d, o), dp = u16(d, o + 2), ul = u16(d, o + 4);
    const pe = ul >= 8 ? Math.min(end, o + ul) : end; const pl = d.subarray(o + 8, pe);
    p.layers.push({ name: 'UDP', title: `User Datagram Protocol, Src Port: ${sp}, Dst Port: ${dp}`, off: o, len: 8,
      fields: [F('Source port', portName(sp), o, 2), F('Destination port', portName(dp), o + 2, 2), F('Length', ul, o + 4, 2), F('Checksum', '0x' + u16(d, o + 6).toString(16).padStart(4, '0'), o + 6, 2), F('Payload', pl.length + ' bytes', o + 8, pl.length)] });
    p.protos.add('udp'); p.udp = { sp, dp, plen: pl.length, payOff: o + 8, pl };
    put(p, 'udp.srcport', sp); put(p, 'udp.dstport', dp); put(p, 'udp.port', sp); put(p, 'udp.port', dp); put(p, 'port', sp); put(p, 'port', dp);
    p.proto = 'UDP'; p.info = `${sp} → ${dp} Len=${pl.length}`;
    if (pl.length) app(p, d, o + 8, pl, sp, dp, 'udp');
  }
  function icmp(p, d, o, end, v6) {
    const t = d[o], c = d[o + 1], names = v6 ? ICMP6 : ICMP, nm = names[t] || `Type ${t}`;
    const fields = [F('Type', `${t} (${nm})`, o, 1), F('Code', c, o + 1, 1), F('Checksum', '0x' + u16(d, o + 2).toString(16).padStart(4, '0'), o + 2, 2)];
    let info = nm;
    if ((!v6 && (t === 0 || t === 8)) || (v6 && (t === 128 || t === 129))) {
      const id = u16(d, o + 4), sq = u16(d, o + 6);
      fields.push(F('Identifier', '0x' + id.toString(16).padStart(4, '0'), o + 4, 2), F('Sequence', sq, o + 6, 2));
      info += ` id=0x${id.toString(16).padStart(4, '0')}, seq=${sq}`;
    } else if (v6 && (t === 135 || t === 136) && end - o >= 24) {
      const tg = ip6Str(d, o + 8); fields.push(F('Target address', tg, o + 8, 16)); info += ` for ${tg}`;
    }
    const name = v6 ? 'ICMPv6' : 'ICMP';
    p.layers.push({ name, title: v6 ? 'Internet Control Message Protocol v6' : 'Internet Control Message Protocol', off: o, len: end - o, fields });
    p.protos.add(name.toLowerCase()); p.icmp = { t, c, v6 }; put(p, name.toLowerCase() + '.type', t);
    p.proto = name; p.info = info;
  }

  /* ---------- application layer ---------- */
  function app(p, d, off, pl, sp, dp, tr) {
    const has = x => sp === x || dp === x;
    try {
      if (tr === 'udp' && (has(53) || has(5353) || has(5355))) return dns(p, d, off, pl.length, has(5353) ? 'MDNS' : has(5355) ? 'LLMNR' : 'DNS');
      if (tr === 'tcp' && has(53) && pl.length > 14) return dns(p, d, off + 2, pl.length - 2, 'DNS');
      if (tr === 'udp' && (has(67) || has(68))) return dhcp(p, d, off, pl);
      if (tr === 'udp' && has(123)) return label(p, 'NTP', 'Network Time Protocol', off, pl, `NTP ${['', '', '', 'client', 'server'][pl[0] & 7] || 'message'}`);
      if (tr === 'udp' && has(443)) return label(p, 'QUIC', 'QUIC (encrypted HTTP/3 transport)', off, pl, 'QUIC encrypted payload');
      if (tr === 'udp' && has(1900)) return text(p, d, off, pl, 'SSDP');
      if (tr === 'udp' && has(137)) return label(p, 'NBNS', 'NetBIOS Name Service', off, pl, 'NetBIOS name query/response');
      if (tr === 'tcp') {
        if ([20, 21, 22, 23].indexOf(pl[0]) >= 0 && pl[1] === 3 && pl.length >= 5) return tls(p, d, off, pl);
        if (looksHttp(pl)) return http(p, d, off, pl);
        if (has(21)) return text(p, d, off, pl, 'FTP');
        if (has(23)) return telnet(p, d, off, pl);
        if (has(25) || has(587)) return text(p, d, off, pl, 'SMTP');
        if (has(110)) return text(p, d, off, pl, 'POP');
        if (has(143)) return text(p, d, off, pl, 'IMAP');
        if (has(22) && latin1(pl, 0, 4) === 'SSH-') return text(p, d, off, pl, 'SSH');
        if (has(22)) return label(p, 'SSH', 'Secure Shell (encrypted)', off, pl, 'Encrypted SSH packet');
      }
    } catch (e) { /* leave it as raw transport payload */ }
  }
  function label(p, name, title, off, pl, info) {
    p.layers.push({ name, title, off, len: pl.length, fields: [F('Payload', pl.length + ' bytes', off, pl.length)] });
    p.protos.add(name.toLowerCase()); p.proto = name; p.info = info;
  }
  function looksHttp(pl) { const s = latin1(pl, 0, 8); return /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE) /.test(s) || s.startsWith('HTTP/1.'); }
  function lineFields(d, off, pl, max) {
    const s = latin1(pl, 0, pl.length), fields = []; let pos = 0, n = 0;
    while (pos < s.length && n < (max || 60)) {
      let e = s.indexOf('\n', pos); if (e < 0) e = s.length - 1;
      const line = s.slice(pos, e + 1).replace(/\r?\n$/, '');
      fields.push(F(printable(line).slice(0, 200) || '(blank line)', '', off + pos, e + 1 - pos)); pos = e + 1; n++;
    }
    return { s, fields };
  }
  function http(p, d, off, pl) {
    const s = latin1(pl, 0, pl.length), he = s.indexOf('\r\n\r\n');
    const head = he >= 0 ? s.slice(0, he) : s, body = he >= 0 ? s.slice(he + 4) : '';
    const lines = head.split('\r\n'), first = lines[0], hdr = {};
    const fields = []; let pos = 0;
    lines.forEach((ln, k) => {
      fields.push(F(printable(ln), '', off + pos, ln.length + 2)); pos += ln.length + 2;
      if (k) { const c = ln.indexOf(':'); if (c > 0) hdr[ln.slice(0, c).trim().toLowerCase()] = ln.slice(c + 1).trim(); }
    });
    if (body) fields.push(F('Body', `${body.length} bytes: ${printable(body.slice(0, 120))}`, off + he + 4, body.length));
    p.layers.push({ name: 'HTTP', title: 'Hypertext Transfer Protocol', off, len: pl.length, fields });
    p.protos.add('http'); p.proto = 'HTTP';
    const h = p.http = { hdr, body, first };
    const rq = first.match(/^([A-Z]+) (\S+) HTTP\/[\d.]+/), rs = first.match(/^HTTP\/[\d.]+ (\d{3}) ?(.*)/);
    if (rq) { h.method = rq[1]; h.uri = rq[2]; put(p, 'http.request.method', h.method); put(p, 'http.request.uri', h.uri); put(p, 'http.request', 1); }
    if (rs) { h.status = +rs[1]; put(p, 'http.response.code', h.status); put(p, 'http.response', 1); }
    if (hdr.host) put(p, 'http.host', hdr.host);
    if (hdr['user-agent']) put(p, 'http.user_agent', hdr['user-agent']);
    p.info = printable(first);
    const a = hdr.authorization;
    if (a && /^basic /i.test(a)) {
      const dec = b64dec(a.slice(6)); if (dec) { const c = dec.indexOf(':'); p.creds.push({ proto: 'HTTP Basic auth', host: hdr.host || p.dst, user: dec.slice(0, c), secret: dec.slice(c + 1) }); }
    }
    if (rq && body && /(^|&)(pass|passwd|password|pwd|pin)=/i.test(body)) {
      const q = {}; body.split('&').forEach(kv => { const [k, v = ''] = kv.split('='); try { q[decodeURIComponent(k).toLowerCase()] = decodeURIComponent(v.replace(/\+/g, ' ')); } catch (e) { q[k.toLowerCase()] = v; } });
      const user = q.username || q.user || q.email || q.login || q.uname || '';
      const secret = q.password || q.pass || q.passwd || q.pwd || q.pin || '';
      p.creds.push({ proto: 'HTTP login form', host: hdr.host || p.dst, user, secret, where: h.uri });
    }
  }
  function text(p, d, off, pl, name) {
    const { s, fields } = lineFields(d, off, pl);
    const titles = { FTP: 'File Transfer Protocol', SMTP: 'Simple Mail Transfer Protocol', POP: 'Post Office Protocol', IMAP: 'Internet Message Access Protocol', SSDP: 'Simple Service Discovery Protocol', SSH: 'Secure Shell' };
    p.layers.push({ name, title: titles[name] || name, off, len: pl.length, fields });
    p.protos.add(name.toLowerCase()); p.proto = name;
    const first = printable(s.split(/\r?\n/)[0] || '').trim();
    p.info = (name === 'FTP' || name === 'SMTP' || name === 'POP' ? (/^\d{3}/.test(first) || /^[+-]/.test(first) ? 'Response: ' : 'Request: ') : '') + first.slice(0, 120);
    const host = p.dst;
    for (const ln of s.split(/\r?\n/)) {
      let m;
      if ((name === 'FTP' || name === 'POP') && (m = ln.match(/^USER (.+)/i))) p.creds.push({ proto: name === 'FTP' ? 'FTP' : 'POP3', host, user: m[1].trim(), part: 'user' });
      if ((name === 'FTP' || name === 'POP') && (m = ln.match(/^PASS (.+)/i))) p.creds.push({ proto: name === 'FTP' ? 'FTP' : 'POP3', host, secret: m[1].trim(), part: 'pass' });
      if (name === 'IMAP' && (m = ln.match(/^\S+ LOGIN (\S+) (\S+)/i))) p.creds.push({ proto: 'IMAP', host, user: m[1].replace(/"/g, ''), secret: m[2].replace(/"/g, '') });
      if (name === 'SMTP' && (m = ln.match(/^AUTH PLAIN (\S+)/i))) { const dec = b64dec(m[1]); if (dec) { const parts = dec.split('\0'); p.creds.push({ proto: 'SMTP AUTH', host, user: parts[1] || '', secret: parts[2] || '' }); } }
    }
  }
  function telnet(p, d, off, pl) {
    const s = printable(latin1(pl, 0, pl.length).replace(/\xff[\xfb-\xfe]./g, ''));
    p.layers.push({ name: 'TELNET', title: 'Telnet (unencrypted remote terminal)', off, len: pl.length, fields: [F('Data', s.slice(0, 200), off, pl.length)] });
    p.protos.add('telnet'); p.proto = 'TELNET'; p.info = 'Telnet data: ' + s.trim().slice(0, 80);
  }
  function tls(p, d, off, pl) {
    let o = 0; const recs = [], fields = []; let sni = '', alpn = [];
    const CT = { 20: 'Change Cipher Spec', 21: 'Alert', 22: 'Handshake', 23: 'Application Data' };
    const HS = { 1: 'Client Hello', 2: 'Server Hello', 4: 'New Session Ticket', 8: 'Encrypted Extensions', 11: 'Certificate', 12: 'Server Key Exchange', 13: 'Certificate Request', 14: 'Server Hello Done', 15: 'Certificate Verify', 16: 'Client Key Exchange', 20: 'Finished' };
    const VER = { 0x0300: 'SSL 3.0', 0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3' };
    while (o + 5 <= pl.length && recs.length < 16) {
      const ct = pl[o], ver = u16(pl, o + 1), len = u16(pl, o + 3), body = pl.subarray(o + 5, Math.min(pl.length, o + 5 + len));
      let desc = CT[ct] || 'Record ' + ct;
      if (ct === 22 && body.length >= 4) {
        const ht = body[0];
        desc = HS[ht] && len >= 4 && (body[1] << 16 | body[2] << 8 | body[3]) <= len - 4 ? HS[ht] : 'Encrypted Handshake Message';
        if (ht === 1 && desc === 'Client Hello') { const x = helloExt(body); sni = x.sni; alpn = x.alpn; }
      }
      const kids = [F('Content type', `${CT[ct] || ct} (${ct})`, off + o, 1), F('Version', VER[ver] || '0x' + ver.toString(16), off + o + 1, 2), F('Length', len, off + o + 3, 2)];
      if (sni && desc === 'Client Hello') kids.push(F('Server Name (SNI)', sni, off + o + 5, body.length));
      if (alpn.length && desc === 'Client Hello') kids.push(F('ALPN', alpn.join(', '), off + o + 5, body.length));
      fields.push(F(`TLS record: ${desc}`, '', off + o, 5 + len, kids));
      recs.push(desc); o += 5 + len;
      if (!len) break;
    }
    p.layers.push({ name: 'TLS', title: 'Transport Layer Security', off, len: pl.length, fields });
    p.protos.add('tls'); p.proto = 'TLS'; p.tls = { sni, alpn, recs };
    if (sni) put(p, 'tls.sni', sni);
    if (recs.includes('Client Hello')) put(p, 'tls.handshake.client_hello', 1);
    p.info = [...new Set(recs)].join(', ') + (sni ? ` (SNI: ${sni})` : '');
  }
  function helloExt(b) {
    const r = { sni: '', alpn: [] };
    try {
      let o = 38; o += 1 + b[o]; o += 2 + u16(b, o); o += 1 + b[o];
      const end = Math.min(b.length, o + 2 + u16(b, o)); o += 2;
      while (o + 4 <= end) {
        const t = u16(b, o), l = u16(b, o + 2), v = o + 4;
        if (t === 0 && l > 5) r.sni = latin1(b, v + 5, u16(b, v + 3));
        if (t === 16 && l > 2) { let q = v + 2; while (q < v + l) { const n = b[q]; r.alpn.push(latin1(b, q + 1, n)); q += 1 + n; } }
        o = v + l;
      }
    } catch (e) { /* partial hello */ }
    return r;
  }
  function readName(m, o) {
    const parts = []; let jumped = false, ret = o, guard = 0;
    while (guard++ < 128) {
      if (o >= m.length) throw new RangeError('name');
      const l = m[o];
      if (l === 0) { o++; break; }
      if ((l & 0xc0) === 0xc0) { if (!jumped) ret = o + 2; jumped = true; o = ((l & 0x3f) << 8) | m[o + 1]; continue; }
      parts.push(latin1(m, o + 1, l)); o += 1 + l;
    }
    return [parts.join('.') || '<Root>', jumped ? ret : o];
  }
  function dns(p, d, off, len, name) {
    const m = d.subarray(off, off + len); if (m.length < 12) return;
    const id = u16(m, 0), fl = u16(m, 2), qd = u16(m, 4), an = u16(m, 6), ns = u16(m, 8), ar = u16(m, 10);
    const qr = fl >> 15, rc = fl & 15, idh = '0x' + id.toString(16).padStart(4, '0');
    const RC = { 0: 'No error', 1: 'Format error', 2: 'Server failure', 3: 'No such name', 5: 'Refused' };
    const fields = [F('Transaction ID', idh, off, 2), F('Flags', `${qr ? 'Response' : 'Query'}${qr ? ', ' + (RC[rc] || 'rcode ' + rc) : ''}`, off + 2, 2), F('Questions', qd, off + 4, 2), F('Answers', an, off + 6, 2)];
    let o = 12; const qs = [], ans = [];
    for (let k = 0; k < Math.min(qd, 16); k++) {
      const [nm, no] = readName(m, o), qt = u16(m, no); qs.push({ name: nm, type: DNSTYPE[qt] || qt });
      fields.push(F(`Query: ${nm}`, `type ${DNSTYPE[qt] || qt}`, off + o, no + 4 - o)); o = no + 4;
    }
    for (let k = 0; k < Math.min(an + ns + ar, 40); k++) {
      const [nm, no] = readName(m, o), t = u16(m, no), ttl = u32(m, no + 4), rl = u16(m, no + 8), rd = no + 10;
      let val;
      if (t === 1 && rl === 4) val = ip4Str(m, rd);
      else if (t === 28 && rl === 16) val = ip6Str(m, rd);
      else if (t === 5 || t === 2 || t === 12) val = readName(m, rd)[0];
      else if (t === 15) val = readName(m, rd + 2)[0];
      else if (t === 16) { const out = []; let q = rd; while (q < rd + rl) { out.push(latin1(m, q + 1, m[q])); q += 1 + m[q]; } val = '"' + printable(out.join('')) + '"'; }
      else val = rl + ' bytes';
      const sec = k < an ? 'Answer' : k < an + ns ? 'Authority' : 'Additional';
      if (k < an) ans.push({ name: nm, type: DNSTYPE[t] || t, val });
      fields.push(F(`${sec}: ${nm}`, `${DNSTYPE[t] || t} ${val} (TTL ${ttl}s)`, off + o, rd + rl - o)); o = rd + rl;
    }
    p.layers.push({ name, title: name === 'DNS' ? 'Domain Name System' : name === 'MDNS' ? 'Multicast DNS' : 'Link-local Multicast Name Resolution', off, len, fields });
    p.protos.add('dns'); p.protos.add(name.toLowerCase()); p.proto = name;
    p.dns = { id, qr, rc, qs, ans };
    qs.forEach(q => { put(p, 'dns.qry.name', q.name); put(p, 'dns.qry.type', q.type); });
    ans.forEach(a => { if (a.type === 'A' || a.type === 'AAAA') put(p, 'dns.a', a.val); });
    put(p, 'dns.flags.response', qr);
    const qtxt = qs.map(q => `${q.type} ${q.name}`).join(', ');
    p.info = qr ? `Standard query response ${idh} ${rc ? (RC[rc] || 'error') + ' ' : ''}${qtxt}${ans.length ? ' → ' + ans.slice(0, 3).map(a => `${a.type} ${a.val}`).join(', ') : ''}` : `Standard query ${idh} ${qtxt}`;
  }
  function dhcp(p, d, off, pl) {
    if (pl.length < 240) return label(p, 'DHCP', 'Dynamic Host Configuration Protocol', off, pl, 'DHCP');
    const xid = u32(pl, 4), ch = macStr(pl, 28), MT = { 1: 'Discover', 2: 'Offer', 3: 'Request', 4: 'Decline', 5: 'ACK', 6: 'NAK', 7: 'Release', 8: 'Inform' };
    const fields = [F('Message type', pl[0] === 1 ? 'Boot request' : 'Boot reply', off, 1), F('Transaction ID', '0x' + xid.toString(16), off + 4, 4), F('Your IP', ip4Str(pl, 16), off + 16, 4), F('Client MAC', ch, off + 28, 6)];
    let o = 240, mt = 0, host = '';
    while (o < pl.length && pl[o] !== 255) {
      const c = pl[o]; if (c === 0) { o++; continue; }
      const l = pl[o + 1];
      if (c === 53) mt = pl[o + 2];
      if (c === 12) host = latin1(pl, o + 2, l);
      if (c === 50) fields.push(F('Requested IP', ip4Str(pl, o + 2), off + o, l + 2));
      o += 2 + l;
    }
    if (host) fields.push(F('Host name', host, off, 0));
    p.layers.push({ name: 'DHCP', title: 'Dynamic Host Configuration Protocol', off, len: pl.length, fields });
    p.protos.add('dhcp'); p.proto = 'DHCP'; p.info = `DHCP ${MT[mt] || 'message'} - Transaction ID 0x${xid.toString(16)}${host ? ' (' + host + ')' : ''}`;
  }

  /* ---------- whole-capture analysis ---------- */
  const isPrivate = ip => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|fe80:|fc|fd|::1$)/i.test(ip);
  function streamKey(p) {
    const t = p.tcp ? 'tcp' : 'udp', x = p.tcp || p.udp, a = `${p.ip.src}:${x.sp}`, b = `${p.ip.dst}:${x.dp}`;
    return a < b ? `${t}|${a}|${b}` : `${t}|${b}|${a}`;
  }
  /* onProgress(done, total, stage) is optional; the worker uses it for its progress bar. */
  function analyze(raw, onProgress) {
    const n = raw.length, packets = new Array(n), step = Math.max(2000, Math.ceil(n / 100));
    for (let i = 0; i < n; i++) { packets[i] = dissect(raw[i], i); if (onProgress && i % step === 0) onProgress(i, n, 'Decoding packets'); }
    if (onProgress) onProgress(n, n, 'Looking for attacks');
    const t0 = packets.length ? packets[0].ts : 0;
    const convs = new Map(), streams = [], tcpState = new Map();
    for (const p of packets) {
      p.rel = p.ts - t0;
      let key, kind, A, B;
      if (p.ip && (p.tcp || p.udp)) {
        key = streamKey(p); kind = p.tcp ? 'TCP' : 'UDP';
        const [, a, b] = key.split('|'); A = a; B = b;
      } else if (p.ip) { kind = p.ip.v === 6 ? 'IPv6' : 'IPv4'; [A, B] = [p.ip.src, p.ip.dst].sort(); key = `${kind}|${A}|${B}|${p.proto}`; kind = p.proto; }
      else if (p.mac) { kind = p.proto; [A, B] = [p.mac.src, p.mac.dst].sort(); key = `L2|${A}|${B}|${p.proto}`; }
      if (key) {
        let c = convs.get(key);
        if (!c) { c = { id: convs.size, key, kind, a: A, b: B, pkts: 0, bytes: 0, ab: 0, ba: 0, start: p.rel, end: p.rel, frames: [] }; convs.set(key, c); if (p.tcp) streams.push(c); }
        c.pkts++; c.bytes += p.len; c.end = p.rel; c.frames.push(p.no);
        const fromA = p.ip && (p.tcp || p.udp) ? `${p.ip.src}:${(p.tcp || p.udp).sp}` === A : (p.ip ? p.ip.src : p.mac.src) === A;
        if (fromA) c.ab += p.len; else c.ba += p.len;
        p.conv = c.id; p.fromA = fromA; put(p, 'conv', c.id);
      }
      if (p.tcp) {
        const st = tcpState.get(key) || {}; tcpState.set(key, st);
        p.stream = streams.indexOf(convs.get(key));
        const dir = p.fromA ? 'a' : 'b', oth = p.fromA ? 'b' : 'a', t = p.tcp;
        if (st[dir] == null || (t.fl & 2)) st[dir] = t.seq;
        t.rseq = (t.seq - st[dir]) >>> 0;
        t.rack = (t.fl & 16) && st[oth] != null ? (t.ack - st[oth]) >>> 0 : 0;
        if (p.proto === 'TCP') p.info = `${t.sp} → ${t.dp} [${t.fs.join(', ')}] Seq=${t.rseq}${t.fl & 16 ? ' Ack=' + t.rack : ''} Win=${t.win} Len=${t.plen}`;
        put(p, 'tcp.stream', p.stream);
      }
    }
    const convList = [...convs.values()];
    const insights = detect(packets, convList);
    const flagged = new Set(); insights.forEach(x => x.frames.forEach(n => flagged.add(n)));
    packets.forEach(p => { if (flagged.has(p.no)) p.flag = true; });
    insights.forEach((x, i) => new Set(x.frames).forEach(n => put(packets[n - 1], 'finding', i + 1)));
    return { packets, convs: convList, insights, stats: stats(packets), duration: packets.length ? packets[packets.length - 1].rel : 0 };
  }

  function stats(packets) {
    const proto = new Map(), hosts = new Map(); let bytes = 0;
    for (const p of packets) {
      bytes += p.len;
      const e = proto.get(p.proto) || { name: p.proto, pkts: 0, bytes: 0 }; e.pkts++; e.bytes += p.len; proto.set(p.proto, e);
      if (p.ip) for (const [ip, dir] of [[p.ip.src, 'tx'], [p.ip.dst, 'rx']]) {
        const h = hosts.get(ip) || { ip, tx: 0, rx: 0, pkts: 0 }; h[dir] += p.len; h.pkts++; hosts.set(ip, h);
      }
    }
    return { bytes, protocols: [...proto.values()].sort((a, b) => b.pkts - a.pkts), hosts: [...hosts.values()].sort((a, b) => (b.tx + b.rx) - (a.tx + a.rx)) };
  }

  function mask(s) { if (!s) return ''; if (s.length <= 3) return '•'.repeat(s.length); return s[0] + '•'.repeat(Math.max(3, s.length - 2)) + s[s.length - 1]; }
  function entropy(s) { const c = {}; for (const ch of s) c[ch] = (c[ch] || 0) + 1; let e = 0; for (const k in c) { const q = c[k] / s.length; e -= q * Math.log2(q); } return e; }
  const baseDomain = n => n.split('.').slice(-2).join('.');

  function detect(packets, convs) {
    const out = [];
    // 1. Port scans
    const syn = new Map();
    for (const p of packets) if (p.tcp && p.ip && (p.tcp.fl & 0x12) === 0x02) {
      const k = p.ip.src + '>' + p.ip.dst; const e = syn.get(k) || { src: p.ip.src, dst: p.ip.dst, ports: new Set(), frames: [] };
      e.ports.add(p.tcp.dp); e.frames.push(p.no); syn.set(k, e);
    }
    for (const e of syn.values()) if (e.ports.size >= 10) {
      const open = new Set(), resp = [];
      for (const p of packets) if (p.tcp && p.ip && p.ip.src === e.dst && p.ip.dst === e.src && e.ports.has(p.tcp.sp)) { resp.push(p.no); if ((p.tcp.fl & 0x12) === 0x12) open.add(p.tcp.sp); }
      const ports = [...open].sort((a, b) => a - b);
      out.push({ sev: 'high', kind: 'scan', title: `Port scan: ${e.src} probed ${e.ports.size} ports on ${e.dst}`,
        what: `${e.src} knocked on ${e.ports.size} different doors (ports) of ${e.dst} in quick succession, without ever finishing a real conversation. That is what scanning tools like nmap do to map which services a machine is running.`,
        why: ports.length ? `${ports.length} port${ports.length > 1 ? 's' : ''} answered "open": ${ports.map(portName).join(', ')}. An attacker now knows exactly what to try next.` : 'No port answered "open", so the scan found nothing to attack, but someone was looking.',
        todo: `Find out who owns ${e.src}. If it is not an authorised security test, isolate it and close or firewall the services that answered on ${e.dst}.`,
        frames: [...e.frames, ...resp].sort((a, b) => a - b), evidence: ports.map(pt => `Open: ${portName(pt)}`) });
    }
    // 2. ARP spoofing
    const claims = new Map();
    for (const p of packets) if (p.arp && p.arp.si !== '0.0.0.0') {
      const e = claims.get(p.arp.si) || { macs: new Map(), frames: [] };
      e.macs.set(p.arp.sm, (e.macs.get(p.arp.sm) || 0) + 1); e.frames.push(p.no); claims.set(p.arp.si, e);
    }
    for (const [ip, e] of claims) if (e.macs.size > 1) {
      const list = [...e.macs].sort((a, b) => a[1] - b[1]);
      const sus = list.slice(1).sort((a, b) => b[1] - a[1])[0] || list[0];
      out.push({ sev: 'critical', kind: 'arp', title: `ARP spoofing: ${e.macs.size} devices claim to be ${ip}`,
        what: `On a local network, ARP is how devices find each other ("who is ${ip}?"). Here ${e.macs.size} different network cards answered for ${ip}: ${list.map(([m, n]) => `${m} (${n}×)`).join(', ')}. Only one of them can be real.`,
        why: `This is the classic way to put yourself in the middle of other people's traffic. If ${ip} is the router, every device that believed the fake answer is now sending its internet traffic through the attacker, who can read or change it.`,
        todo: `The most likely impostor is ${sus[0]} (it sent the most claims). Locate that device by its MAC address on your switch or Wi-Fi controller, and enable Dynamic ARP Inspection or static ARP entries for the gateway.`,
        frames: e.frames, evidence: list.map(([m, n]) => `${m} claimed ${ip} ${n} time${n > 1 ? 's' : ''}`) });
    }
    // 3. Cleartext credentials
    const creds = []; const pend = new Map();
    for (const p of packets) for (const c of p.creds) {
      const k = c.proto + '|' + (p.tcp ? p.stream : p.no);
      if (c.part === 'user') { pend.set(k, { ...c, frames: [p.no] }); continue; }
      if (c.part === 'pass') { const u = pend.get(k) || { ...c, user: '', frames: [] }; u.secret = c.secret; u.frames.push(p.no); creds.push(u); pend.delete(k); continue; }
      creds.push({ ...c, frames: [p.no] });
    }
    pend.forEach(u => creds.push({ ...u, secret: '' }));
    if (creds.length) out.push({ sev: 'critical', kind: 'creds', title: `${creds.length} password${creds.length > 1 ? 's' : ''} sent in plain text`,
      what: `These logins travelled across the network unencrypted. Anyone who can see the traffic (on the same Wi-Fi, a compromised router, or the attacker from the ARP spoofing above) can read them exactly as shown here.`,
      why: 'Reused passwords make this worse: one leaked login often opens other accounts too.',
      todo: 'Change these passwords now. Then switch the services to their encrypted versions: HTTPS instead of HTTP, SFTP or FTPS instead of FTP, SSH instead of Telnet.',
      frames: creds.flatMap(c => c.frames), evidence: [], creds: creds.map(c => ({ proto: c.proto, host: c.host, user: c.user, secret: c.secret, masked: mask(c.secret), where: c.where })) });
    // 4. DNS tunnelling
    const dom = new Map();
    for (const p of packets) if (p.dns && !p.dns.qr) for (const q of p.dns.qs) {
      const labels = q.name.split('.'), longest = labels.reduce((a, b) => b.length > a.length ? b : a, '');
      if (longest.length >= 30 || (longest.length >= 20 && entropy(longest) > 3.8)) {
        const b = baseDomain(q.name); const e = dom.get(b) || { n: 0, chars: 0, frames: [], sample: q.name }; e.n++; e.chars += q.name.length - b.length - 1; e.frames.push(p.no); dom.set(b, e);
      }
    }
    for (const [b, e] of dom) if (e.n >= 4) {
      const ans = packets.filter(p => p.dns && p.dns.qr && p.dns.qs.some(q => q.name.endsWith(b))).map(p => p.no);
      out.push({ sev: 'high', kind: 'dnstunnel', title: `Possible data theft over DNS to ${b}`,
        what: `${e.n} DNS lookups asked for strange, very long random-looking names under ${b}, for example ${e.sample.slice(0, 60)}${e.sample.length > 60 ? '…' : ''}. Normal websites don't have names like that.`,
        why: `This is how malware sneaks data out of a network: it hides chunks of the data inside the names it "looks up", because DNS is almost never blocked. About ${Math.round(e.chars * 0.6)} bytes may have left this way.`,
        todo: `Find the machine that sent these lookups and check it for malware. Block ${b} at your DNS resolver and consider DNS monitoring that flags long or high-entropy names.`,
        frames: [...e.frames, ...ans].sort((x, y) => x - y), evidence: [`${e.n} suspicious lookups`, `Example: ${e.sample}`] });
    }
    // 5. Ping sweep
    const pings = new Map();
    for (const p of packets) if (p.icmp && ((p.icmp.t === 8 && !p.icmp.v6) || (p.icmp.t === 128 && p.icmp.v6))) { const e = pings.get(p.ip.src) || { t: new Set(), frames: [] }; e.t.add(p.ip.dst); e.frames.push(p.no); pings.set(p.ip.src, e); }
    for (const [src, e] of pings) if (e.t.size >= 10) out.push({ sev: 'medium', kind: 'sweep', title: `Ping sweep: ${src} pinged ${e.t.size} hosts`,
      what: `${src} sent "are you there?" pings to ${e.t.size} different addresses. That is a quick way to find out which machines exist on a network.`,
      why: 'Often the first step before a port scan. Harmless if it is your monitoring system, suspicious if not.', todo: `Confirm whether ${src} is a known monitoring or admin machine.`, frames: e.frames, evidence: [] });
    // 6. SYN flood
    const half = new Map();
    for (const p of packets) if (p.tcp && (p.tcp.fl & 0x12) === 0x02) { const k = p.ip.dst + ':' + p.tcp.dp; const e = half.get(k) || { srcs: new Set(), n: 0, frames: [] }; e.srcs.add(p.ip.src); e.n++; if (e.frames.length < 500) e.frames.push(p.no); half.set(k, e); }
    for (const [k, e] of half) if (e.n >= 200 && e.srcs.size >= 20) out.push({ sev: 'high', kind: 'flood', title: `Possible SYN flood against ${k}`,
      what: `${e.n} connection attempts from ${e.srcs.size} different addresses hit ${k}. A flood like this tries to exhaust the server so real users can't connect.`,
      why: 'Denial-of-service attacks take services offline.', todo: 'Enable SYN cookies and rate limiting, or ask your provider about DDoS protection.', frames: e.frames, evidence: [] });
    // 7. Unencrypted services
    const plain = new Map();
    for (const p of packets) for (const pr of ['http', 'ftp', 'telnet', 'pop', 'imap', 'smtp']) if (p.protos.has(pr)) {
      const e = plain.get(pr) || { hosts: new Set(), frames: [] }; e.hosts.add(p.ip ? (p.http && p.http.hdr.host) || p.dst : p.dst); if (e.frames.length < 300) e.frames.push(p.no); plain.set(pr, e);
    }
    if (plain.size) {
      const names = { http: 'HTTP (web)', ftp: 'FTP (file transfer)', telnet: 'Telnet (remote terminal)', pop: 'POP3 (mail)', imap: 'IMAP (mail)', smtp: 'SMTP (mail)' };
      out.push({ sev: 'medium', kind: 'plain', title: `Unencrypted traffic: ${[...plain.keys()].map(k => k.toUpperCase()).join(', ')}`,
        what: `Some traffic used old protocols with no encryption: ${[...plain].map(([k, e]) => `${names[k]} to ${[...e.hosts].slice(0, 3).join(', ')}`).join('; ')}.`,
        why: 'Anything sent this way, including pages, files, cookies and passwords, can be read and changed by anyone on the path.',
        todo: 'Move these services to their encrypted versions (HTTPS, SFTP, SSH, IMAPS/POP3S/SMTPS).',
        frames: [...plain.values()].flatMap(e => e.frames).sort((a, b) => a - b), evidence: [] });
    }
    const rank = { critical: 0, high: 1, medium: 2, info: 3 };
    return out.sort((a, b) => rank[a.sev] - rank[b.sev]);
  }

  /* ---------- plain-English description of one packet ---------- */
  function explain(p) {
    const s = p.ip ? p.ip.src : p.src, d = p.ip ? p.ip.dst : p.dst;
    if (p.malformed) return 'This packet is cut off or damaged, so it could not be fully read.';
    if (p.arp) {
      const a = p.arp;
      if (a.op === 1) return a.si === a.ti ? `${a.si} announces its own address to the whole local network (a "gratuitous" ARP).` : `${a.si} shouts to the local network: "Who has ${a.ti}? Tell me your hardware address."`;
      return `Answer on the local network: "${a.si} is at hardware address ${a.sm}." Devices that hear this will send ${a.si}'s traffic to that card.`;
    }
    if (p.dns) {
      const q = p.dns.qs[0]; if (!q) return `DNS message between ${s} and ${d}.`;
      if (!p.dns.qr) return `${s} asks the name server ${d}: "What is the ${q.type === 'A' ? 'IPv4 address' : q.type === 'AAAA' ? 'IPv6 address' : q.type + ' record'} of ${q.name}?"`;
      if (p.dns.rc === 3) return `The name server says ${q.name} does not exist.`;
      return `The name server replies: ${q.name} is ${p.dns.ans.length ? p.dns.ans.map(a => a.val).slice(0, 3).join(', ') : 'unknown (no answer)'}.`;
    }
    if (p.creds.length) { const c = p.creds[0]; return `${s} sends ${c.part === 'user' ? 'a username' : 'login details'} to ${p.http && p.http.hdr.host || d} over ${c.proto.split(' ')[0]}, in plain text that anyone on the network can read.`; }
    if (p.http) {
      const h = p.http;
      if (h.method) return `${s} asks the web server ${h.hdr.host || d} for ${h.uri} (${h.method} request, unencrypted).`;
      if (h.status) return `The web server replies with status ${h.status}${h.status < 300 ? ' (OK)' : h.status < 400 ? ' (redirect)' : h.status < 500 ? ' (client error)' : ' (server error)'}${h.hdr['content-type'] ? `, sending ${h.hdr['content-type'].split(';')[0]}` : ''}.`;
    }
    if (p.tls) {
      if (p.tls.recs.includes('Client Hello')) return `${s} starts an encrypted connection${p.tls.sni ? ` and says it wants to talk to ${p.tls.sni}` : ''}. The name is visible; everything after this is encrypted.`;
      if (p.tls.recs.includes('Server Hello')) return `The server ${s} agrees on encryption settings with ${d}.`;
      if (p.tls.recs.includes('Application Data')) return `Encrypted data from ${s} to ${d}. The content can't be read without the session keys.`;
      return `TLS (encryption) housekeeping between ${s} and ${d}.`;
    }
    if (p.protos.has('ftp')) return `${s} and ${d} exchange FTP commands in plain text: "${p.info.replace(/^(Request|Response): /, '')}".`;
    if (p.protos.has('telnet')) return `Telnet keystrokes or screen output between ${s} and ${d}, unencrypted.`;
    if (p.dhcp || p.protos.has('dhcp')) return `A device is asking for, or being given, an IP address automatically (DHCP).`;
    if (p.icmp) {
      const t = p.icmp.t, v6 = p.icmp.v6;
      if ((!v6 && t === 8) || (v6 && t === 128)) return `${s} pings ${d}: "Are you there?"`;
      if ((!v6 && t === 0) || (v6 && t === 129)) return `${s} answers the ping: "Yes, I'm here."`;
      if (!v6 && t === 3) return `A router or host tells ${d} that its packet could not be delivered.`;
      return `Network control message (${p.info}) from ${s} to ${d}.`;
    }
    if (p.tcp) {
      const t = p.tcp, f = t.fl, svc = PORTS[t.dp] ? ` (${PORTS[t.dp]})` : '';
      if ((f & 0x12) === 0x02) return `${s} asks ${d} to open a connection on port ${t.dp}${svc}. Step 1 of the TCP handshake.`;
      if ((f & 0x12) === 0x12) return `${s} accepts the connection on port ${t.sp}${PORTS[t.sp] ? ` (${PORTS[t.sp]})` : ''}. Step 2 of the handshake; the port is open.`;
      if (f & 4) return `${s} refuses or abruptly ends the connection with ${d} (reset)${t.sp && PORTS[t.sp] ? `; nothing is listening on ${portName(t.sp)}` : ''}.`;
      if (f & 1) return `${s} politely closes its side of the connection to ${d}.`;
      if (t.plen) return `${s} sends ${t.plen} bytes of data to ${d} on port ${t.dp}${svc}.`;
      return `${s} confirms it received ${d}'s data (acknowledgement).`;
    }
    if (p.udp) return `${s} sends a ${p.udp.plen}-byte UDP message to ${d} on port ${portName(p.udp.dp)}.`;
    return `${p.proto} frame from ${s || 'unknown'} to ${d || 'unknown'}.`;
  }

  /* ---------- reassemble a TCP stream ---------- */
  function followStream(cap, convId) {
    const c = cap.convs[convId]; if (!c) return [];
    const seen = { a: new Set(), b: new Set() }, out = [];
    for (const n of c.frames) {
      const p = cap.packets[n - 1]; if (!p.tcp || !p.tcp.plen) continue;
      const dir = p.fromA ? 'a' : 'b'; if (seen[dir].has(p.tcp.seq)) continue; seen[dir].add(p.tcp.seq);
      const last = out[out.length - 1];
      const txt = latin1(p.tcp.pl, 0, p.tcp.plen);
      if (last && last.dir === dir) last.text += txt; else out.push({ dir, text: txt, from: dir === 'a' ? c.a : c.b });
    }
    return out;
  }

  /* ---------- display filters ---------- */
  const PROTOS = new Set(['frame', 'eth', 'vlan', 'arp', 'ip', 'ipv6', 'tcp', 'udp', 'icmp', 'icmpv6', 'igmp', 'dns', 'mdns', 'llmnr', 'http', 'tls', 'ftp', 'telnet', 'smtp', 'pop', 'imap', 'dhcp', 'ntp', 'quic', 'ssdp', 'nbns', 'ssh', 'gre', 'esp']);
  const FIELDS = new Set(['frame.number', 'frame.len', 'eth.src', 'eth.dst', 'eth.addr', 'vlan.id', 'arp.src.ip', 'arp.dst.ip', 'arp.opcode', 'ip.src', 'ip.dst', 'ip.addr', 'ip.ttl', 'ip.proto', 'ipv6.src', 'ipv6.dst', 'ipv6.addr',
    'tcp.srcport', 'tcp.dstport', 'tcp.port', 'tcp.len', 'tcp.stream', 'tcp.flags.syn', 'tcp.flags.ack', 'tcp.flags.fin', 'tcp.flags.rst', 'tcp.flags.psh', 'tcp.flags.urg', 'tcp.flags.ece', 'tcp.flags.cwr', 'udp.srcport', 'udp.dstport', 'udp.port', 'port',
    'icmp.type', 'icmpv6.type', 'dns.qry.name', 'dns.qry.type', 'dns.a', 'dns.flags.response', 'http.host', 'http.request.method', 'http.request.uri', 'http.response.code', 'http.user_agent', 'http.request', 'http.response', 'tls.sni', 'tls.handshake.client_hello', 'conv', 'finding']);
  const ALIAS = { 'tcp.flags.reset': 'tcp.flags.rst', 'ip.host': 'ip.addr', host: 'ip.addr', addr: 'ip.addr', 'frame.no': 'frame.number' };
  function ipNum(s) { const m = s.split('.'); if (m.length !== 4) return null; return m.reduce((a, b) => a * 256 + (+b), 0); }
  function cidrMatch(ip, cidr) { const [net, bits] = cidr.split('/'); const a = ipNum(ip), b = ipNum(net); if (a == null || b == null) return false; const n = +bits; if (n === 0) return true; const sh = 2 ** (32 - n); return Math.floor(a / sh) === Math.floor(b / sh); }

  function compile(src) {
    const s = src.trim(); if (!s) return null;
    const re = /\s*(\(|\)|&&|\|\||!=|==|>=|<=|>|<|!|\{|\}|,|"(?:[^"\\]|\\.)*"|[A-Za-z0-9_.:\-\/]+)/y;
    const toks = []; re.lastIndex = 0;
    while (re.lastIndex < s.length) {
      const at = re.lastIndex, m = re.exec(s);
      if (!m) { if (/^\s*$/.test(s.slice(at))) break; throw new Error(`Unexpected character "${s.slice(at).trim()[0]}"`); }
      toks.push(m[1]);
    }
    let i = 0;
    const peek = () => toks[i], next = () => toks[i++];
    const word = (t, ...w) => t != null && w.includes(t.toLowerCase());
    const OPS = { '==': 'eq', eq: 'eq', '!=': 'ne', ne: 'ne', '>': 'gt', gt: 'gt', '<': 'lt', lt: 'lt', '>=': 'ge', ge: 'ge', '<=': 'le', le: 'le', contains: 'contains', matches: 'matches', in: 'in' };
    function orE() { let l = andE(); while (peek() === '||' || word(peek(), 'or')) { next(); const r = andE(), a = l; l = p => a(p) || r(p); } return l; }
    function andE() { let l = notE(); while (peek() === '&&' || word(peek(), 'and')) { next(); const r = notE(), a = l; l = p => a(p) && r(p); } return l; }
    function notE() { if (peek() === '!' || word(peek(), 'not')) { next(); const e = notE(); return p => !e(p); } return prim(); }
    function value() {
      const t = next(); if (t == null) throw new Error('Expected a value at the end');
      if (t[0] === '"') return JSON.parse(t);
      if (/^[()&|!]/.test(t)) throw new Error(`Expected a value but found "${t}"`);
      return t;
    }
    function prim() {
      const t = next();
      if (t == null) throw new Error('The filter ends too early');
      if (t === '(') { const e = orE(); if (next() !== ')') throw new Error('Missing closing ")"'); return e; }
      if (word(t, 'host')) { const v = value(); return p => (p.f['ip.addr'] || []).includes(v); }
      if (/^\d{1,3}(\.\d{1,3}){3}(\/\d+)?$/.test(t)) return t.includes('/') ? p => (p.f['ip.addr'] || []).some(x => cidrMatch(x, t)) : p => (p.f['ip.addr'] || []).includes(t);
      const name = ALIAS[t.toLowerCase()] || t.toLowerCase();
      const op = peek() && OPS[peek().toLowerCase()];
      if (!op) {
        if (FIELDS.has(name)) return p => !!(p.f[name] && p.f[name].length && p.f[name].some(v => v !== 0));
        if (PROTOS.has(name)) return p => p.protos.has(name);
        throw new Error(`"${t}" is not a protocol or field I know. Try tcp, dns, http, ip.addr, tcp.port …`);
      }
      if (!FIELDS.has(name)) throw new Error(`"${t}" is not a field I know. Try ip.addr, tcp.port, dns.qry.name, http.host, tls.sni …`);
      next();
      if (op === 'in') {
        if (next() !== '{') throw new Error('"in" needs a set like {80 443}');
        const set = new Set(); while (peek() != null && peek() !== '}') { const v = value(); if (v !== ',') set.add(String(v).toLowerCase()); }
        if (next() !== '}') throw new Error('Missing closing "}"');
        return p => (p.f[name] || []).some(v => set.has(String(v).toLowerCase()));
      }
      const v = value(), vl = String(v).toLowerCase(), vn = Number(v);
      let rx = null; if (op === 'matches') { try { rx = new RegExp(v, 'i'); } catch (e) { throw new Error('Invalid regular expression'); } }
      const cmp = x => {
        const xs = String(x).toLowerCase();
        switch (op) {
          case 'eq': return v.includes('/') && /addr|src|dst/.test(name) ? cidrMatch(xs, v) : (isNaN(vn) || typeof x !== 'number' ? xs === vl : x === vn);
          case 'contains': return xs.includes(vl);
          case 'matches': return rx.test(xs);
          case 'gt': return +x > vn; case 'lt': return +x < vn; case 'ge': return +x >= vn; case 'le': return +x <= vn;
        }
        return false;
      };
      if (op === 'ne') return p => { const a = p.f[name] || []; return a.length > 0 && !a.some(x => String(x).toLowerCase() === vl); };
      return p => (p.f[name] || []).some(cmp);
    }
    const e = orE();
    if (i < toks.length) throw new Error(`Unexpected "${toks[i]}". Join conditions with && or ||`);
    return e;
  }

  /* ---------- compact, privacy-safe digest of a capture for an LLM ---------- */
  function summarize(cap, name) {
    const fB = n => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB';
    const L = [], P = cap.packets;
    L.push(`CAPTURE: ${name || 'capture'} | ${P.length} packets | ${cap.duration.toFixed(2)} s | ${fB(cap.stats.bytes)}`);
    L.push('', 'PROTOCOLS (packets): ' + cap.stats.protocols.slice(0, 12).map(p => `${p.name} ${p.pkts}`).join(', '));
    L.push('', 'TOP HOSTS (sent/received):');
    cap.stats.hosts.slice(0, 12).forEach(h => L.push(`- ${h.ip}${isPrivate(h.ip) ? ' (private)' : ''}: ${fB(h.tx)} / ${fB(h.rx)}`));
    L.push('', 'TOP CONVERSATIONS:');
    [...cap.convs].sort((a, b) => b.bytes - a.bytes).slice(0, 15).forEach(c => L.push(`- ${c.kind} ${c.a} <-> ${c.b}: ${c.pkts} pkts, ${fB(c.bytes)}, ${(c.end - c.start).toFixed(2)} s, starts at ${c.start.toFixed(2)} s`));
    const dns = new Map(), sni = new Set(), http = [], arp = new Map();
    for (const p of P) {
      if (p.dns && p.dns.qr) for (const q of p.dns.qs) dns.set(q.name, p.dns.ans.map(a => a.val).slice(0, 2).join(', ') || (p.dns.rc ? 'error' : '-'));
      if (p.dns && !p.dns.qr) for (const q of p.dns.qs) if (!dns.has(q.name)) dns.set(q.name, '(no reply seen)');
      if (p.tls && p.tls.sni) sni.add(p.tls.sni);
      if (p.http && http.length < 20) http.push(`- ${p.rel.toFixed(2)} s ${p.ip ? p.ip.src : ''} -> ${p.http.hdr.host || p.dst}: ${p.http.method ? p.http.method + ' ' + p.http.uri.slice(0, 80) : 'response ' + p.http.status}`);
      if (p.arp) { const s = arp.get(p.arp.si) || new Set(); s.add(p.arp.sm); arp.set(p.arp.si, s); }
    }
    if (dns.size) { L.push('', `DNS NAMES LOOKED UP (${dns.size}):`); [...dns].slice(0, 40).forEach(([n, a]) => L.push(`- ${n.length > 90 ? n.slice(0, 90) + '…' : n} -> ${a}`)); }
    if (sni.size) L.push('', 'TLS SERVER NAMES: ' + [...sni].slice(0, 30).join(', '));
    if (http.length) { L.push('', 'PLAINTEXT HTTP:'); L.push(...http); }
    if (arp.size) { L.push('', 'ARP (IP -> MACs claiming it):'); [...arp].slice(0, 20).forEach(([ip, m]) => L.push(`- ${ip} -> ${[...m].join(', ')}`)); }
    L.push('', `AUTOMATED FINDINGS (${cap.insights.length}):`);
    if (!cap.insights.length) L.push('- none');
    cap.insights.forEach(x => {
      L.push(`- [${x.sev}] ${x.title}. ${x.what}`);
      (x.evidence || []).slice(0, 5).forEach(e => L.push(`    * ${e}`));
      (x.creds || []).forEach(c => L.push(`    * ${c.proto} to ${c.host}: user "${c.user || '?'}", password ${c.secret ? 'captured (hidden here)' : 'not captured'}`));
    });
    const s = L.join('\n');
    return s.length > 14000 ? s.slice(0, 14000) + '\n…(truncated)' : s;
  }
  /* Packets coming back from the worker have no layer tree (it is the bulk of the
     memory); rebuild it for the one packet being inspected. */
  function layersOf(p) {
    if (!p.layers) p.layers = dissect({ ts: p.ts, len: p.len, data: p.data, link: p.link }, p.no - 1).layers;
    return p.layers;
  }
  function packetDigest(p) {
    layersOf(p);
    return `Packet ${p.no} at ${p.rel.toFixed(4)} s, ${p.len} bytes: ${p.src} -> ${p.dst}, ${p.proto}: ${p.info}\nLayers: ${p.layers.map(l => l.title).join(' | ')}`;
  }

  return { parseCapture, analyze, dissect, layersOf, compile, explain, followStream, portName, mask, isPrivate, summarize, packetDigest };
})();
if (typeof module !== 'undefined') module.exports = Core;
