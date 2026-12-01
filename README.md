<p align="center"><img src="images/logo.svg" width="170" alt="trawl"></p>

# trawl

A local workbench for packet captures. trawl reads a pcap or pcapng file, reconstructs its streams, and presents
them as a sortable, filterable table with a traffic map, a timeline, packet decoding, pattern search and content
extraction. It runs on the Python standard library alone; an optional Rust core makes scanning roughly twenty times faster.

Everything is processed on your own machine. Nothing is uploaded.

![trawl showing a capture: map on the left, streams in the table, one stream opened below](images/screenshot.png)

## Contents

- [Requirements](#requirements)
- [Getting started](#getting-started)
- [How it works](#how-it-works)
- [Capabilities](#capabilities)
- [The interface](#the-interface)
- [Filter language](#filter-language)
- [Pattern search](#pattern-search)
- [Comparing two captures](#comparing-two-captures)
- [Decrypting TLS](#decrypting-tls)
- [Use from an LLM (MCP)](#use-from-an-llm-mcp)
- [Command line](#command-line)
- [Limitations](#limitations)
- [Data sources and licences](#data-sources-and-licences)

## Requirements

- Python 3.9 or later. No packages to install.
- Optional: Rust (`cargo`) to build the fast core.
- A current browser.

## Getting started

```
python trawl.py capture.pcap
```

The interface opens in the browser. Without an argument, trawl starts with a file dialog. A capture can also be
dropped anywhere on the page; two dropped together are opened for comparison. (The browser hands over the file, not
its path, so a dropped capture is copied into the cache folder and removed again when it is no longer shown. For
very large captures, open by path.)

Build the Rust core once for large captures:

```
python trawl.py --build
```

With Docker:

```
docker build -t trawl .
docker run --rm -p 127.0.0.1:8080:8080 -v "$PWD:/data:ro" trawl
```

Supported input: pcap and pcapng, also compressed (`.gz`, `.bz2`, `.xz`). Scans are cached in `~/.cache/trawl`
(`--clear-cache` removes them).

## How it works

<p align="center"><img src="images/workflow.svg" width="680" alt="A capture is scanned once into a folder of columns and a packet index; the session, server and page work from that folder"></p>

trawl is a Python application with one optional helper written in Rust.

1. **Scan.** The capture is read once, packet by packet. Link layers and tunnels are peeled off, each packet is
   assigned to its stream, and the stream's counters, names, protocol and fingerprints are collected.
2. **Scan folder.** The result is one small file per column, plus an index of where every packet sits in the
   capture. It is cached, so opening the same capture again takes no time.
3. **Session.** Python loads the columns and adds what needs lookup tables: countries, known bad addresses, service
   names and the lenses. A filter is compiled into an expression over the columns.
4. **On demand.** Packets are only read again when a stream is opened: the index says where they are, and just those
   are decoded, reassembled or searched for items. A search term or a comparison is one more pass over the
   capture, stored beside the scan.
5. **Page and MCP.** Both ask the same local server.

The Rust part, `trawl-core`, is a single program without dependencies that Python starts for the heavy passes: the
scan, pattern search, the comparison digest, and the lens pass over the streams. It is not linked into Python; the two exchange files. The same passes exist
in Python and write identical bytes, which is the fallback when the core is not built and what the tests compare it
against.

## Capabilities

**Reading**

- Captures of any size; the scan is streamed and the result is indexed on disk.
- Damaged files are read past the damage; a truncated last packet is kept.
- Tunnels are opened and the inner traffic is shown: GRE, ERSPAN, VXLAN, VXLAN-GPE, Geneve, GTP-U, IP-in-IP, 6in4,
  4in6, Teredo, L2TPv2, PPTP, EtherIP, CAPWAP, MPLS, MPLS-over-UDP, PPPoE, PBB, AH. The tunnel is a column and a filter;
  the same inner addresses under different tunnel ids (VXLAN or Geneve VNI, GRE key) are kept apart.
- IP fragments are counted with their stream and put together again when the stream is read.
- Link types: Ethernet, 802.11 (with Radiotap), Linux cooked v1/v2, raw IP, loopback.

**Streams**

- One row per stream: a connection in both directions, listed from the side that opened it (the sender of the SYN;
  without one, the side that is not on a known server port). `conversations` folds repeated connections between the
  same client and server port into one row.
- Protocols are identified from the payload rather than the port (more than 50, among them TLS, HTTP, SSH, DNS, SMTP,
  FTP, SMB, RDP, QUIC, WireGuard, Kerberos, LDAP, MQTT, SIP).
- Names from SNI, HTTP Host, DNS, mDNS, LLMNR, NBNS and DHCP. For QUIC (versions 1 and 2) the name and the
  fingerprints are read from the Initial packets, whose protection can be removed without keys.
- Fingerprints: JA3, JA3S, JA4, JA4S, JA4H, JA4X, JA4T, JA4TS, JA4SSH, HASSH and HASSH server.
- Country and flag of external addresses; check against a list of known bad addresses and bad fingerprints.

**Finding things**

- Lenses: rare, beacon, rare fingerprint, thin, scan, bad; and under `more`: off-port, login, self-signed, damaged,
  tunnel, fragments, upload (far more sent out than came back), DNS tunnelling, ICMP tunnelling.
- A filter language over every column, with `and`, `or`, `not` and parentheses.
- Pattern search in packet contents: text, hex, bits, base64 and regular expressions, including matches that run
  across the packets of a TCP stream.
- Grouping by client, server, name, service, port, country, protocol, fingerprint and more.

**Looking closer**

- Packet list, field-by-field decode, hex view and the reassembled payload of a stream, for both sides or one.
- Items carried by a stream, for one stream or for everything the filter matches: HTTP requests and files,
  certificates, SSH host keys, logins (as captured), mail and attachments (SMTP, POP3, IMAP), FTP and SMB file
  transfers, VoIP calls with their audio (G.711), DNS answers, and details from Kerberos, LDAP, SNMP, MQTT, Redis,
  MySQL, PostgreSQL, RDP and others. Files can be saved.
- A map of who talks to whom and a timeline, both following the filter.

**Working with other tools**

- Export: the packets of a filter as a new pcap, any list as CSV or JSON.
- Comparison of two captures: what they have in common, from hosts down to byte patterns and beginnings that are
  alike without being identical.
- An MCP server, so that an LLM client can query a capture.

## The interface

The stream table is the main view. The map sits to its left; drag the divider to resize it, double-click the divider
to enlarge or restore it.

- Click a stream to open its packets, payload and items below the table.
- Right-click a value to filter on it or exclude it. Cmd/Ctrl-click selects several values, Shift-click a range.
- Filter terms appear as chips that can be reordered, switched off and removed.
- Click a column header to sort. `columns` selects the columns shown.
- The drop-down above the table changes the list: `streams`, `conversations`, a grouping such as `by server`, `items`,
  `hits` (where the search terms matched) or `shared` (comparison with a second capture). Clicking a conversation or
  a group lists its streams; the link that appears beside the drop-down leads back.
- `save` writes what is listed: the packets as pcap, the list as CSV or JSON.
- In the hex view, the decode tree and the stream, right-click a selection to search for those bytes.
- Click a node on the map to filter on that host. Larger nodes carried more data.
- `noise` hides broadcast and discovery traffic.

Extracting items for a large filter asks before it starts and can be stopped. A search of a large capture runs in
the background and shows how far it is.

## Filter language

Terms separated by spaces must all match. `or`, `not` (or a leading `-`) and parentheses are available.

```
ip:10.0.0.0/8 port:443,80 name:google tls<1.3 bytes>1MB -is:noise
(port:22 or port:3389) is:external dur>10m
```

| Term | Meaning |
| --- | --- |
| `ip:` `client:` `server:` | Address, CIDR range or `*` pattern |
| `port:` `dport:` `sport:` | Either port, server port, client port. Lists `443,80`, ranges `8000-8100`, comparisons `port>1023` |
| `name:` | SNI, HTTP host or DNS name. `name:google` contains, `name:=example.com` exact, `name:*.example.com` |
| `app:` `svc:` `proto:` | Identified protocol, service label, transport |
| `cc:` | Country code |
| `tls:` | TLS version: `tls:1.2`, `tls<1.3` |
| `ja3:` `ja3s:` `ja4:` `ja4s:` `ja4h:` `ja4x:` `ja4t:` `ja4ts:` `ja4ssh:` `hassh:` `hasshs:` `fp:` | Fingerprints; `fp:` matches any of them |
| `bytes` `up` `down` `pkts` `dur` `period` | Numeric: `bytes>1MB`, `dur>10m`, `period>30s` |
| `t` | Time: `t>120` (seconds into the capture), `t:10:00-10:05` |
| `tun:` `tid:` `vlan:` | Tunnel type or tunnel endpoint, tunnel id (`tid:5001`), VLAN id |
| `stream:` | Stream numbers (the first column) |
| `is:` | `noise` `rare` `beacon` `rarefp` `thin` `scan` `syn` `bad` `badfp` `internal` `external` `offport` `login` `selfsigned` `damaged` `tunnel` `frag` `upload` `dnstun` `icmptun` |
| `find:` `text:` `hex:` `bits:` `b64:` `re:` | Packet contents, see below |

Values with spaces or parentheses go in double quotes.

## Pattern search

A search term selects the streams whose packets contain the pattern. The `hits` list shows every match with its
surroundings; opening a hit jumps to the packet with the bytes highlighted.

| Term | Matches |
| --- | --- |
| `find:"login failed"` | Text in any case, also as UTF-16; additionally as bytes if the value reads as hex |
| `text:"User-Agent"` | Text in any case, also as UTF-16. `text:=Exact` for this case only. C escapes: `text:"\r\n\r\n"` |
| `hex:deadbeef` | Bytes. Accepted notations: `de ad be ef`, `0xDEADBEEF`, `de:ad:be:ef`, `\xde\xad`, `{0xde, 0xad}` |
| `hex:"de ?? be e?"` | `?` stands for any half byte |
| `hex:"de [2-4] ef"` | Two to four bytes of anything in between |
| `hex:"\|16 03\|GET\|0d 0a\|"` | Hex and text mixed |
| `bits:"1101xxxx 10101101"` | Bit by bit, `x` for either |
| `b64:secret` | The text as it appears inside base64, at any alignment |
| `re:"/pass(word)?=\w+/i"` | Regular expression over the bytes of a packet |

The whole captured frame is searched, headers included. Results are cached next to the scan. Expressions with
backreferences or lookbehind are searched by Python rather than the Rust core, which takes longer.

## Comparing two captures

Choose `shared` in the list drop-down and open a second capture. The list shows what both captures contain, with the
count in each, and a summary of the overlap per kind:

- hosts, servers (address and port), names, and every fingerprint;
- strings found in the payloads of both;
- identical payloads, identical payload beginnings and identical stream beginnings;
- stream shapes: the same sequence of directions and payload sizes, which finds similar exchanges whose bytes differ;
- similar beginnings: streams whose first bytes are mostly, but not entirely, the same (a request with another id,
  a beacon with another counter).

Selecting a row filters on it. The capture switch in the header applies the same filter to either file.

## Decrypting TLS

With a key log (the file browsers and many tools write when `SSLKEYLOGFILE` is set), TLS sessions are opened:

- the stream tab shows what was said inside TLS, with a switch back to the raw bytes;
- items are read from the inside: HTTP/1 and HTTP/2 requests and files, mail, logins; TLS 1.3 certificates, which
  travel encrypted, appear as well;
- a protocol that switches to TLS on the way (STARTTLS in SMTP, IMAP, POP3) is read through.

Give the key log with `--keylog FILE`, pick it in the open dialog, or drop it on the page. Keys embedded in a pcapng
(as Wireshark writes them) are used without asking. Supported: TLS 1.0 to 1.3 with AES-GCM, ChaCha20-Poly1305 and
AES-CBC suites. Decryption happens per stream when it is opened; pattern search does not look inside TLS.

## Use from an LLM (MCP)

trawl can run as a [Model Context Protocol](https://modelcontextprotocol.io) server over stdin/stdout:

```
python trawl.py --mcp [capture.pcap]
```

Client configuration:

```json
{
  "mcpServers": {
    "trawl": { "command": "python", "args": ["/path/to/trawl.py", "--mcp"] }
  }
}
```

For Claude Code: `claude mcp add trawl -- python /path/to/trawl.py --mcp`

| Tool | Purpose |
| --- | --- |
| `open_capture` | Open a file; with `compare` as the second capture, with `keylog` to decrypt TLS |
| `summary` | Size, time span, warnings, flag counts, protocols |
| `filter_help` | The filter language |
| `flows` | Streams matching a filter, sorted and paged |
| `conversations` | Streams folded by client, server and port |
| `group` | Streams grouped by a column |
| `timeline` | Bytes over time |
| `hits` | Packets where a search term matched, with context |
| `packets` `packet` `stream` | Packet list, decode of one frame, payload of a stream |
| `items` `find_items` | Extracted items of one stream, or across a filter |
| `shared` | What two open captures have in common |

All tools are read-only. Capture contents are passed to the model as data; the server's instructions tell the model
not to act on text found in them.

## Command line

| Option | |
| --- | --- |
| `--port N` `--host ADDR` | Where to listen (default: a free port on 127.0.0.1) |
| `--no-browser` | Do not open the browser |
| `--engine auto\|rust\|python` | Scanning engine |
| `--max-flows N` | Upper limit on tracked streams |
| `--dir PATH` | Folder the file dialog starts in |
| `--keylog FILE` | TLS key log to decrypt sessions with |
| `--mcp` | Run as an MCP server |
| `--export FILE` `--filter Q` | Write what the filter matches and exit: packets as `.pcap`, streams as `.csv` or `.json` |
| `--build` | Build the Rust core |
| `--clear-cache` | Delete cached scans |

The web interface listens on localhost only and requires the token contained in the URL it prints.

Tests: `python -m pytest tests`

## Limitations

- TLS is decrypted only with a key log; QUIC, DTLS, SSH and IPsec payloads are not decrypted. Pattern search and
  comparison work on the bytes as captured.
- Pattern search and comparison see IP fragments as they lie in the capture, not the reassembled datagram.
- Regular expressions are applied per packet; a match across packets requires a `text:` or `hex:` term and segments
  captured in order.
- Extraction reads what the capture holds; lost segments are reported, not guessed.

## Data sources and licences

- IP geolocation by [DB-IP](https://db-ip.com) (`database/db.mmdb`, replaceable).
- JA4+ by [FoxIO](https://github.com/FoxIO-LLC/ja4). JA4: BSD 3-Clause; the other JA4+ methods: FoxIO License 1.1.
- Bad addresses: originally [stamparm/ipsum](https://github.com/stamparm/ipsum), extended from other sources
  (`database/badip.txt`, replaceable with your own list).
- Bad fingerprints: your own list in `database/badfp.txt`.

trawl itself is released under the MIT licence, see [LICENSE](LICENSE).

trawl is an independent project. Thanks to [Wireshark](https://www.wireshark.org), whose `tshark` served as a
reference when validating the decoders.

[Releases](../../releases)
