# IP Allowlist Cleaner

Clean up a messy list of IPs, CIDRs and ranges: remove duplicates and contained entries, fix host bits and get the shortest exact list in nginx, Apache, Cisco, iptables or ipset format.

## Try it live

- [Türkçe](https://siberguvenlik.eretek.com/araclar/ip-allowlist-temizleyici)
- [English](https://siberguvenlik.eretek.com/en/tools/ip-allowlist-cleaner)
- [Deutsch](https://siberguvenlik.eretek.com/de/werkzeuge/ip-allowlist-bereiniger)
- Demo on GitHub Pages: <https://eretek.github.io/ip-allowlist-cleaner/>

![IP Allowlist Cleaner: the worked example in the English interface](docs/screenshot.png)

## What it does

Turns a messy allowlist into the shortest validated list that covers exactly the same addresses.

Allowed-IP lists in firewalls, WAFs, VPNs and SaaS admin panels grow over the years from emails, spreadsheet copy-pastes and 'temporary' additions. The result: duplicates, blocks that sit inside other blocks, CIDRs with host bits set such as 198.51.100.77/24, and typos nobody notices.

The tool reads IPv4/IPv6 addresses, CIDR blocks and 'start-end' ranges separated by commas, semicolons, spaces or new lines and ignores comments after # and //. It lists invalid entries with line numbers, shows corrections and produces the smallest set of CIDRs that covers exactly the same addresses, no more and no less. It warns about /0 and very broad blocks.

## Where it helps

Use it to simplify and verify firewall address objects, WAF and CDN access rules, VPN and admin-panel restrictions, SaaS IP restrictions and email gateway allowlists before an audit.

## How to use it

1. Paste the list as it is; comment lines and mixed separators are fine.
2. Choose the output format: plain list, CIDR, Cisco object-group, nginx, Apache, iptables or ipset.
3. Press Run, review the problem lines and copy the clean list.

### Fields

| Field | Description |
|---|---|
| Allowlist | IP, CIDR or range (a-b); any separator. Text after # is a comment. |
| Output format |  |
| Public IP list expected | If checked, private (RFC 1918 / ULA) addresses trigger a warning. |

## Example input

Press **Fill in example** in the tool to load this input.

| Input | Value |
|---|---|
| Output format | `Plain list (single IPs without /32)` |
| Public IP list expected | `Yes` |

**Allowlist**

```text
# office + partners
203.0.113.10, 203.0.113.11
203.0.113.12-203.0.113.15
203.0.113.10
198.51.100.77/24
198.51.100.0/25
192.0.2.0/24  # VPN
192.0.2.128/25
10.20.0.5
2001:db8:10::/48
2001:db8:10:5::/64
300.1.1.1
```

**Expected result:** 12 entries → 6 CIDRs. 300.1.1.1 is invalid; 203.0.113.10 appears twice; 198.51.100.77/24 is corrected to 198.51.100.0/24; 198.51.100.0/25, 192.0.2.128/25 and 2001:db8:10:5::/64 sit inside other blocks and are merged; 10.20.0.5 gets a private-address warning.

## Method and assumptions

Each entry becomes a start-end range; ranges are sorted, overlapping and adjacent ones are merged, and each merged range is split into the largest aligned CIDR blocks. The result covers exactly the same address set: nothing is added or dropped.

CIDRs with host bits set (e.g. 10.1.1.5/24) are reduced to the network address and listed separately. IPv4 and IPv6 are handled separately. Calculations run in the browser with BigInt.

## Limits and common mistakes

- Domain names (FQDNs) and country/ASN objects are not resolved; only IPs, CIDRs and ranges. At most 20,000 entries. The output does not change which addresses are covered; narrowing overly broad blocks is your decision.

## FAQ

### Is there a difference between an allowlist and a whitelist?

No, it is the same concept; 'allowlist' is the preferred term today. Only listed sources are allowed and everything else is denied.

### Why can converting an IP range to CIDR produce several lines?

CIDR blocks must be a power of two in size and aligned. The range 10.0.0.1-10.0.0.50 does not fit in a single block, so the tool splits it into the fewest blocks that cover it exactly.

### Why is 198.51.100.77/24 treated as an error?

The network address of that /24 is 198.51.100.0; .77 is the host part. Most devices silently accept it as 198.51.100.0/24 and open 256 addresses instead of one. The tool shows the correction so you can check the intent.

### Why do private IP addresses trigger a warning?

In the allowlist of an internet-facing service, 10.x, 172.16-31.x or 192.168.x addresses are usually useless: after NAT the source is the carrier's public IP. If you are building an internal list, uncheck 'Public IP list expected'.

### Does the order of the list change?

Yes. Output is sorted by address, IPv4 first, then IPv6. Order does not matter in an allowlist; for first-match rule lists use the Firewall Rule Analyzer instead.

## Related tools

- [Firewall Rule Planner](https://siberguvenlik.eretek.com/en/tools/firewall-rule-planner)
- [All 109 Eretek IT tools](https://eretek.com/en/tools)

## Run it locally

The tool is plain HTML, CSS and JavaScript with no build step and no dependencies.

```bash
git clone https://github.com/eretek/ip-allowlist-cleaner.git
cd ip-allowlist-cleaner
node scripts/serve.js        # or: python3 -m http.server 8080
```

Open <http://127.0.0.1:8080/>. Add `?lang=tr` or `?lang=de` for Turkish or German; without it the page follows the browser language and falls back to English. You can also open `index.html` directly from disk.

Run the tests (Node.js 18 or later):

```bash
node test/run.js    # or: npm test
```

The tests run the tool's own fixtures and the worked examples in all three languages without a browser.

## How it works

All processing happens in your browser. The tool makes no network requests, uses no cookies or browser storage, and does not upload anything you paste.

No server-side component is needed. The version on the Eretek website renders the same page through a private WordPress plugin; that plugin only produces the page markup and is not part of this repository.

| Path | Purpose |
|---|---|
| `index.html` | Page shell |
| `src/app.js` | Builds the page in Turkish, English or German from `src/data.js` |
| `src/data.js` | Field definitions, examples and all texts in three languages |
| `src/core.js` | Shared runtime: validation, number formats, result rendering, CSV/ICS export |
| `src/tool.js` | The calculation or analysis for this tool |
| `docs/screenshot.png` | Screenshot used in this README |
| `src/lib/ip.js` | IPv4/IPv6 library (BigInt) |
| `src/tools.css`, `src/page.css` | Styles |
| `test/run.js`, `test/cases.json` | Headless tests |

## License and attribution

This tool is released under the [Eretek Website Attribution License](LICENSE). You may use, modify and redistribute it, including commercially. If you make it available on a website or web application, show a visible, clickable credit linking to https://eretek.com/ on every page where the tool is available, for example:

```html
<a href="https://eretek.com/">Powered by Eretek</a>
```

You may add `rel="nofollow"` to the link. Keep the copyright notice and license text in copies and redistributions.
