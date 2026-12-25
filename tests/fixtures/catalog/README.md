# Catalog fixtures

Synthetic. Written by hand and by a generator. They imitate the shape of real catalog files, and hold no real catalog row, name, site or personal data.

| File | Imitates |
|---|---|
| `markdown_table.md` | Markdown tables with ragged rows, `[NAME](url)` and bare links, status words |
| `master.csv` | CSV with the header `category,flaky,site_name,onion_url,onion_name,proof_url,comment` |
| `address_list.txt` | One address or URL per line |
| `torproject_list.html` | A list of `<li id="..."> ... http://<host>.onion/` items |

## Addresses

Every `.onion` address is a valid v3 address made from a counter. Address `N` is the base32 of `key || checksum || 0x03`, where `key` is `SHA-256("onion-researcher synthetic fixture N")` and `checksum` is the first two bytes of `SHA3-256(".onion checksum" || key || 0x03)`. The tests derive the same addresses from `N`. The one broken-checksum address is seed 120 with the first checksum byte XORed with 1. The Tor Project's own address is used in two files. The v2 address is made up.

## Fake secrets

Values that contain `FIXTURE-SECRET`, or that are written like logins, sit in columns the parsers must not read. The tests check that none of them reaches an entry or a report.

Clearnet names use `example.com` and `example.invalid`.
