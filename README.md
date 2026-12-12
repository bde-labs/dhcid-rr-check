Check one saved DHCID line for identifier type, digest type, and digest length.

![Checks](https://github.com/bde-labs/dhcid-rr-check/actions/workflows/checks.yml/badge.svg)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/dhcid-rr-check dhcid-rr-check samples/clean.txt
pipx install git+https://github.com/bde-labs/dhcid-rr-check
python3 -B -m dhcid_rr_check samples/clean.txt
```

```text
$ dhcid-rr-check samples/fail.txt
error unknown-digest
```

## What it checks

The tool accepts an optional `DHCID` mnemonic and checks RFC 3548 section 3 base64, identifier types `0x0000`, `0x0001`, and `0x0002`, reserved digest type 0, and digest type 1 with 32 octets. Digest types 2 through 255 are unknown.

## Scope and non-goals

The tool does not hash or query DNS. It does not check the zone owner or class, or accept generic unknown-type presentation. It checks one value per file.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` before submitting changes.
