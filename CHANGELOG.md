# Changelog

## Unreleased
- `--json` for caesar --brute, affine --brute, railfence --brute,
  vigenere-crack, xor --single, xor --crack and freq.
- Full type hints across the package; mypy now runs with
  disallow_untyped_defs.
- Release workflow that builds and publishes to PyPI on a version tag.

## 0.5.1
- `grid`: Playfair and Polybius square ciphers.

## 0.5.0
- New command: pdfinfo.
- `--json` for convert, zipinfo, headeraudit and pdfinfo.
- mypy runs in CI; fixed the annotation gaps it found.

## 0.4.0
- Crypto: rsa (Fermat, Wiener, small-e, common modulus, decrypt).
- Pwn: cyclic de Bruijn patterns and offset finder.
- New commands: convert, unwrap (nested decoding), zipinfo.
- portscan: `--udp` probes with open, closed and open|filtered states.

## 0.3.0
- Forensics: pngchunks, exif, appended, lsb, lsbhide.
- Web and network: headeraudit, jwtcrack, banner grabbing in portscan.
- `--json` output for hashid, jwt, entropy, filetype, exif, passcheck, portscan, appended.
- bash and zsh completion.

## 0.2.0
- base58 and base85 in encode/decode.
- New commands: morse, bacon, railfence, columnar, affine, vigenere-crack.
- In-word bigram scoring so crackers can rank transposed text.
- CI now tests Python 3.10 to 3.13.

## 0.1.0
- Initial toolkit: encoding, classical ciphers, XOR cracking, frequency
  analysis, hash identification and cracking, entropy, strings, hexdump,
  file type detection, JWT audit, port scanner, password checker.
