# Roadmap

Each item is tracked as a GitHub issue. Ideas are grouped by milestone.

## v0.2: more crypto helpers
- [x] Base58 and Base85 in `encode` / `decode`
- [x] Morse code and Bacon cipher
- [x] Rail fence and columnar transposition ciphers
- [x] Vigenere key recovery from ciphertext (index of coincidence)
- [x] Affine cipher with brute force

## v0.3: forensics
- `stego` helpers: LSB extraction from PNG and BMP
- EXIF and PNG chunk reader
- ZIP and PDF metadata inspector
- Detect appended data after file end markers

## v0.4: web and network
- JWT secret brute force from a wordlist
- HTTP header security audit
- URL and HTML entity decoding with nested layers
- UDP scan and banner grabbing for `portscan`

## v0.5: quality of life
- `--json` output for every command
- Shell completion scripts
- Chain commands with pipes: `ctfkit decode auto | ctfkit ...`
- Publish to PyPI
- Type hints and mypy in CI

## Always
- Every tool ships with unit tests.
- No third-party dependencies.
