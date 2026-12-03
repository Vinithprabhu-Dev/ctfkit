# Roadmap

Each item is tracked as a GitHub issue. Ideas are grouped by milestone.

## v0.2: more crypto helpers
- [x] Base58 and Base85 in `encode` / `decode`
- [x] Morse code and Bacon cipher
- [x] Rail fence and columnar transposition ciphers
- [x] Vigenere key recovery from ciphertext (index of coincidence)
- [x] Affine cipher with brute force

## v0.3: forensics
- [x] LSB extraction and embedding for PNG and BMP
- [x] EXIF and PNG chunk reader
- [x] ZIP and PDF metadata inspectors
- [x] Detect appended data after file end markers

## v0.4: web and network
- [x] JWT secret brute force from a wordlist
- [x] HTTP header security audit
- [x] URL and HTML entity decoding with nested layers
- [x] Banner grabbing for `portscan`
- [x] UDP scan for `portscan`

## v0.5: quality of life
- `--json` output for every command (done for 12 of them)
- [x] Shell completion scripts (bash, zsh)
- Chain commands with pipes: `ctfkit decode auto | ctfkit ...`
- Publish to PyPI
- [x] mypy in CI (full type hints still open)

## Always
- Every tool ships with unit tests.
- No third-party dependencies.
