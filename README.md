# ctfkit

A small command line toolkit for CTF players and security students. Pure Python
standard library, no dependencies, one command per task.

[![tests](https://github.com/Vinithprabhu-Dev/ctfkit/actions/workflows/tests.yml/badge.svg)](https://github.com/Vinithprabhu-Dev/ctfkit/actions/workflows/tests.yml)

## Install

```
git clone https://github.com/Vinithprabhu-Dev/ctfkit
cd ctfkit
python3 -m ctfkit --help
```

Or `pip install .` to get a `ctfkit` command. Needs Python 3.10 or newer.

## Commands

| Command | What it does |
| --- | --- |
| `encode` / `decode` | base64, base32, base58, base85, hex, url, rot13, binary. `decode auto` tries them all |
| `caesar` | Caesar cipher, `--brute` ranks all shifts by how English they look |
| `atbash`, `vigenere`, `affine` | Classical ciphers, `affine --brute` tries every key |
| `vigenere-crack` | Recover a Vigenere key from ciphertext alone |
| `railfence`, `columnar` | Transposition ciphers, `railfence --brute` ranks rail counts |
| `morse`, `bacon` | Morse code and Bacon cipher |
| `xor` | XOR with a key, crack single-byte and repeating-key XOR |
| `freq` | Letter frequencies and index of coincidence |
| `hashid` | Guess a hash type from its format and length |
| `hash`, `crack` | Hash text or files, dictionary attack with a wordlist |
| `entropy` | Shannon entropy, optionally per block |
| `strings` | Printable strings from a binary, ASCII or UTF-16LE |
| `hexdump` | Hex and ASCII dump |
| `filetype` | Identify files by magic bytes |
| `jwt` | Decode a JWT and flag weak settings (never verifies signatures) |
| `portscan` | TCP connect scan |
| `passcheck` | Local password strength estimate |

## Examples

```
$ ctfkit decode auto ZmxhZ3tleGFtcGxlfQ==
[base64] flag{example}

$ ctfkit caesar -b --top 1 "Khoor Zruog, wklv lv d whvw"
 3    7.82  Hello World, this is a test

$ ctfkit hashid 5d41402abc4b2a76b9719d911017c592
5d41402abc4b2a76b9719d911017c592: MD5, NTLM, MD4
```

## Tests

```
python3 -m unittest discover -v
```

## Scope

`portscan` and `crack` are for systems and hashes you own or have written
permission to test. See [ROADMAP.md](ROADMAP.md) for what is planned and
[CONTRIBUTING.md](CONTRIBUTING.md) to help.

## License

MIT
