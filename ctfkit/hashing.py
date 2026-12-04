"""Hash text or files, and crack hashes with a wordlist."""

import argparse
import hashlib

from . import hashid
from . import output

# hashid names mapped to hashlib algorithm names we can attack.
_CRACKABLE = {
    "MD5": "md5",
    "SHA-1": "sha1",
    "SHA-224": "sha224",
    "SHA-256": "sha256",
    "SHA-384": "sha384",
    "SHA-512": "sha512",
}

ALGORITHMS = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_256", "blake2b")


def hash_bytes(algorithm: str, data: bytes) -> str:
    return hashlib.new(algorithm, data).hexdigest()


def hash_file(algorithm: str, path: str, chunk: int = 1 << 16) -> str:
    digest = hashlib.new(algorithm)
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(chunk), b""):
            digest.update(block)
    return digest.hexdigest()


def candidate_algorithms(target: str) -> list[str]:
    """Algorithms worth trying for a hash string."""
    return [_CRACKABLE[n] for n in hashid.identify(target) if n in _CRACKABLE]


def crack(target: str, wordlist_path: str, algorithm: str | None = None) -> tuple[str, str] | None:
    """Return (password, algorithm) if found in the wordlist, else None."""
    target = target.strip().lower()
    algorithms = [algorithm] if algorithm else candidate_algorithms(target)
    if not algorithms:
        raise ValueError("cannot work out which algorithm to use; pass --algorithm")
    with open(wordlist_path, "rb") as handle:
        for line in handle:
            word = line.rstrip(b"\r\n")
            for algo in algorithms:
                if hashlib.new(algo, word).hexdigest() == target:
                    return word.decode("utf-8", errors="replace"), algo
    return None


def _run_hash(args: argparse.Namespace) -> None:
    digest = hash_file(args.algorithm, args.value) if args.file else hash_bytes(args.algorithm, args.value.encode("utf-8"))
    if args.json:
        output.dump({"algorithm": args.algorithm, "digest": digest, "file": bool(args.file)})
        return
    print(digest)


def _run_crack(args: argparse.Namespace) -> int:
    found = crack(args.hash, args.wordlist, args.algorithm)
    if not found:
        if args.json:
            output.dump({"found": False})
        else:
            print("not found in %s" % args.wordlist)
        return 1
    if args.json:
        output.dump({"found": True, "password": found[0], "algorithm": found[1]})
    else:
        print("%s (%s)" % found)
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    h = sub.add_parser("hash", help="hash text, or a file with --file")
    h.add_argument("value")
    h.add_argument("-a", "--algorithm", choices=ALGORITHMS, default="sha256")
    h.add_argument("-f", "--file", action="store_true", help="treat value as a file path")
    output.add_json_flag(h)
    h.set_defaults(func=_run_hash)
    c = sub.add_parser("crack", help="dictionary attack on a hex hash")
    c.add_argument("hash")
    c.add_argument("wordlist")
    c.add_argument("-a", "--algorithm", choices=ALGORITHMS, help="skip auto detection")
    output.add_json_flag(c)
    c.set_defaults(func=_run_crack)
