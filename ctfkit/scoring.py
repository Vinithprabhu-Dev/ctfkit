"""Score how much a piece of text looks like English. Used by the crackers."""

import re
from typing import Union

# Approximate relative frequency of letters in English text, plus space.
_FREQ = {
    " ": 18.3, "e": 10.2, "t": 7.5, "a": 6.5, "o": 6.2, "i": 5.7, "n": 5.7,
    "s": 5.3, "h": 5.0, "r": 4.9, "d": 3.4, "l": 3.3, "c": 2.7, "u": 2.3,
    "m": 2.0, "w": 1.9, "f": 1.8, "g": 1.7, "y": 1.6, "p": 1.5, "b": 1.3,
    "v": 0.8, "k": 0.6, "j": 0.1, "x": 0.1, "q": 0.1, "z": 0.1,
}


def score_text(data: Union[str, bytes]) -> float:
    """Return a score where higher means more English-like.

    Accepts str or bytes. Control characters and bytes above 127 are penalised
    so random binary scores far below real text.
    """
    if isinstance(data, str):
        data = data.encode("utf-8", errors="replace")
    if not data:
        return 0.0
    total = 0.0
    for byte in data:
        ch = chr(byte).lower()
        if ch in _FREQ:
            total += _FREQ[ch]
        elif byte in (9, 10, 13) or 32 < byte < 127:
            total += 0.5
        else:
            total -= 12.0
    return total / len(data)


_COMMON_BIGRAMS = frozenset(
    "th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se "
    "ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur".split()
)


def bigram_score(data: Union[str, bytes]) -> float:
    """Fraction of letter pairs inside words that are common English bigrams.

    score_text only looks at single letters, so it cannot tell a transposed
    text from the original. This can. Pairs are taken within words only, so
    scrambled spacing does not help a wrong guess. Result is 0.0 to 1.0.
    """
    if isinstance(data, bytes):
        data = data.decode("utf-8", errors="replace")
    total = hits = 0
    for word in re.findall(r"[a-z]+", data.lower()):
        for pair in zip(word, word[1:]):
            total += 1
            hits += "".join(pair) in _COMMON_BIGRAMS
    return hits / total if total else 0.0
