#!/usr/bin/env python3
"""Deterministic homoglyph / confusable vector generator.

Given a token, emit a bounded set of visually-confusable Unicode variants for
authorized input-validation and normalization testing. Output is a plain list;
it performs no network action and registers nothing. Benign, in-scope values
only.

Usage:
    python3 homoglyph.py <text> [--limit N] [--json]
"""
from __future__ import annotations

import argparse
import itertools
import json
import sys

# A small, curated confusables map (Latin -> look-alikes from Cyrillic/Greek/
# fullwidth/mathematical ranges). Deterministic and offline.
CONFUSABLES = {
    "a": ["а", "ɑ", "ａ"],          # Cyrillic a, Latin alpha, fullwidth
    "c": ["с", "ϲ", "ｃ"],          # Cyrillic es, Greek lunate sigma
    "e": ["е", "ё", "ｅ"],          # Cyrillic ie
    "i": ["і", "ı", "ｉ"],          # Cyrillic byelorussian-ukrainian i, dotless i
    "j": ["ј", "ｊ"],               # Cyrillic je
    "l": ["ӏ", "ⅼ", "ｌ"],          # Cyrillic palochka, roman numeral
    "o": ["о", "ο", "ｏ"],          # Cyrillic o, Greek omicron
    "p": ["р", "ρ", "ｐ"],          # Cyrillic er, Greek rho
    "s": ["ѕ", "ｓ"],               # Cyrillic dze
    "x": ["х", "ｘ"],               # Cyrillic ha
    "y": ["у", "ｙ"],               # Cyrillic u
    "d": ["ԁ", "ｄ"],               # Cyrillic komi de
    "h": ["һ", "ｈ"],               # Cyrillic shha
    "g": ["ɡ", "ｇ"],               # Latin script g
    "n": ["ｎ"],
    "m": ["ｍ"],
}


def variants(text: str, limit: int = 40) -> list[str]:
    positions = [(i, ch) for i, ch in enumerate(text.lower()) if ch in CONFUSABLES]
    out: list[str] = []
    # Single-substitution variants first (highest signal, lowest noise).
    for i, ch in positions:
        for alt in CONFUSABLES[ch]:
            chars = list(text)
            chars[i] = alt
            candidate = "".join(chars)
            if candidate not in out:
                out.append(candidate)
                if len(out) >= limit:
                    return out
    # Then a few double substitutions for stronger normalization tests.
    for (i, ci), (j, cj) in itertools.combinations(positions, 2):
        for ai, aj in itertools.product(CONFUSABLES[ci][:1], CONFUSABLES[cj][:1]):
            chars = list(text)
            chars[i], chars[j] = ai, aj
            candidate = "".join(chars)
            if candidate not in out:
                out.append(candidate)
                if len(out) >= limit:
                    return out
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Generate homoglyph test vectors.")
    parser.add_argument("text", help="the token to vary (benign, in-scope values only)")
    parser.add_argument("--limit", type=int, default=40)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    result = variants(args.text, max(1, min(args.limit, 200)))
    if args.json:
        print(json.dumps({"input": args.text, "count": len(result), "variants": result}, ensure_ascii=False))
    else:
        for item in result:
            print(item)
    return 0


if __name__ == "__main__":
    sys.exit(main())
