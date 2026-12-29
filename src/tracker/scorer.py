"""Score how strongly a domain name appears to imitate a protected brand."""

import unicodedata
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache

from rapidfuzz.distance import OSA

from tracker.config import Brand, Scoring
from tracker.domains import DomainName, split_words

SHORT_ALIAS = 4
LONG_ALIAS = 8

_DIGIT_SWAPS = str.maketrans("01354", "olesa")
# Cyrillic and Greek letters that look like Latin ones.
_LETTER_SWAPS = str.maketrans(
    "\u0430\u0441\u0501\u0435\u04bb\u0456\u0458\u04cf\u043c\u043e\u0440\u0455\u0442\u0443\u0445"
    "\u03b1\u03b5\u03b9\u03ba\u03bd\u03bf\u03c1\u03c4\u03c5\u03c7",
    "acdehijlmopstyxaeikvoptux",
)


@dataclass(frozen=True)
class Score:
    value: int
    brand: str | None
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class _Match:
    kind: str
    alias: str
    word: str
    needs_companion: bool
    parts: tuple[str, ...]  # the words of the domain that matched
    attached: tuple[str, ...] = ()  # phishing words joined to the brand, as in "sbikyc"
    buried: bool = False  # a short brand name in the middle of a longer word


NOTHING = Score(0, None, ())

_REASONS = {
    "brand_word": 'Uses the name "{alias}"',
    "brand_inside_word": 'Contains "{alias}" inside "{word}"',
    "lookalike": 'Looks like "{alias}" (found "{word}")',
    "international_lookalike": 'Uses foreign letters to look like "{alias}" (found "{word}")',
}


def _unswap(word: str) -> str:
    return word.translate(_DIGIT_SWAPS).replace("rn", "m").replace("vv", "w")


def _latin_skeleton(word: str) -> str:
    decomposed = unicodedata.normalize("NFKD", word)
    plain = "".join(c for c in decomposed if not unicodedata.combining(c))
    return plain.translate(_LETTER_SWAPS)


def _under(domain: str, parents: Iterable[str]) -> bool:
    return any(domain == p or domain.endswith("." + p) for p in parents)


class Scorer:
    def __init__(self, brands: Sequence[Brand], scoring: Scoring):
        self._brands = brands
        self._scoring = scoring
        self._trusted = tuple(d for b in brands for d in b.official) + scoring.safe_suffixes
        self._word_matches = lru_cache(maxsize=50_000)(self._find_word_matches)

    def score(self, name: DomainName) -> Score:
        candidates = self._candidates(name)
        if not candidates or _under(name.full, self._trusted):
            return NOTHING
        return max((self._total(name, b, m) for b, m in candidates), key=lambda s: s.value)

    def _candidates(self, name: DomainName) -> list[tuple[str, _Match]]:
        # The encoded form of a foreign-letter label is not readable text.
        labels = [x for x in name.full.split(".") if not x.startswith("xn--")]
        readable = set(split_words(".".join(labels))) & set(name.words)
        found = [pair for word in readable for pair in self._word_matches(word)]
        found += self._joined_matches(name)
        if not name.unicode.isascii():
            labels = name.unicode.split(".")[: -(name.suffix.count(".") + 1)]
            for word in split_words(".".join(labels)):
                if not word.isascii():
                    found += self._international_matches(word)
        return found

    def _joined_matches(self, name: DomainName) -> list[tuple[str, _Match]]:
        """Find brands split by hyphens, such as "india-post"."""
        found = []
        own_part = name.full.removesuffix("." + name.suffix)
        for label in own_part.split("."):
            words = split_words(label)
            for size in (2, 3):
                for i in range(len(words) - size + 1):
                    parts = words[i : i + size]
                    joined = "".join(parts)
                    for brand in self._brands:
                        if joined in brand.aliases:
                            weak = len(joined) <= SHORT_ALIAS or joined in brand.generic_aliases
                            match = _Match("brand_word", joined, "-".join(parts), weak, parts)
                            found.append((brand.name, match))
        return found

    def _phishing_parts(self, text: str) -> tuple[str, ...] | None:
        """Split text fully into phishing words, or return None."""
        if not text:
            return ()
        for word in self._scoring.phishing_words:
            if text.startswith(word):
                rest = self._phishing_parts(text[len(word) :])
                if rest is not None:
                    return (word, *rest)
        return None

    def _attached_words(self, word: str, alias: str) -> tuple[str, ...]:
        before, found, after = word.partition(alias)
        if not found or word == alias:
            return ()
        first, last = self._phishing_parts(before), self._phishing_parts(after)
        return () if first is None or last is None else first + last

    def _find_word_matches(self, word: str) -> tuple[tuple[str, _Match], ...]:
        found = []
        for brand in self._brands:
            for alias in brand.aliases:
                attached = self._attached_words(word, alias)
                if attached:
                    match = _Match("brand_word", alias, word, False, (word,), attached)
                    found.append((brand.name, match))
                    continue
                kind = self._match_kind(word, alias)
                if kind is None:
                    continue
                by_distance = kind == "lookalike" and _unswap(word) != alias
                generic = alias in brand.generic_aliases
                distance = OSA.distance(word, alias) if by_distance else 0
                chance = by_distance or kind == "brand_inside_word"
                if chance and word in self._scoring.not_lookalikes:
                    continue
                if by_distance and (
                    alias in brand.exact_aliases
                    # Two changes to an ordinary word usually give another ordinary word.
                    or (generic and distance > 1)
                    # Dropping a letter from a short name leaves too common a word ("payt").
                    or (len(alias) <= 5 and len(word) < len(alias))
                ):
                    continue
                weak = (
                    len(alias) <= SHORT_ALIAS
                    or generic
                    or (by_distance and len(alias) < LONG_ALIAS)
                    or distance > 1
                )
                # Short names often turn up by chance in the middle of random text.
                buried = (
                    kind == "brand_inside_word"
                    and len(alias) < LONG_ALIAS
                    and not word.startswith(alias)
                    and not word.endswith(alias)
                )
                found.append((brand.name, _Match(kind, alias, word, weak, (word,), buried=buried)))
        return tuple(found)

    @staticmethod
    def _match_kind(word: str, alias: str) -> str | None:
        if word == alias:
            return "brand_word"
        if _unswap(word) == alias:
            return "lookalike"
        if len(alias) <= SHORT_ALIAS:
            return None
        if alias in word:
            return "brand_inside_word"
        allowed = 2 if len(alias) >= LONG_ALIAS else 1
        if OSA.distance(word, alias, score_cutoff=allowed) <= allowed:
            return "lookalike"
        return None

    def _international_matches(self, word: str) -> list[tuple[str, _Match]]:
        skeleton = _latin_skeleton(word)
        return [
            (
                brand.name,
                _Match("international_lookalike", alias, word, len(alias) <= SHORT_ALIAS, ()),
            )
            for brand in self._brands
            for alias in brand.aliases
            if skeleton == alias
        ]

    def _total(self, name: DomainName, brand: str, match: _Match) -> Score:
        weights = self._scoring.weights
        phishing = sorted(self._scoring.phishing_words.intersection(name.words + match.attached))
        risky = name.suffix.rsplit(".", 1)[-1] in self._scoring.risky_suffixes
        if match.needs_companion and not phishing and not risky:
            return NOTHING

        value = weights[match.kind]
        reasons = [_REASONS[match.kind].format(alias=match.alias, word=match.word)]
        if phishing:
            many = len(phishing) > 1
            value += weights["many_phishing_words" if many else "one_phishing_word"]
            reasons.append("Common phishing words: " + ", ".join(phishing))
        if risky:
            value += weights["risky_suffix"]
            reasons.append(f'Ending often used for abuse: ".{name.suffix}"')
        outside = match.parts and not set(match.parts) <= set(name.registered_words)
        if outside and not match.buried:
            value += weights["brand_in_subdomain"]
            reasons.append(f"The brand is not part of the registered name ({name.registered})")
        return Score(min(value, 100), brand, tuple(reasons))
