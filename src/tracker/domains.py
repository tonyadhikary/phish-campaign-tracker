"""Clean certificate names, split them into parts, and disable them for display."""

import re
from dataclasses import dataclass

import tldextract

# The bundled suffix list is used, so this never goes online.
_extract = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)
_extract_public = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=False
)
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
_SEPARATORS = re.compile(r"[._-]+")


@dataclass(frozen=True)
class DomainName:
    full: str
    registered: str
    suffix: str
    subdomain: str
    words: tuple[str, ...]
    registered_words: tuple[str, ...]
    unicode: str


def split_words(text: str) -> tuple[str, ...]:
    return tuple(w for w in _SEPARATORS.split(text) if w)


def _to_unicode(name: str) -> str:
    if "xn--" not in name:
        return name
    try:
        return name.encode("ascii").decode("idna")
    except UnicodeError:
        return name


def parse_name(raw: str) -> DomainName | None:
    """Return the cleaned name, or None when it is not a usable public domain."""
    name = raw.lower().removeprefix("*.").removeprefix("www.")
    if len(name) > 253 or not name.isascii():
        return None
    if not all(_LABEL.fullmatch(label) for label in name.split(".")):
        return None
    parts = _extract(name)
    if not parts.domain or not parts.suffix:
        return None
    return DomainName(
        full=name,
        registered=f"{parts.domain}.{parts.suffix}",
        suffix=parts.suffix,
        subdomain=parts.subdomain,
        words=split_words(f"{parts.subdomain}.{parts.domain}"),
        registered_words=split_words(parts.domain),
        unicode=_to_unicode(name),
    )


def shared_platform(name: DomainName) -> str | None:
    """The platform behind a name such as "shop.workers.dev", where anyone can add a name."""
    parts = _extract_public(name.full)
    owner = f"{parts.domain}.{parts.suffix}"
    return owner if owner != name.registered else None


def defang(domain: str) -> str:
    """Write a domain so it cannot be clicked or opened by accident."""
    return "hxxps://" + domain.replace(".", "[.]")
