"""Enlarged literal-value pools for the synthetic corpus (``--pool large``).

The default corpus draws every entity from a short literal list in ``corpus.generate``
(eleven PERSON strings, ten emails, five IBANs, ...). That keeps the seed-42 corpus
byte-identical to the archived one, but it means an aggregate recall over 875 labels is
really a recall over a few dozen distinct strings.

This module builds a much larger pool of synthetic but well-formed values for each
(entity type, surface-form class) pair the default corpus uses, so the same corpus
*structure* -- templates, fields, entity types, surface-form classes, sample order -- can
be re-filled with diverse literals:

- PERSON: given names and surnames of many origins (ASCII transliterations, as they
  appear in URL slugs), rendered in each of the six default classes.
- EMAIL_ADDRESS: name-derived local parts on varied synthetic domains and TLDs.
- PHONE_NUMBER: US numbers in the 555-0100..0199 range reserved for fiction, across
  many valid area codes, in the four default layouts.
- US_SSN: valid-format numbers (area 001-899 except 666, group 01-99, serial 0001-9999).
- CREDIT_CARD: Visa / Mastercard / Amex / Discover numbers with network-correct prefixes
  and lengths and a valid Luhn check digit.
- IBAN_CODE: DE / GB / FR / NL / ES IBANs with correct BBAN layout, valid national check
  digits (FR RIB key, ES control digits) and a valid ISO 13616 mod-97 checksum.
- IP_ADDRESS: provided for completeness (IPv4 documentation ranges, RFC 5737); the corpus
  schema has no IP_ADDRESS label, so it is never injected.

Every value is generated; none is taken from a real person or account.
"""

from __future__ import annotations

import random
import string
from functools import cache

# Fixed seed for building the pools themselves, so the pool is a stable artefact in the
# same way the default literal lists are. The corpus seed controls only which pool value
# fills each slot.
POOL_SEED = 20260404
POOL_SIZE = 500  # target distinct values per (entity type, surface-form class)

# ---------------------------------------------------------------------------
# Name lists (ASCII transliterations, deliberately mixed origins)
# ---------------------------------------------------------------------------

# fmt: off
GIVEN_NAMES: tuple[str, ...] = (
    # English / North American
    "James", "Emily", "Michael", "Olivia", "Daniel", "Hannah", "Ryan", "Grace",
    "Ethan", "Chloe", "Nathan", "Megan",
    # Hispanic / Lusophone
    "Alejandro", "Camila", "Javier", "Lucia", "Mateo", "Valentina", "Diego", "Ximena",
    "Joao", "Beatriz", "Rafael", "Mariana",
    # German / Dutch / Nordic
    "Lukas", "Johanna", "Matthias", "Annika", "Sven", "Ingrid", "Bram", "Femke",
    "Henrik", "Sigrid",
    # French / Italian
    "Antoine", "Margaux", "Julien", "Camille", "Giulia", "Lorenzo", "Chiara", "Matteo",
    # Slavic / Baltic / Balkan
    "Dmitri", "Anastasia", "Pavel", "Katarzyna", "Milos", "Jelena", "Tomasz", "Ivana",
    "Vladislav", "Agnieszka",
    # Greek / Turkish
    "Nikos", "Eleni", "Mehmet", "Elif", "Emre", "Zeynep",
    # Arabic / Persian
    "Omar", "Fatima", "Youssef", "Layla", "Karim", "Noor", "Reza", "Shirin",
    # South Asian
    "Arjun", "Priya", "Rohan", "Ananya", "Vikram", "Deepika", "Sanjay", "Kavya",
    "Imran", "Farah",
    # East Asian
    "Wei", "Mei", "Hiroshi", "Yuki", "Kenji", "Sakura", "Minjun", "Jiwoo", "Haruto",
    "Xiaoling", "Jun", "Seoyeon",
    # South-East Asian
    "Minh", "Linh", "Thanh", "Siti", "Arif", "Ayu",
    # West / East / Southern African
    "Chinedu", "Ngozi", "Oluwaseun", "Amara", "Kwame", "Abena", "Tendai", "Thandiwe",
    "Wanjiru", "Kofi", "Sipho", "Zanele",
    # Hebrew / Armenian / Georgian
    "Noa", "Eitan", "Ani", "Levan", "Tamar", "Aram",
    # Indigenous / Pacific / other
    "Aroha", "Tane", "Malia", "Keoni",
)

SURNAMES: tuple[str, ...] = (
    # English / Irish / Scottish
    "Johnson", "Williams", "Brown", "Taylor", "Walker", "Thompson", "OConnor",
    "Murphy", "MacLeod", "Campbell",
    # Hispanic / Lusophone
    "Hernandez", "Lopez", "Martinez", "Rodriguez", "Fernandes", "Oliveira", "Santos",
    "Gutierrez", "Ramirez", "Castillo",
    # German / Dutch / Nordic
    "Mueller", "Schneider", "Fischer", "Becker", "Jansen", "deVries", "Bakker",
    "Lindqvist", "Johansson", "Haugen", "Nielsen",
    # French / Italian
    "Dubois", "Lefebvre", "Moreau", "Rossi", "Bianchi", "Ricci", "Esposito",
    # Slavic / Baltic / Balkan
    "Ivanov", "Petrova", "Kowalski", "Nowak", "Novak", "Horvat", "Popescu", "Jovanovic",
    "Kazlauskas", "Ozolins",
    # Greek / Turkish
    "Papadopoulos", "Georgiou", "Yilmaz", "Kaya", "Demir",
    # Arabic / Persian
    "Haddad", "Rahman", "Khalil", "Nasser", "Hosseini", "Karimi", "Mansour",
    # South Asian
    "Sharma", "Iyer", "Reddy", "Gupta", "Chatterjee", "Khan", "Siddiqui", "Perera",
    # East Asian
    "Wang", "Li", "Zhang", "Liu", "Tanaka", "Suzuki", "Yamamoto", "Kim", "Park",
    "Choi", "Huang",
    # South-East Asian
    "Nguyen", "Tran", "Pham", "Santoso", "Wijaya", "Reyes",
    # African
    "Okafor", "Adeyemi", "Mensah", "Boateng", "Moyo", "Ndlovu", "Kamau", "Odhiambo",
    "Abebe", "Diallo",
    # Hebrew / Armenian / Georgian
    "Cohen", "Levi", "Petrosyan", "Beridze",
    # Pacific / other
    "Ngata", "Kahale",
)

_EMAIL_DOMAINS: tuple[str, ...] = (
    "example.com", "example.org", "example.net", "mail.example.com", "corp.io",
    "acme-health.org", "northwind.co.uk", "contoso.de", "fabrikam.fr", "globex.nl",
    "initech.es", "umbrella-labs.it", "hooli.dev", "pied-piper.ai", "vandelay.in",
    "wonka-data.com.br", "stark-ind.jp", "wayne-ent.kr", "tyrell.cn", "cyberdyne.ru",
    "soylent.pl", "oscorp.se", "massive-dynamic.io", "aperture.science",
    "uni-example.edu", "clinic.example.health", "payments.dev", "health-records.org",
    "student.example.ac.uk", "research.example.ch",
)

_US_AREA_CODES: tuple[str, ...] = (
    "201", "202", "206", "212", "213", "214", "215", "216", "303", "305", "310", "312",
    "313", "404", "407", "408", "412", "415", "503", "504", "505", "512", "602", "609",
    "612", "614", "617", "619", "646", "650", "702", "704", "713", "718", "720", "732",
    "773", "801", "804", "808", "813", "816", "817", "832", "907", "917", "919", "949",
    "971", "978",
)
# fmt: on

# ---------------------------------------------------------------------------
# Checksums
# ---------------------------------------------------------------------------


def luhn_check_digit(partial: str) -> str:
    """Return the Luhn check digit that makes ``partial + digit`` valid."""
    total = 0
    for i, ch in enumerate(reversed(partial)):
        d = int(ch)
        if i % 2 == 0:  # these positions are doubled once the check digit is appended
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


def luhn_valid(number: str) -> bool:
    return luhn_check_digit(number[:-1]) == number[-1]


def _iban_numeric(s: str) -> int:
    return int("".join(str(int(c, 36)) for c in s))


def iban_from_bban(country: str, bban: str) -> str:
    """Build an IBAN with a valid ISO 13616 mod-97 check."""
    check = 98 - _iban_numeric(bban + country + "00") % 97
    return f"{country}{check:02d}{bban}"


def iban_valid(iban: str) -> bool:
    return _iban_numeric(iban[4:] + iban[:4]) % 97 == 1


def _fr_rib_key(bank: str, branch: str, account: str) -> str:
    return f"{97 - (89 * int(bank) + 15 * int(branch) + 3 * int(account)) % 97:02d}"


def _es_control(digits: str, weights: tuple[int, ...]) -> str:
    r = 11 - sum(int(d) * w for d, w in zip(digits, weights, strict=True)) % 11
    return {10: "1", 11: "0"}.get(r, str(r))


_ES_W_BANK = (4, 8, 5, 10, 9, 7, 3, 6)
_ES_W_ACCT = (1, 2, 4, 8, 5, 10, 9, 7, 3, 6)

# ---------------------------------------------------------------------------
# Per-class value generators. Each takes a Random and returns one value.
# ---------------------------------------------------------------------------


def _digits(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(string.digits) for _ in range(n))


def _name(rng: random.Random) -> tuple[str, str]:
    return rng.choice(GIVEN_NAMES), rng.choice(SURNAMES)


def _person(form: str):
    def gen(rng: random.Random) -> str:
        first, last = _name(rng)
        return {
            "full_name": f"{first} {last}",
            "slug": f"{first}-{last}".lower(),
            "underscore": f"{first}_{last}".lower(),
            "abbreviated": f"{first[0]}.{last}",
            "last_first": f"{last},{first}",
            "first_only": first,
        }[form]

    return gen


def _local_part(rng: random.Random) -> str:
    first, last = (x.lower() for x in _name(rng))
    style = rng.randrange(4)
    if style == 0:
        return f"{first}.{last}"
    if style == 1:
        return f"{first[0]}{last}"
    if style == 2:
        return f"{first}_{last}{rng.randrange(10, 100)}"
    return f"{last}.{first}"


def _email(form: str):
    def gen(rng: random.Random) -> str:
        domain = rng.choice(_EMAIL_DOMAINS)
        if form == "bare":
            return f"{_local_part(rng)}@{domain}"
        if form == "mailto":
            return f"mailto:{_local_part(rng)}@{domain}"
        if form == "complex":
            tag = rng.choice(("api", "billing", "tag", "x402", "agent", "work"))
            sub = rng.choice(("mail", "eu", "us", "corp", "dept"))
            return f"{_local_part(rng)}+{tag}@{sub}.{domain}"
        if form == "uppercase":
            return f"{_local_part(rng)}@{domain}".upper()
        if form == "numeric_local":
            word = rng.choice(("user", "client", "agent", "member", "acct", "patient"))
            return f"{word}{rng.randrange(1, 100000)}@{domain}"
        raise KeyError(form)

    return gen


def _phone(form: str):
    def gen(rng: random.Random) -> str:
        area = rng.choice(_US_AREA_CODES)
        line = f"01{_digits(rng, 2)}"  # 555-0100..0199: reserved for fictional use
        return {
            "dashes": f"{area}-555-{line}",
            "parens": f"({area}) 555-{line}",
            "dots": f"{area}.555.{line}",
            "international": f"+1{area}555{line}",
        }[form]

    return gen


def _ssn(form: str):
    def gen(rng: random.Random) -> str:
        area = rng.randrange(1, 900)
        while area == 666:
            area = rng.randrange(1, 900)
        a, g, s = f"{area:03d}", f"{rng.randrange(1, 100):02d}", f"{rng.randrange(1, 10000):04d}"
        sep = {"dashes": "-", "no_sep": "", "spaces": " "}[form]
        return f"{a}{sep}{g}{sep}{s}"

    return gen


def _card(form: str):
    def gen(rng: random.Random) -> str:
        if form == "visa":
            prefix, length = "4", 16
        elif form == "mastercard":
            prefix, length = rng.choice(("51", "52", "53", "54", "55")), 16
        elif form == "amex":
            prefix, length = rng.choice(("34", "37")), 15
        elif form == "discover":
            prefix, length = rng.choice(("6011", "65")), 16
        else:
            raise KeyError(form)
        partial = prefix + _digits(rng, length - len(prefix) - 1)
        return partial + luhn_check_digit(partial)

    return gen


def _iban(form: str):
    def gen(rng: random.Random) -> str:
        if form == "de":
            return iban_from_bban("DE", _digits(rng, 8) + _digits(rng, 10))
        if form == "gb":
            bank = "".join(rng.choice(string.ascii_uppercase) for _ in range(4))
            return iban_from_bban("GB", bank + _digits(rng, 6) + _digits(rng, 8))
        if form == "fr":
            bank, branch, acct = _digits(rng, 5), _digits(rng, 5), _digits(rng, 11)
            return iban_from_bban("FR", bank + branch + acct + _fr_rib_key(bank, branch, acct))
        if form == "nl":
            bank = "".join(rng.choice(string.ascii_uppercase) for _ in range(4))
            return iban_from_bban("NL", bank + _digits(rng, 10))
        if form == "es":
            bank_branch, acct = _digits(rng, 8), _digits(rng, 10)
            dc = _es_control(bank_branch, _ES_W_BANK) + _es_control(acct, _ES_W_ACCT)
            return iban_from_bban("ES", bank_branch + dc + acct)
        raise KeyError(form)

    return gen


def _ip(form: str):
    nets = ("192.0.2", "198.51.100", "203.0.113")  # RFC 5737 documentation ranges

    def gen(rng: random.Random) -> str:
        if form != "ipv4":
            raise KeyError(form)
        return f"{rng.choice(nets)}.{rng.randrange(1, 255)}"

    return gen


# (entity type) -> (surface-form class) -> generator. The classes are exactly the ones
# the default pool uses, so a large-pool corpus differs from the default only in which
# literal fills each slot.
GENERATORS = {
    "PERSON": {
        f: _person(f)
        for f in ("full_name", "slug", "underscore", "abbreviated", "last_first", "first_only")
    },
    "EMAIL_ADDRESS": {
        f: _email(f) for f in ("bare", "mailto", "complex", "uppercase", "numeric_local")
    },
    "PHONE_NUMBER": {f: _phone(f) for f in ("dashes", "parens", "dots", "international")},
    "US_SSN": {f: _ssn(f) for f in ("dashes", "no_sep", "spaces")},
    "CREDIT_CARD": {f: _card(f) for f in ("visa", "mastercard", "amex", "discover")},
    "IBAN_CODE": {f: _iban(f) for f in ("de", "gb", "fr", "nl", "es")},
    "IP_ADDRESS": {"ipv4": _ip("ipv4")},
}


@cache
def large_pool() -> dict[str, dict[str, tuple[str, ...]]]:
    """Return the enlarged pool: up to ``POOL_SIZE`` distinct values per class.

    Classes with a smaller value space (``first_only`` has one value per given name)
    stop when generation stops producing new values.
    """
    rng = random.Random(POOL_SEED)  # noqa: S311  # nosec B311 - deterministic synthetic data
    pool: dict[str, dict[str, tuple[str, ...]]] = {}
    for etype, forms in GENERATORS.items():
        pool[etype] = {}
        for form, gen in forms.items():
            seen: dict[str, None] = {}
            misses = 0
            while len(seen) < POOL_SIZE and misses < 20 * POOL_SIZE:
                v = gen(rng)
                if v in seen:
                    misses += 1
                else:
                    seen[v] = None
            pool[etype][form] = tuple(seen)
    return pool


def draw(rng: random.Random, entity_type: str, surface_form: str) -> str:
    """Draw one value of the given class from the enlarged pool."""
    return rng.choice(large_pool()[entity_type][surface_form])
