import re
import math
import hashlib
import unicodedata
import getpass
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, NamedTuple

# --- Types ---

class Check(NamedTuple):
    test:   Callable[[str], bool]
    tip:    str
    weight: float = 1.0   # NEW: checks contribute differently to the score

class Strength(Enum):          # NEW: four tiers instead of three
    VERY_WEAK = "VERY WEAK 🚨"
    WEAK      = "WEAK ❌"
    MEDIUM    = "MEDIUM ⚠️"
    STRONG    = "STRONG 💪"

# --- Compiled patterns ---

_RE_UPPER   = re.compile(r"[A-Z]")
_RE_LOWER   = re.compile(r"[a-z]")
_RE_DIGIT   = re.compile(r"\d")
# Any non-alphanumeric character counts, including _, -, +, =, and quotes.
_RE_SPECIAL = re.compile(r"[^A-Za-z0-9]")
_RE_REPEAT  = re.compile(r"(.)\1{2,}")   # 3+ identical chars in a row

# --- NEW: Keyboard / sequential pattern detection ---

_SEQ_PATTERNS = (
    "abcdefghijklmnopqrstuvwxyz",  # alphabetical run
    "qwertyuiop",                  # QWERTY rows, kept separate so
    "asdfghjkl",                   # junctions like "pas" are not
    "zxcvbnm",                     # treated as a keyboard run
    "0123456789",                  # digit run
)

def _folded(password: str) -> str:
    """Compatibility-normalize so fullwidth letters are scored as themselves."""
    return unicodedata.normalize("NFKC", password)


# Common leetspeak substitutions. "1" is tried as both "i" and "l".
_LEET_TO_LETTER = str.maketrans({
    "@": "a",
    "4": "a",
    "0": "o",
    "3": "e",
    "5": "s",
    "$": "s",
    "7": "t",
})


def _deleeted(text: str) -> set[str]:
    """Return text plus forms with common leetspeak undone."""
    base = text.translate(_LEET_TO_LETTER)
    return {text, base.replace("1", "i"), base.replace("1", "l")}


def _is_common(password: str) -> bool:
    """True if the password is a known common password, possibly decorated.

    Leading or trailing punctuation, a short leading or trailing number
    (``password!``, ``Welcome2024``, ``Welcome!2024``, ``2024Welcome``),
    and common leetspeak (``p@ssw0rd``, ``l3tmein``, ``@dmin``) must not
    hide a blocklisted word. The match is on the whole word, not a
    substring, so ``masterpiece`` is not treated as ``master``.
    """
    folded = _folded(password).lower()
    core = folded
    while core:
        # A common password typed backwards (drowssap, nimda) is
        # just as guessable, so check the reversed core too.
        for form in (core, core[::-1]):
            if any(variant in _COMMON for variant in _deleeted(form)):
                return True
        # Strip one decoration at a time so a common password that is
        # itself all digits (``123456!``) is recognized before any digits
        # are removed.
        nxt = re.sub(r"^[^a-z0-9]+|[^a-z0-9]+$", "", core)
        if nxt == core:
            nxt = re.sub(r"^[0-9]{1,4}", "", core)
        if nxt == core:
            nxt = re.sub(r"[0-9]{1,4}$", "", core)
        if nxt == core:
            break
        core = nxt
    return False


def _is_repeated_block(password: str) -> bool:
    """True if the whole password is a shorter block repeated two or more times.

    ``abcabc``, ``passwordpassword`` and ``a1a1a1a1`` are each built from one
    short piece, so they are far easier to guess than their length suggests.
    A single repeated character (``aaaaaa``) is left to the repeated-character
    check, which already reports it.
    """
    p = _folded(password).lower()
    n = len(p)
    if len(set(p)) < 2:
        return False
    for size in range(2, n // 2 + 1):
        if n % size == 0 and p == p[:size] * (n // size):
            return True
    return False


# Vertical walks down the keyboard, such as 1qaz, 2wsx or qaz. These are
# common building blocks of passwords like 1qaz2wsx and zaq12wsx.
_KEYBOARD_COLUMNS = ("1qaz", "2wsx", "3edc", "4rfv", "5tgb", "6yhn", "7ujm", "8ik", "9ol", "0p")


def _has_keyboard_column(password: str, min_len: int = 3) -> bool:
    """True if the password contains a vertical keyboard run (forward or reversed)."""
    p = _folded(password).lower()
    for column in _KEYBOARD_COLUMNS:
        for i in range(len(column) - min_len + 1):
            chunk = column[i : i + min_len]
            if chunk in p or chunk[::-1] in p:
                return True
    return False


def _has_sequence(password: str, min_len: int = 3) -> bool:
    """True if the password contains a sequential or keyboard run (forward or reversed)."""
    p = _folded(password).lower()
    for seq in _SEQ_PATTERNS:
        for i in range(len(seq) - min_len + 1):
            chunk = seq[i : i + min_len]
            if chunk in p or chunk[::-1] in p:   # catches "cba", "321" too
                return True
    return False

# Straight lines on the numeric keypad, which is laid out differently from
# the number row: 7 8 9 on top, then 4 5 6, 1 2 3, and 0 under 2.
# Columns run 741, 852, 963 and 0852; diagonals run 753, 951, 159 and 357.
# Horizontal keypad runs such as 456 are already caught as digit sequences.
_KEYPAD_LINES = ("7410", "8520", "9630", "753", "951")


def _has_keypad_line(password: str, min_len: int = 3) -> bool:
    """True if the password contains a straight keypad run (forward or reversed)."""
    p = _folded(password)
    for line in _KEYPAD_LINES:
        for i in range(len(line) - min_len + 1):
            chunk = line[i : i + min_len]
            if chunk in p or chunk[::-1] in p:
                return True
    return False


# Dates are among the most common things people put in passwords: birthdays,
# anniversaries and so on, written as 01011990, 1990-01-01 or 01/01/90.
_MONTH_DAYS = (31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)


def _valid_day_month(day: int, month: int) -> bool:
    return 1 <= month <= 12 and 1 <= day <= _MONTH_DAYS[month - 1]


def _valid_year(year: str) -> bool:
    if len(year) == 2:
        return True
    return len(year) == 4 and 1900 <= int(year) <= 2099


def _is_date_digits(d: str) -> bool:
    """True if a run of 6 or 8 digits reads as a calendar date."""
    if len(d) == 8:
        # YYYYMMDD
        if _valid_year(d[:4]) and _valid_day_month(int(d[6:]), int(d[4:6])):
            return True
        # DDMMYYYY or MMDDYYYY
        if _valid_year(d[4:]) and (
            _valid_day_month(int(d[:2]), int(d[2:4]))
            or _valid_day_month(int(d[2:4]), int(d[:2]))
        ):
            return True
    elif len(d) == 6:
        # DDMMYY or MMDDYY
        if _valid_year(d[4:]) and (
            _valid_day_month(int(d[:2]), int(d[2:4]))
            or _valid_day_month(int(d[2:4]), int(d[:2]))
        ):
            return True
        # YYMMDD
        if _valid_day_month(int(d[4:]), int(d[2:4])):
            return True
    return False


_RE_DIGIT_RUN = re.compile(r"\d+")
_RE_SEPARATED_DATE = re.compile(
    r"(?<!\d)(\d{1,4})([-/.])(\d{1,2})\2(\d{1,4})(?!\d)"
)


def _separated_is_date(a: str, b: str, c: str) -> bool:
    bi = int(b)
    # Year first: 1990-01-01 or 90-01-01
    if len(a) in (2, 4) and _valid_year(a) and len(c) <= 2 and _valid_day_month(int(c), bi):
        if len(a) == 4 or len(c) == 2:
            return True
    # Year last: 01/01/1990, 1.1.90, 12-25-2020
    if len(c) in (2, 4) and _valid_year(c) and len(a) <= 2 and (
        _valid_day_month(int(a), bi) or _valid_day_month(bi, int(a))
    ):
        return True
    return False


def _has_date(password: str) -> bool:
    """True if the password contains something that reads as a calendar date."""
    p = _folded(password)
    for run in _RE_DIGIT_RUN.findall(p):
        # A run of exactly 6 digits can be DDMMYY, MMDDYY or YYMMDD. Longer
        # runs are only read in 8-digit windows (DDMMYYYY, MMDDYYYY,
        # YYYYMMDD), because 6-digit windows inside them match too easily,
        # e.g. 31022000 would contain 102200 (Oct 22, 2000).
        if len(run) == 6:
            if _is_date_digits(run):
                return True
            continue
        for i in range(len(run) - 8 + 1):
            if _is_date_digits(run[i : i + 8]):
                return True
    for m in _RE_SEPARATED_DATE.finditer(p):
        if _separated_is_date(m.group(1), m.group(3), m.group(4)):
            return True
    return False


# Month names and weekdays are common password ingredients, often paired
# with a year (January2024, Monday!). Only whole words count, so
# marching or sunny are not flagged. A camelCase join such as
# MyMonday still counts, because the case change marks a word boundary.
# may is left out because it is an ordinary English word.
_CALENDAR_WORDS = (
    "january", "february", "march", "april", "june", "july",
    "august", "september", "october", "november", "december",
    "monday", "tuesday", "wednesday", "thursday", "friday",
    "saturday", "sunday",
)
_RE_CALENDAR_WORD = re.compile(
    r"(?<![a-z])(?:" + "|".join(_CALENDAR_WORDS) + r")(?![a-z])"
)


def _has_calendar_word(password: str) -> bool:
    """True if the password contains a month or weekday name as a whole word."""
    folded = _folded(password)
    # Split camelCase joins (MyMonday) before lowercasing, so a name glued
    # to the previous word still counts as a whole word.
    p = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", folded).lower()
    # Undo leetspeak too, so j4nuary and m0nday are caught.
    return any(_RE_CALENDAR_WORD.search(form) for form in _deleeted(p))


# --- Common password blocklist ---

_COMMON: frozenset[str] = frozenset({
    "password", "password1", "password123", "123456", "12345678",
    "qwerty", "qwerty123", "abc123", "iloveyou", "admin", "letmein",
    "welcome", "monkey", "dragon", "master", "superman", "batman",
})

# --- NEW: Entropy & crack-time estimation ---

_GUESSES_PER_SEC = 10_000_000_000   # 10 B/s: modern GPU, offline attack

def _entropy_bits(password: str) -> float:
    """Estimate entropy (bits) from the character classes actually used."""
    folded = _folded(password)
    pool = 0
    if _RE_LOWER.search(folded):   pool += 26
    if _RE_UPPER.search(folded):   pool += 26
    if _RE_DIGIT.search(folded):   pool += 10
    if _RE_SPECIAL.search(folded): pool += 32
    return len(password) * math.log2(pool) if pool else 0.0

def _crack_label(entropy: float) -> str:
    """Translate entropy (bits) to a human-readable offline crack-time."""
    # A float overflows above 2**1023. Anything that long is "centuries"
    # anyway, so skip the exponent instead of crashing on very long passwords.
    if entropy >= 1024:
        return "centuries"

    secs = (2.0 ** entropy) / _GUESSES_PER_SEC / 2.0  # /2 = average case

    thresholds = [
        (1,            "instantly"),
        (60,           f"{secs:.0f} second(s)"),
        (3_600,        f"{secs/60:.0f} minute(s)"),
        (86_400,       f"{secs/3_600:.0f} hour(s)"),
        (31_536_000,   f"{secs/86_400:.0f} day(s)"),
        (3_153_600_000, f"{secs/31_536_000:.0f} year(s)"),
    ]
    for limit, label in thresholds:
        if secs < limit:
            return label
    return "centuries"

# --- NEW: Configurable policy ---

@dataclass
class PasswordPolicy:
    """
    All tuneable thresholds in one place.
    Swap in a custom policy without touching CHECKS.
    """
    strong_ratio: float = 0.85   # weighted ratio needed for STRONG
    medium_ratio: float = 0.55   # weighted ratio needed for MEDIUM

DEFAULT_POLICY = PasswordPolicy()

# --- Weighted checks (3 length tiers, 2 negative-pattern checks) ---

CHECKS: list[Check] = [
    # Length has the biggest effect on entropy — weight 2×
    Check(lambda p: len(p) >= 8,                     "Use at least 8 characters",            weight=2.0),
    Check(lambda p: len(p) >= 12,                    "Use 12+ characters for extra strength", weight=2.0),
    Check(lambda p: len(p) >= 16,                    "16+ chars is near-uncrackable",         weight=1.0),
    # Standard complexity — weight 1×
    Check(lambda p: bool(_RE_UPPER.search(_folded(p))), "Add uppercase letters"),
    Check(lambda p: bool(_RE_LOWER.search(_folded(p))), "Add lowercase letters"),
    Check(lambda p: bool(_RE_DIGIT.search(_folded(p))), "Add numbers"),
    Check(lambda p: bool(_RE_SPECIAL.search(_folded(p))), "Add special characters (e.g. !@#_-)"),
    # Negative patterns — weight 1.5× (failing these hurts more than simple rule misses)
    Check(lambda p: not _RE_REPEAT.search(_folded(p)), "Avoid repeated characters (e.g. 'aaa')",        weight=1.5),
    Check(lambda p: not _is_repeated_block(p),        "Avoid repeating the same block (e.g. 'abcabc')",  weight=1.5),
    Check(lambda p: not _has_sequence(p),            "Avoid sequences (e.g. 'abc', '123', 'qwerty')",   weight=1.5),
    Check(lambda p: not _has_keyboard_column(p),     "Avoid keyboard columns (e.g. '1qaz', '2wsx')",    weight=1.5),
    Check(lambda p: not _has_keypad_line(p),         "Avoid keypad patterns (e.g. '2580', '159')",      weight=1.5),
    Check(lambda p: not _has_date(p),                "Avoid dates (e.g. birthdays like '01011990')",   weight=1.5),
    Check(lambda p: not _has_calendar_word(p),       "Avoid month or weekday names (e.g. 'January', 'Monday')", weight=1.5),
    Check(lambda p: not _is_common(p),               "Avoid common passwords",                        weight=1.5),
]

# --- Result ---

@dataclass
class PasswordResult:
    score:     float       # weighted points earned
    max_score: float       # total possible weighted points
    entropy:   float       # bits
    strength:  Strength
    feedback:  list[str] = field(default_factory=list)
    reused:    bool = False   # NEW: flagged by PasswordChecker

    @property
    def percentage(self) -> int:
        return int((self.score / self.max_score) * 100) if self.max_score else 0

    @property
    def crack_time(self) -> str:
        return _crack_label(self.entropy)

    def __str__(self) -> str:
        lines = [
            f"\nStrength    : {self.strength.value}",
            f"Score       : {self.percentage}%  ({self.score:.1f} / {self.max_score:.1f} weighted pts)",
            f"Entropy     : {self.entropy:.1f} bits",
            f"Crack time  : {self.crack_time}  (offline GPU attack)",
        ]
        if self.reused:
            lines.append("⚠️  Already used in this session — choose a different password")
        if self.feedback:
            lines.append("\nSuggestions:")
            lines.extend(f"  - {tip}" for tip in self.feedback)
        return "\n".join(lines)

# --- Core logic ---

def check_password(
    password: str,
    checks: list[Check]    = CHECKS,
    policy: PasswordPolicy = DEFAULT_POLICY,
) -> PasswordResult:
    """
    Evaluate password strength with weighted checks and entropy estimation.

    Args:
        password: Password to evaluate.
        checks:   Rule list — injectable for testing or custom policies.
        policy:   Strength-classification thresholds.
    """
    if not isinstance(password, str):
        raise TypeError(f"password must be str, not {type(password).__name__}")

    max_score = sum(check.weight for check in checks)
    if password == "" or password.strip() == "":
        # Vacuous passes of the "avoid ..." checks would otherwise score this
        # as merely WEAK, with a non-zero crack-time estimate. Spaces alone
        # would also pick up the "special character" point.
        return PasswordResult(
            score=0.0,
            max_score=max_score,
            entropy=0.0,
            strength=Strength.VERY_WEAK,
            feedback=["Password cannot be empty"],
        )

    score, feedback = 0.0, []

    for check in checks:
        if check.test(password):
            score += check.weight
        else:
            feedback.append(check.tip)

    ratio    = score / max_score if max_score else 0.0
    entropy  = _entropy_bits(password)

    strength = (
        Strength.STRONG    if ratio >= policy.strong_ratio else
        Strength.MEDIUM    if ratio >= policy.medium_ratio else
        Strength.WEAK      if score  > 0                  else
        Strength.VERY_WEAK
    )

    return PasswordResult(score, max_score, entropy, strength, feedback)

# --- NEW: Stateful session checker ---

class PasswordChecker:
    """
    Stateful wrapper that detects password reuse across a session.
    Stores SHA-256 digests — never plaintext.
    """

    def __init__(
        self,
        checks: list[Check]    = CHECKS,
        policy: PasswordPolicy = DEFAULT_POLICY,
    ) -> None:
        self._checks  = checks
        self._policy  = policy
        self._history: set[str] = set()

    def check(self, password: str) -> PasswordResult:
        result = check_password(password, self._checks, self._policy)
        if password == "":
            return result
        # Same compatibility folding as the strength checks, so a
        # fullwidth password and its plain equivalent count as reuse.
        digest = hashlib.sha256(_folded(password).encode("utf-8")).hexdigest()
        result.reused = digest in self._history
        self._history.add(digest)
        return result

    def clear_history(self) -> None:
        self._history.clear()

# --- Entry point: interactive loop ---

def main() -> int:
    checker = PasswordChecker()
    print("Password Strength Checker  (Ctrl-C or Ctrl-D to quit)\n")
    while True:
        try:
            # Keep leading and trailing spaces: they are part of the password.
            pw = getpass.getpass("Enter password: ")
            if pw == "":
                continue
            print(checker.check(pw), "\n")
        except (KeyboardInterrupt, EOFError):
            print("\nBye!")
            return 130


if __name__ == "__main__":
    raise SystemExit(main())
