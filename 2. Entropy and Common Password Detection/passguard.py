import getpass
import math
import os
import re

# ---------- Load common passwords ----------

def load_common_passwords(filename="common_passwords.txt"):
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), filename)
    try:
        with open(path, "r", encoding="utf-8") as f:
            return {line.strip().lower() for line in f if line.strip()}
    except FileNotFoundError:
        print("Warning: common_passwords.txt not found. Skipping common-password check.")
        return set()


# ---------- Week 1 checks (each returns a score) ----------

def check_length(pw):
    if len(pw) >= 16:
        return 3
    elif len(pw) >= 12:
        return 2
    elif len(pw) >= 8:
        return 1
    return 0


def check_lowercase(pw):
    return 1 if any(c.islower() for c in pw) else 0


def check_uppercase(pw):
    return 1 if any(c.isupper() for c in pw) else 0


def check_digit(pw):
    return 1 if any(c.isdigit() for c in pw) else 0


def check_symbol(pw):
    return 1 if any(not c.isalnum() and not c.isspace() for c in pw) else 0


def is_common(pw, common):
    lowered = pw.lower()
    # Also catch tricks like "Password1!" by stripping trailing digits/symbols
    stripped = lowered.rstrip("0123456789!@#$%^&*?._-")
    return lowered in common or stripped in common


def base_score(pw):
    """Week 1 score (0-7), before any pattern penalties."""
    return (check_length(pw) + check_lowercase(pw) + check_uppercase(pw)
            + check_digit(pw) + check_symbol(pw))


# ---------- Week 2: entropy ----------

SYMBOL_POOL = 32  # printable ASCII punctuation


def pool_size(pw):
    """Size of the character set the password appears to use."""
    size = 0
    if check_lowercase(pw):
        size += 26
    if check_uppercase(pw):
        size += 26
    if check_digit(pw):
        size += 10
    if check_symbol(pw):
        size += SYMBOL_POOL
    return size


def estimate_entropy(pw):
    """Estimated entropy in bits: length * log2(pool_size).

    This is an upper bound. It assumes random characters, so patterns
    (dictionary words, keyboard runs...) make a password weaker than this.
    """
    size = pool_size(pw)
    if size == 0:
        return 0.0
    return len(pw) * math.log2(size)


# ---------- Week 2: pattern checks ----------

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]
SEQ_LEN = 4
MIN_WORD_LEN = 5   # ignore very short "words" to avoid false positives
PATTERN_PENALTY = 2  # score points lost per pattern found


def has_common_word(pw, common):
    """True if the password contains a common password/word (5+ chars)."""
    lowered = pw.lower()
    return any(len(w) >= MIN_WORD_LEN and w in lowered for w in common)


def has_keyboard_sequence(pw, length=SEQ_LEN):
    """True if `length` keys in a row from a keyboard row appear (either direction)."""
    lowered = pw.lower()
    for row in KEYBOARD_ROWS:
        for r in (row, row[::-1]):
            for i in range(len(r) - length + 1):
                if r[i:i + length] in lowered:
                    return True
    return False


def has_repeated_chars(pw, count=3):
    """True if one character repeats `count`+ times in a row (e.g. 'aaa')."""
    return re.search(r"(.)\1{%d,}" % (count - 1), pw) is not None


def has_year(pw):
    """True if a standalone 4-digit year 1900-2099 appears (e.g. 2004)."""
    return re.search(r"(?<!\d)(?:19|20)\d{2}(?!\d)", pw) is not None


def find_patterns(pw, common):
    """Return a list of (name, tip) for every weak pattern found."""
    found = []
    if has_common_word(pw, common):
        found.append(("common_word", "Contains a common word or password. Avoid dictionary words, even with extras added."))
    if has_keyboard_sequence(pw):
        found.append(("keyboard", "Contains a keyboard sequence (like qwerty or 1234). Attackers try these first."))
    if has_repeated_chars(pw):
        found.append(("repeat", "Contains repeated characters (like aaa). Avoid repeating the same character."))
    if has_year(pw):
        found.append(("year", "Contains a year (like 2004). Years are very easy to guess."))
    return found


# ---------- Combine everything ----------

def rate_password(pw, common):
    """Returns (rating, tips). Never stores or prints the password."""
    tips = []
    patterns = find_patterns(pw, common)

    if is_common(pw, common):
        tips.append("This is a very common password (or a tiny variation of one). Pick something completely different.")
        # Still report other patterns (e.g. the year in "Password2024!")
        tips.extend(tip for name, tip in patterns if name != "common_word")
        return "Weak", tips

    score = base_score(pw) - PATTERN_PENALTY * len(patterns)
    score = max(score, 0)
    tips.extend(tip for _, tip in patterns)

    # Tips for each missing rule
    if len(pw) < 12:
        tips.append("Make it at least 12 characters long (16+ is even better).")
    if not check_lowercase(pw):
        tips.append("Add at least one lowercase letter.")
    if not check_uppercase(pw):
        tips.append("Add at least one uppercase letter.")
    if not check_digit(pw):
        tips.append("Add at least one digit.")
    if not check_symbol(pw):
        tips.append("Add at least one symbol.")

    # Max score is 7. Short passwords can never be better than Weak.
    if len(pw) < 8 or score <= 3:
        rating = "Weak"
    elif score <= 5:
        rating = "Medium"
    else:
        rating = "Strong"

    return rating, tips


# ---------- Stretch: time to guess ----------

def humanize_seconds(seconds):
    if seconds < 1:
        return "instantly"
    units = [("year", 31_557_600), ("day", 86_400), ("hour", 3_600),
             ("minute", 60), ("second", 1)]
    for name, size in units:
        if seconds >= size:
            n = seconds / size
            if name == "year" and n >= 1e9:
                return "billions of years"
            n = int(n)
            return f"about {n:,} {name}{'s' if n != 1 else ''}"
    return "instantly"


def time_to_guess(pw, common, guesses_per_second=1e10):
    """Plain-English average guess time. Common passwords fall to a dictionary attack."""
    if is_common(pw, common) or has_common_word(pw, common):
        return "instantly (dictionary attack)"
    seconds = (2 ** estimate_entropy(pw) / 2) / guesses_per_second
    return humanize_seconds(seconds)


def main():
    print("=== PassGuard: Password Strength Checker ===")
    print("Only test your own passwords. Nothing is saved or shown.\n")

    common = load_common_passwords()

    while True:
        pw = getpass.getpass("Enter a password (or press Enter to quit): ")
        if pw == "":
            print("Bye!")
            break

        rating, tips = rate_password(pw, common)
        print(f"\nRating: {rating}")
        print(f"Estimated entropy: {estimate_entropy(pw):.1f} bits")
        print(f"Time to guess (10 billion guesses/sec): {time_to_guess(pw, common)}")
        if find_patterns(pw, common) or is_common(pw, common):
            print("Note: patterns make this weaker than the entropy number suggests.")
        if tips:
            print("Tips:")
            for tip in tips:
                print(f"  - {tip}")
        else:
            print("No tips. Nice password!")
        print()


if __name__ == "__main__":
    main()