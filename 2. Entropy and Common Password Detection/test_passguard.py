import math
import pytest
import passguard as pg

COMMON = {"password", "qwerty", "123456", "letmein", "dragon"}
STRONG = "vX9#kLm2$Qz7!pWq"  # 16 chars, all 4 character types, no patterns


# --- entropy ---
def test_entropy_formula_lowercase():
    assert pg.estimate_entropy("abcdefgh") == pytest.approx(8 * math.log2(26))


def test_entropy_empty_is_zero():
    assert pg.estimate_entropy("") == 0.0


def test_entropy_increases_with_variety():
    assert pg.estimate_entropy("aB3$aB3$") > pg.estimate_entropy("abcdabcd")


# --- pattern checks ---
def test_common_word_inside_password_case_insensitive():
    assert pg.has_common_word("xxPASSWORDxx", COMMON)
    assert not pg.has_common_word(STRONG, COMMON)


def test_keyboard_sequence_both_directions():
    assert pg.has_keyboard_sequence("zzQwErTyzz")
    assert pg.has_keyboard_sequence("xx4321xx")
    assert not pg.has_keyboard_sequence(STRONG)


def test_repeated_characters():
    assert pg.has_repeated_chars("hellooo")
    assert not pg.has_repeated_chars("hello")


def test_year_detected_only_when_standalone():
    assert pg.has_year("born2004!")
    assert not pg.has_year("x20245y")


# --- ratings: weak / medium / strong ---
def test_weak_short_password():
    assert pg.rate_password("aB3$", COMMON)[0] == "Weak"


def test_medium_password():
    assert pg.rate_password("Tr0ub4dor&3", COMMON)[0] == "Medium"


def test_strong_password():
    rating, tips = pg.rate_password(STRONG, COMMON)
    assert rating == "Strong" and tips == []


def test_password2024_flagged_for_common_word_and_year():
    rating, tips = pg.rate_password("Password2024!", COMMON)
    text = " ".join(tips).lower()
    assert rating == "Weak"
    assert "common" in text and "year" in text


def test_pattern_lowers_rating_even_if_long():
    long_but_patterned = STRONG + "qwerty"   # 22 chars, still has a keyboard run
    assert pg.rate_password(long_but_patterned, COMMON)[0] != "Strong"


# --- Week 1 behaviour unchanged ---
def test_week1_scores_unchanged():
    assert pg.base_score("abc") == 1
    assert pg.base_score("Tr0ub4dor&3") == 5
    assert pg.base_score(STRONG) == 7


def test_week1_common_trick_still_caught():
    assert pg.is_common("Dragon1!", COMMON)


# --- stretch ---
def test_time_to_guess_common_is_instant():
    assert "instantly" in pg.time_to_guess("Password2024!", COMMON)