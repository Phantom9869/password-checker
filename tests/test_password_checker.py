import pytest

import password_checker as pc


STRONG = "Orange!River$91"


def test_empty_password_is_very_weak():
    result = pc.check_password("")
    assert result.strength is pc.Strength.VERY_WEAK
    assert result.score == 0.0
    assert result.entropy == 0.0
    assert result.crack_time == "instantly"
    assert result.feedback == ["Password cannot be empty"]
    assert result.max_score == sum(check.weight for check in pc.CHECKS)


@pytest.mark.parametrize("password", [" ", "   ", "\t", "\n", " \t\n "])
def test_whitespace_only_password_is_treated_as_empty(password):
    result = pc.check_password(password)
    assert result.strength is pc.Strength.VERY_WEAK
    assert result.score == 0.0
    assert result.entropy == 0.0
    assert result.feedback == ["Password cannot be empty"]


@pytest.mark.parametrize("value", [None, 123, b"secret"])
def test_non_string_password_raises_type_error(value):
    with pytest.raises(TypeError, match="password must be str"):
        pc.check_password(value)


def test_empty_password_is_not_recorded_as_reused():
    checker = pc.PasswordChecker()
    first = checker.check("")
    second = checker.check("")
    assert first.reused is False
    assert second.reused is False
    # A later real password should also not be marked reused.
    assert checker.check(STRONG).reused is False


def test_common_password_is_flagged():
    result = pc.check_password("password")
    assert any("common" in tip.lower() for tip in result.feedback)
    assert result.strength in {pc.Strength.WEAK, pc.Strength.VERY_WEAK, pc.Strength.MEDIUM}


@pytest.mark.parametrize("password", ["password!", "Password!", "welcome2024", "Qwerty123", "123456!", "welcome!2024", "2024Welcome", "Password!2024!"])
def test_decorated_common_password_is_flagged(password):
    result = pc.check_password(password)
    assert any("common" in tip.lower() for tip in result.feedback)


def test_unrelated_word_is_not_treated_as_common():
    # "master" is blocklisted, but it must not match inside "masterpiece".
    result = pc.check_password("Masterpiece!Hold9")
    assert all("common" not in tip.lower() for tip in result.feedback)


@pytest.mark.parametrize("password", [
    "p@ssw0rd", "P@ssw0rd", "passw0rd", "p4ssword", "pa$$w0rd",
    "l3tmein", "@dmin", "Adm1n", "p@ssw0rd!2024",
])
def test_leetspeak_common_password_is_flagged(password):
    result = pc.check_password(password)
    assert any("common" in tip.lower() for tip in result.feedback)


def test_leetspeak_does_not_flag_an_unrelated_word():
    result = pc.check_password("m4sterpiece")
    assert all("common" not in tip.lower() for tip in result.feedback)


def test_fullwidth_common_password_is_flagged():
    # Fullwidth "ｐａｓｓｗｏｒｄ" is "password" after NFKC, and must not slip through.
    result = pc.check_password("ｐａｓｓｗｏｒｄ")
    assert any("common" in tip.lower() for tip in result.feedback)


def test_fullwidth_letters_count_toward_character_classes():
    # Fullwidth "A", "j", "1", and "!" should count as upper, lower, digit, special.
    # "AjKm!PqR12" avoids alphabetical and keyboard runs.
    fullwidth = "ＡｊＫｍ！ＰｑＲ１２"
    ascii_equiv = "AjKm!PqR12"
    result = pc.check_password(fullwidth)
    assert all(
        keyword not in tip.lower()
        for tip in result.feedback
        for keyword in ("uppercase", "lowercase", "number", "special")
    )
    assert result.entropy == pytest.approx(pc.check_password(ascii_equiv).entropy)


def test_fullwidth_sequence_is_flagged():
    result = pc.check_password("ｚｘｃHold9!")
    assert any("sequence" in tip.lower() for tip in result.feedback)


def test_repeated_characters_are_flagged():
    result = pc.check_password("aaaBBB222!!!")
    assert any("repeated" in tip.lower() for tip in result.feedback)


def test_sequential_characters_are_flagged():
    result = pc.check_password("abcXYZ789!")
    assert any("sequence" in tip.lower() for tip in result.feedback)


def test_strong_password_has_no_feedback():
    result = pc.check_password(STRONG)
    assert result.strength is pc.Strength.STRONG
    assert result.percentage == 100 or result.percentage >= 85
    # Missing only the 16+ character bonus is still allowed.
    assert all("common" not in tip.lower() and "sequence" not in tip.lower()
               and "repeated" not in tip.lower() for tip in result.feedback)


def test_exclamation_mark_counts_as_special():
    result = pc.check_password("Abcdefgh!12")
    assert all("special" not in tip.lower() for tip in result.feedback)


def test_session_reuse_and_clear_history():
    checker = pc.PasswordChecker()
    first = checker.check(STRONG)
    second = checker.check(STRONG)
    assert first.reused is False
    assert second.reused is True
    assert "Already used" in str(second)
    checker.clear_history()
    assert checker.check(STRONG).reused is False


def test_fullwidth_twin_is_flagged_as_session_reuse():
    # "Ｏｒａｎｇｅ！Ｒｉｖｅｒ＄９１" is STRONG after NFKC, so it must
    # be treated as the same password already used in this session.
    fullwidth = "Ｏｒａｎｇｅ！Ｒｉｖｅｒ＄９１"
    assert pc._folded(fullwidth) == STRONG
    checker = pc.PasswordChecker()
    assert checker.check(STRONG).reused is False
    second = checker.check(fullwidth)
    assert second.reused is True
    assert "Already used" in str(second)


def test_result_string_includes_score_and_entropy():
    text = str(pc.check_password(STRONG))
    assert "Strength" in text
    assert "Score" in text
    assert "Entropy" in text
    assert "Crack time" in text


@pytest.mark.parametrize("password", ["My_PassWord12", "Hold-Word9A", "Hold+Word9A", "Hold=Word9A"])
def test_common_punctuation_counts_as_special(password):
    result = pc.check_password(password)
    assert all("special" not in tip.lower() for tip in result.feedback)
    # Underscore and friends should also enlarge the entropy character pool.
    assert result.entropy == pytest.approx(len(password) * __import__("math").log2(26 + 26 + 10 + 32))


def test_letters_and_digits_alone_do_not_count_as_special():
    result = pc.check_password("HoldWord9A")
    assert any("special" in tip.lower() for tip in result.feedback)


@pytest.mark.parametrize("password", ["Passport1!", "MyPassword9", "Opacity_Hold9"])
def test_row_junction_is_not_treated_as_a_keyboard_sequence(password):
    # "pas" and "opa" sit on the join between the QWERTY top and home rows
    # when those rows are concatenated, but they are not a real key run.
    result = pc.check_password(password)
    assert all("sequence" not in tip.lower() for tip in result.feedback)


@pytest.mark.parametrize(
    "password",
    ["abcHold9!", "qweHold9!", "asdHold9!", "Hold123A!", "cbaHold9!", "Hold321A!"],
)
def test_real_sequences_are_still_flagged(password):
    result = pc.check_password(password)
    assert any("sequence" in tip.lower() for tip in result.feedback)


def test_cli_exits_quietly_on_eof(capsys):
    def raise_eof(_prompt=""):
        raise EOFError

    original = pc.getpass.getpass
    pc.getpass.getpass = raise_eof
    try:
        code = pc.main()
    finally:
        pc.getpass.getpass = original
    assert code == 130
    assert "Bye!" in capsys.readouterr().out


def test_cli_exits_quietly_on_keyboard_interrupt(capsys):
    def raise_kb(_prompt=""):
        raise KeyboardInterrupt

    original = pc.getpass.getpass
    pc.getpass.getpass = raise_kb
    try:
        code = pc.main()
    finally:
        pc.getpass.getpass = original
    assert code == 130
    assert "Bye!" in capsys.readouterr().out


def test_cli_keeps_leading_and_trailing_spaces(monkeypatch):
    seen = []
    calls = {"n": 0}

    def fake_getpass(_prompt=""):
        calls["n"] += 1
        if calls["n"] == 1:
            return "  secret  "
        raise EOFError

    def fake_check(self, password):
        seen.append(password)
        return pc.check_password(password)

    monkeypatch.setattr(pc.getpass, "getpass", fake_getpass)
    monkeypatch.setattr(pc.PasswordChecker, "check", fake_check)
    pc.main()
    assert seen == ["  secret  "]


def test_spaces_only_password_is_checked_not_skipped(monkeypatch):
    seen = []
    calls = {"n": 0}

    def fake_getpass(_prompt=""):
        calls["n"] += 1
        if calls["n"] == 1:
            return "   "
        raise EOFError

    def fake_check(self, password):
        seen.append(password)
        return pc.check_password(password)

    monkeypatch.setattr(pc.getpass, "getpass", fake_getpass)
    monkeypatch.setattr(pc.PasswordChecker, "check", fake_check)
    pc.main()
    assert seen == ["   "]


@pytest.mark.parametrize("password", ["a" * 300, "Ab1!Zk9#" * 100, "x" * 5000])
def test_very_long_password_does_not_overflow_crack_time(password):
    result = pc.check_password(password)
    assert result.crack_time == "centuries"
    assert "centuries" in str(result)


@pytest.mark.parametrize("password", [
    "abcabc", "abcabcabcabc", "passwordpassword", "abababab",
    "a1a1a1a1", "PasswordPassword", "ａｂｃａｂｃ",
])
def test_repeated_block_is_flagged(password):
    result = pc.check_password(password)
    assert any("block" in tip.lower() for tip in result.feedback)


@pytest.mark.parametrize("password", ["abcabd", "banana", "Xk9#mQ2vLp7!wR4z", "Tr0ub4dour&x"])
def test_non_repeating_password_is_not_flagged_as_block(password):
    result = pc.check_password(password)
    assert all("block" not in tip.lower() for tip in result.feedback)


def test_single_repeated_character_is_not_also_a_block():
    assert pc._is_repeated_block("aaaaaa") is False
    result = pc.check_password("aaaaaa")
    assert any("repeated characters" in tip.lower() for tip in result.feedback)


def test_doubled_common_password_scores_lower_than_before():
    # "passwordpassword" used to score MEDIUM 77% with no hint about the repeat.
    # The percentage moves whenever a check is added, so compare against the
    # same checks with the repeated-block rule left out instead.
    result = pc.check_password("passwordpassword")
    without_rule = [c for c in pc.CHECKS if "repeating the same block" not in c.tip]
    before = pc.check_password("passwordpassword", without_rule)
    assert result.percentage < before.percentage
    assert any("repeating the same block" in tip for tip in result.feedback)


@pytest.mark.parametrize("password", [
    "drowssap",
    "nimda",
    "DROWSSAP",
    "drowssap123",
    "!drowssap",
    "dr0wss@p",
    "nogard",
])
def test_reversed_common_password_is_flagged(password):
    # "drowssap" is "password" typed backwards, a common trick that used to
    # slip past the blocklist.
    assert pc._is_common(password) is True
    result = pc.check_password(password)
    assert "Avoid common passwords" in result.feedback


@pytest.mark.parametrize("password", ["masterpiece", "qwertyui", "correct horse"])
def test_unrelated_password_is_not_flagged_as_reversed_common(password):
    assert pc._is_common(password) is False


def _column_flagged(password):
    return any("keyboard columns" in tip for tip in pc.check_password(password).feedback)


@pytest.mark.parametrize(
    "password",
    ["1qaz2wsx", "zaq12wsx", "qazwsx", "3edc4rfv", "1qaz!Xk9#mQ", "Mju7aaaa", "ZAQ1mkp"],
)
def test_keyboard_column_is_flagged(password):
    assert _column_flagged(password)


@pytest.mark.parametrize("password", ["Xk9#mQ2vLp7!", "Tr0ub4dor&3", "plaza9!Km", "mango", "qaws12"])
def test_password_without_keyboard_column_is_not_flagged(password):
    assert not _column_flagged(password)


def test_fullwidth_keyboard_column_is_flagged():
    assert _column_flagged("１ｑａｚ\u00b2Wsx")


def test_keyboard_column_lowers_the_score():
    flagged = pc.check_password("1qaz!Xk9#mQ")
    # "9mK" is not part of a column; "1qa" would be the start of "1qaz".
    plain = pc.check_password("9mKw!Xk9#mQ")
    assert flagged.score < plain.score


def test_two_letter_column_piece_is_not_flagged():
    assert not pc._has_keyboard_column("qa7!mKp2")


DATE_TIP = "dates"


@pytest.mark.parametrize(
    "password",
    [
        "Birthday01011990",   # DDMMYYYY
        "Xmas!25121999xy",    # DDMMYYYY
        "hello19900101zz",    # YYYYMMDD
        "usa12312000!A",      # MMDDYYYY
        "short010190!Aa",     # DDMMYY
        "ymd900101!AaBb",     # YYMMDD
        "born 01/01/1990",    # separated, year last
        "1990-01-01abc!Q",    # separated, year first
        "dot1.1.90Abcdef",    # single-digit day and month
        "Summer!25-12-05z",   # separated with two-digit year
        "slashes12/25/85Qz",  # M/D/YY
    ],
)
def test_date_in_password_is_flagged(password):
    result = pc.check_password(password)
    assert any(DATE_TIP in tip.lower() for tip in result.feedback)


@pytest.mark.parametrize(
    "password",
    [
        "Xk9$mLp2@vQ7!wR",
        "31415926Pi!abc",    # pi digits, not a date
        "27182818Ee!abc",    # e digits, not a date
        "Hello1990!aBcd",    # a bare year is not a full date
        "991399!aBcdefG",    # month 13 and day 99
        "2024.13.01aB!",     # month 13
        "3100!aBcdefGh",
        "corr3ct-h0rse!Q",
    ],
)
def test_password_without_date_is_not_flagged(password):
    result = pc.check_password(password)
    assert not any(DATE_TIP in tip.lower() for tip in result.feedback)


def test_fullwidth_date_is_flagged():
    result = pc.check_password("Birthday０１０１１９９０")
    assert any(DATE_TIP in tip.lower() for tip in result.feedback)


def test_date_lowers_the_score():
    with_date = pc.check_password("Birthday01011990")
    without = pc.check_password("Birthday0102199a")
    assert any(DATE_TIP in tip.lower() for tip in with_date.feedback)
    assert with_date.score < with_date.max_score
    assert with_date.percentage < 93


def test_leap_day_counts_as_a_date():
    assert pc._has_date("x29022000y")
    assert not pc._has_date("x31022000y")


def test_separated_date_needs_the_same_separator():
    assert pc._has_date("01/01/1990")
    assert pc._has_date("01-01-1990")
    assert not pc._has_date("01/01-1990")


CALENDAR_WORD_TIP = "month or weekday"


@pytest.mark.parametrize("password", [
    "January2024!",
    "MyMonday$Pass",
    "sunday-Funday9",
    "december_Rose#7",
    "Friday",
    "SummerMonday!42",
])
def test_month_or_weekday_name_is_flagged(password):
    result = pc.check_password(password)
    assert any(CALENDAR_WORD_TIP in tip.lower() for tip in result.feedback)


def test_leetspeak_month_or_weekday_is_flagged():
    assert pc._has_calendar_word("j4nuary!")
    assert pc._has_calendar_word("M0nday#1")


def test_fullwidth_month_name_is_flagged():
    assert pc._has_calendar_word("Ｊａｎｕａｒｙ")


@pytest.mark.parametrize("password", [
    "marching#Band7",
    "sunnyDay$42x",
    "Maybe!Later88",
    "Orange!River$91",
    "octagon#Lamp3",
])
def test_word_containing_month_letters_is_not_flagged(password):
    assert not pc._has_calendar_word(password)
    result = pc.check_password(password)
    assert not any(CALENDAR_WORD_TIP in tip.lower() for tip in result.feedback)


def test_month_name_lowers_the_score():
    with_month = pc.check_password("January!River$91")
    without = pc.check_password("Jantasy!River$91")
    assert any(CALENDAR_WORD_TIP in tip.lower() for tip in with_month.feedback)
    assert with_month.score < without.score


def _keypad_flagged(password):
    return any("keypad patterns" in tip for tip in pc.check_password(password).feedback)


@pytest.mark.parametrize(
    "password",
    ["2580", "0852", "1470xK", "Mk9#741pL", "963qWe!rT", "159xKv!", "951xKv!", "753xKv!", "357xKv!", "Xk2ws8520"],
)
def test_keypad_line_is_flagged(password):
    assert _keypad_flagged(password)


@pytest.mark.parametrize(
    "password",
    ["Xk9#mQ2vLp7!", "Tr0ub4dor&3", "74mango!Kq", "58Lm!qPz", "Orange!River$91"],
)
def test_password_without_keypad_line_is_not_flagged(password):
    assert not _keypad_flagged(password)


def test_fullwidth_keypad_line_is_flagged():
    assert _keypad_flagged("２５８０xKv!")


def test_keypad_line_lowers_the_score():
    flagged = pc.check_password("2580xKv!mQ")
    plain = pc.check_password("2680xKv!mQ")
    assert flagged.score < plain.score


def test_two_digit_keypad_piece_is_not_flagged():
    assert not pc._has_keypad_line("25xKv!mQ")
    assert not pc._has_keypad_line("85xKv!mQ")


def test_keypad_check_is_weighted_like_other_patterns():
    check = next(c for c in pc.CHECKS if "keypad" in c.tip)
    assert check.weight == 1.5
