# PassGuard

A command-line password strength checker. Input is hidden and nothing is stored or printed.

## Week 1
Length and character-type scoring (0-7), common-password check, and tips for each missing rule.

## Week 2 (new)
- **Estimated entropy** in bits: `length * log2(pool_size)`
- **Pattern detection:** common words inside a password, keyboard sequences (`qwerty`, `1234`, forwards and backwards), repeated characters (`aaa`), and years (`2004`)
- **Patterns lower the score** by 2 points each, even for long passwords
- **Time to guess** in plain English (stretch goal)
- **Unit tests:** 15 tests with `pytest`

## Run
```bash
python passguard.py
```

## Test
```bash
pip install pytest
pytest -v
```

## Example
```
Rating: Weak
Estimated entropy: 85.2 bits
Time to guess (10 billion guesses/sec): instantly (dictionary attack)
Tips:
  - This is a very common password (or a tiny variation of one). Pick something completely different.
  - Contains a year (like 2004). Years are very easy to guess.
```

## Limitations
Entropy is an estimate that assumes random characters, so it overstates the strength of patterned passwords. Leetspeak (`P@ssw0rd`) is not detected, and the common-password list is only as good as `common_passwords.txt`.
