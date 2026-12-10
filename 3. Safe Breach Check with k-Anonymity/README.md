# PassGuard

A command-line password strength checker. Input is hidden, and nothing is stored or printed.

## Features
**Week 1** - length and character-type scoring (0-7), common-password check, tips for each missing rule.

**Week 2** - entropy estimate (`length * log2(pool_size)`), detection of common words, keyboard sequences, repeated characters and years, plus a plain-English time-to-guess.

**Week 3** - breach check using the Have I Been Pwned *Pwned Passwords* range API:
- The password is hashed with SHA-1 on your computer.
- Only the **first 5 characters** of the hash are sent (k-anonymity). The password and full hash never leave your machine.
- The service returns every hash suffix sharing that prefix, and the match is done locally.
- Requests use a 5-second timeout. If you are offline, a friendly message is shown instead of a crash.
- Responses are cached per prefix, so repeat checks do not call the API again.

## Setup
```bash
pip install -r requirements.txt
```

## Run
```bash
python passguard.py            # normal
python passguard.py --debug    # also prints the request URL (proves only the prefix is sent)
```

## Test (no internet needed - the network is mocked)
```bash
python -m pytest -v
```

## Limitations
- "Not found in breaches" does not mean a password is safe.
- Entropy assumes random characters, so it overstates the strength of patterned passwords.
- Leetspeak (`P@ssw0rd`) is not detected by the pattern checks.
- The cache lives in memory only and resets each run.
