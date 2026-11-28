# log-anonymizer

Redact emails, IPv4 addresses, Bangladeshi phone numbers, bearer tokens, provider-style keys and long hex strings from logs.

```python
from log_anonymizer import findings, redact

redact("key=sk-abcdefghijklmnopqrstuvwxyz user=a@example.com")
# 'key=[KEY_REDACTED] user=[EMAIL_REDACTED]'
findings("ghp_abcdefghijklmnopqrst")  # ['KEY']
```

`findings()` reports categories without exposing values. Like all regex redaction, this is a safety net, not a security boundary — review output before sharing.

`python -m unittest discover -s tests` — 4 tests. MIT licensed.
