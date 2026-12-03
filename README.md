# mail-guard

<p>
  <a href="https://pypi.org/project/mail-guard-cli/"><img src="https://img.shields.io/pypi/v/mail-guard-cli?style=flat-square&labelColor=000&color=222&label=pypi" alt="pypi"></a>
  <a href="https://pypi.org/project/mail-guard-cli/"><img src="https://img.shields.io/pypi/pyversions/mail-guard-cli?style=flat-square&labelColor=000&color=222" alt="python"></a>
  <a href="https://github.com/byx051/mail-guard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/byx051/mail-guard/ci.yml?style=flat-square&labelColor=000&label=tests" alt="tests"></a>
  <img src="https://img.shields.io/badge/dependencies-0-222?style=flat-square&labelColor=000" alt="zero dependencies">
  <img src="https://img.shields.io/github/license/byx051/mail-guard?style=flat-square&labelColor=000&color=222" alt="license">
</p>

check how easy it is to fake email from a domain, and trace where a suspicious email really came from.

```bash
pip install mail-guard-cli
```

## audit a domain

```
$ mail-guard example.com

mail-guard > example.com   B (80/100)

  mx        mx1.example.com, mx2.example.com
  spf       pass  strict policy
  dmarc     warn  spoofed mail goes to spam
  dkim      pass  found 2 key(s)
  mta-sts   warn  not set, mail between servers can be downgraded to plaintext
  tls-rpt   warn  no tls reporting record
  bimi      warn  no bimi record
```

| check | what it tells you |
|---|---|
| spf | who is allowed to send as the domain, how strict it is, and whether it blows the 10 lookup limit |
| dmarc | what receivers do with spoofed mail: nothing, spam folder, or reject |
| dkim | probes common selectors for signing keys |
| mta-sts | whether server to server mail is forced over tls |
| tls-rpt, bimi | reporting and brand logo records |

the grade is weighted toward the checks that actually stop spoofing (spf and dmarc).

## trace a suspicious email

save the email as `.eml` (most mail apps have "download message" or "show original"), then:

```
$ mail-guard --headers suspicious.eml

mail-guard headers

  from     Bank <support@bank.test>
  subject  verify your account

   1. sender.evil.test    -> mx.example.org      198.51.100.7
   2. mx.example.org      -> inbound.mail.test   203.0.113.9   +5s

  spf    fail
  dkim   none
  dmarc  fail

  red flags
   - reply-to domain (evil.test) differs from sender (bank.test)
   - return-path domain (evil.test) differs from sender (bank.test)
   - spf fail
```

it walks the `Received` chain from the first server to the last, shows the delay between hops, reads the receiving server's spf/dkim/dmarc verdict and flags mismatched reply addresses, the classic phishing setup.

## options

```
mail-guard DOMAIN [--json]
mail-guard FILE.eml --headers [--json]
```

dns lookups go over cloudflare dns-over-https, so it works the same on every os with no extra setup.
