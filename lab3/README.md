# Breaking Crypto: Hardcoded Client-Side Encryption Key (OWASP A04)

**Platform:** TryHackMe — *Breaking Crypto the Simple Way*
**Lab:** Lab 3 — Encryption Keys in Client-Side Code
**Category:** OWASP A04:2021 — Cryptographic Failures
**Author:** atomicdrew12
**Date:** December 4, 2026

---

## Summary

A web application encrypts user messages **in the browser** with AES-CBC before
submitting them to the server. The AES key is hardcoded directly in the
client-side JavaScript, so it is visible to anyone who opens their browser's
developer tools. Because the "secret" is not secret, an attacker can reproduce
the app's exact encryption, run through a provided wordlist, and submit valid
encrypted payloads until the server accepts one — recovering the flag.

**Result:** `THM{3nD_2_3nd_is_n0t_c0mpl1c4ted}`

---

## Why this is a vulnerability

In symmetric cryptography (AES), confidentiality depends entirely on the **key**
staying secret. The initialization vector (IV) does not need to be secret — it
is sent alongside the ciphertext so the recipient can decrypt — but the key must
never be exposed.

Here the app does "encryption" on the client with a key shipped to every
visitor. That protects nothing: it is obfuscation, not security. Any sensitive
cryptographic operation that must stay trustworthy belongs on the server, where
the key is never handed to the user.

This maps to **OWASP A04:2021 – Cryptographic Failures**, specifically:
- Hard-coded cryptographic keys
- Performing sensitive crypto client-side where the key is exposed

Reference: https://owasp.org/Top10/A04_2021-Cryptographic_Failures/

---

## Recon

1. Browsed to the target page and opened DevTools (F12) → **Network** tab.
2. Submitted a test message and observed the POST to `process.php` carrying a
   Base64 `data` parameter (ciphertext) and an `iv` parameter.

   ![Network tab showing encrypted data and iv parameters](images/01-network-tab.png)
3. Viewed the page source and found the client-side JavaScript that encrypts the
   message **before** sending it — including the hardcoded AES key:

   ```
   encryptionKey = "1234567890123456"   // 16 bytes = AES-128
   ```

   ![Page source showing the hardcoded encryption key in client-side JavaScript](images/02-hardcoded-key.png)

4. The server hosts a candidate wordlist at:
   `http://bcts.thm/labs/lab3/wordlist.txt`

The server validates whether the **decrypted** message matches a specific valid
string. Since I hold the key, I can encrypt each candidate exactly as the app
would and submit it.

---

## Exploitation

Reproduce the client's encryption (AES-CBC, PKCS7 padding, Base64), then brute
force the wordlist until the server returns `Access granted!`.

```python
import requests, base64
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from Crypto.Random import get_random_bytes

url = "http://bcts.thm/labs/lab3/process.php"
key = b"1234567890123456"   # leaked from client-side JavaScript

words = requests.get("http://bcts.thm/labs/lab3/wordlist.txt").text.split()
for w in words:
    iv = get_random_bytes(16)                      # IV travels with the message
    ct = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(w.encode(), 16))
    r = requests.post(url, json={
        "data": base64.b64encode(ct).decode(),
        "iv":   base64.b64encode(iv).decode(),
    })
    if "Access granted" in r.text:
        print("[+] word:", w)
        print(r.text)
        break
```

**Note on environment:** `bcts.thm` is resolved by mapping it to the target
machine's IP in `/etc/hosts` (not the AttackBox IP):

```bash
echo "<TARGET_IP> bcts.thm" >> /etc/hosts
python3 exploit.py
```

### Output

```
[+] word: ankhzljjgu
Access granted! Here's your flag: THM{3nD_2_3nd_is_n0t_c0mpl1c4ted}
```

![Terminal showing the exploit recovering the flag](images/03-flag.png)

The valid plaintext (`ankhzljjgu`) was never something I had to "guess" — I
simply spoke the application's own protocol using its own leaked key.

---

## Remediation

| Issue | Fix |
|-------|-----|
| Key hardcoded in client-side JS | Never embed keys in code sent to the browser. |
| Encryption performed client-side | Perform sensitive crypto server-side. |
| Static shared key | Use a managed key store / KMS (AWS KMS, Azure Key Vault, HashiCorp Vault). |
| Secrets in config shipped to clients | Keep secrets server-only; rotate keys regularly. |

**Key takeaways**
- Anything shipped to the browser is public. A key in client-side code is a
  leaked key.
- Confidentiality in symmetric crypto depends on the key, not the IV.
- "End-to-end" means keys live on endpoints the server never controls — not a
  key handed to every visitor.

---

## References
- OWASP Top 10 — A04:2021 Cryptographic Failures:
  https://owasp.org/Top10/A04_2021-Cryptographic_Failures/
- NIST FIPS 197 (AES): https://csrc.nist.gov/pubs/fips/197/final
- NIST SP 800-57 Part 1 (Key Management):
  https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
