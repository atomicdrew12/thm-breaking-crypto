# Breaking Crypto: AES-CBC Bit-Flipping (Unauthenticated Encryption) — OWASP A04

**Platform:** TryHackMe — *Breaking Crypto the Simple Way*
**Lab:** Lab 4 — Unauthenticated Encryption / Bit-Flipping Attack
**Category:** OWASP A04:2021 — Cryptographic Failures
**Author:** atomicdrew12
**Date:** December 4, 2026

---

## Summary

A web app stores the user's role in an **encrypted cookie** (`role`) using
AES-CBC with **no integrity protection** (no MAC / authentication tag). Because
CBC XORs the first plaintext block with the IV, and the IV is sent at the front
of the cookie, an attacker can flip a single bit in the IV to flip the matching
bit in the decrypted plaintext — turning role `"0"` (guest) into `"1"` (admin)
without ever knowing the key.

**Result:** `THM{flip_n_flip}`

---

## Why this is a vulnerability

This is **unauthenticated encryption**. AES-CBC provides *confidentiality* but
**not integrity** — nothing detects that the ciphertext was tampered with. In
CBC decryption:

```
plaintext[0] = AES_decrypt(ciphertext_block_0) XOR IV
```

So any change an attacker makes to the IV passes straight through as an XOR onto
the first plaintext block. To change the first character from `'0'` (`0x30`) to
`'1'` (`0x31`), XOR the first IV byte with `0x30 ^ 0x31 = 0x01`.

The fix is **authenticated encryption**: use AES-GCM (or AES-CBC + HMAC in an
encrypt-then-MAC construction) so any tampering is rejected before decryption is
trusted.

Reference: https://owasp.org/Top10/A04_2021-Cryptographic_Failures/

---

## Recon

The server sets the role in an encrypted cookie (from the lab source):

```php
$message = "username={$username}";
$role    = "0";
$token   = encrypt_data($message, $key, $iv);
$token2  = encrypt_data($role, $key, $iv);
setcookie("auth_token", $token,  time() + 3600, "/");
setcookie("role",       $token2, time() + 3600, "/");
```

- Log in with **any** username/password → land on `dashboard.php` as **Guest**.
- DevTools → **Storage → Cookies → http://bcts.thm** → copy the **`role`** cookie
  value (hex). It is `IV (16 bytes) || ciphertext`.

Example captured token (48 bytes = 16 IV + 32 ciphertext):

```
390e8e7e0953a651a44af4e6f5fd870be60781bdc8412f0b38dff8ff9dde4d3cf487d406d68707bac76627b16b95e151
```

![Guest dashboard before the attack](images/01-guest-dashboard.png)
![role cookie in the Storage tab](images/02-role-cookie.png)

---

## Exploitation

Flip the first byte of the IV (first 2 hex chars) by XOR `0x01`:

```python
import sys
from binascii import unhexlify, hexlify

token = sys.argv[1]                 # hex role cookie, no "role:" prefix / quotes
cb = bytearray(unhexlify(token))
print("[*] Original IV:", hexlify(cb[:16]).decode())
cb[0] ^= 0x01                       # '0' (0x30) -> '1' (0x31) in first plaintext byte
print("[*] Modified IV:", hexlify(cb[:16]).decode())
print("\n[+] New role cookie:\n" + hexlify(cb).decode())
```

Run it:

```bash
python3 flip.py 390e8e7e0953a651a44af4e6f5fd870be60781bdc8412f0b38dff8ff9dde4d3cf487d406d68707bac76627b16b95e151
```

Only the first byte changes (`39` → `38`); the rest is identical:

```
[+] New role cookie:
380e8e7e0953a651a44af4e6f5fd870be60781bdc8412f0b38dff8ff9dde4d3cf487d406d68707bac76627b16b95e151
```

**Gotchas I hit:** make sure you pass only the hex value (not `role:"..."` with
the prefix/quotes — that throws `binascii.Error: Odd-length string`), and edit
the cookie in the browser, not by re-running the brute-force script from Lab 3.

Replace the `role` cookie's value in **Storage** with the new token, press Enter,
and refresh `dashboard.php`:

```
Welcome, Admin!
Here is your flag: THM{flip_n_flip}
```

![Admin dashboard with the flag after the bit flip](images/03-admin-flag.png)

---

## Remediation

| Issue | Fix |
|-------|-----|
| AES-CBC with no integrity check | Use authenticated encryption (AES-GCM) or encrypt-then-MAC (AES-CBC + HMAC-SHA256). |
| Trusting decrypted data as valid | Verify the authentication tag/MAC before using the plaintext. |
| Authorization state in a client cookie | Keep role/authz server-side (session), not in a client-controlled token. |
| Reused/predictable IV handling | Use a fresh random IV per message and bind it under the MAC. |

**Key takeaways**
- Encryption is not integrity. CBC hides the data but lets an attacker edit it.
- A MAC (or AEAD like GCM) is what detects tampering — without it, ciphertext is
  attacker-malleable.
- Never store trust decisions (like `role`) in something the client can modify.

---

## References
- OWASP Top 10 — A04:2021 Cryptographic Failures:
  https://owasp.org/Top10/A04_2021-Cryptographic_Failures/
- NIST SP 800-38D (AES-GCM / authenticated encryption):
  https://csrc.nist.gov/pubs/sp/800/38/d/final
- NIST SP 800-38A (block cipher modes incl. CBC):
  https://csrc.nist.gov/pubs/sp/800/38/a/final
