# Password Checker

A Python desktop tool for estimating password strength, generating random passwords and checking whether a password appears in known breaches.

## Features

- Live strength estimation using zxcvbn, which considers common words, sequences and patterns.
- Password characteristics checklist (informational, not a scoring formula).
- Random password generation with Python's secrets module.
- Optional breach lookup using Have I Been Pwned (HIBP).
- Show/hide and clear controls. No automatic password saving or clipboard copying.

## Setup

Use Python 3.10 or newer with Tkinter installed (included in the standard Windows Python installer).

```bash
python -m venv .venv
```

Activate on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

On macOS/Linux: `source .venv/bin/activate`. Linux may require the python3-tk system package.

```bash
python -m pip install -r requirements.txt
python passwordc.py
```

## How it works

```mermaid
flowchart TD
    A[Password input] --> B[Local zxcvbn analysis]
    B --> C[Strength and suggestions]
    A --> D{User clicks breach check}
    D --> E[Compute SHA-1 locally]
    E --> F[Send first five hash characters via HTTPS]
    F --> G[Receive suffixes and counts]
    G --> H[Compare suffix locally and show result]
    I[Generate button] --> J[secrets-based generator]
    J --> A
```

The interface lives in passwordc.py. The reusable scoring, generation and lookup functions are in security.py. The online request runs in a background thread so the window stays responsive. Results for an edited password are discarded.

The strength estimate is a heuristic, not a guarantee. A 15-character checklist item encourages length; it is not a mandatory composition rule. Strength estimation supports passwords up to 128 characters.

## Privacy and limitations

The strength analysis and generator run offline. The breach lookup is only made when requested. It uses the public HIBP range API, which does not require an API key. Only the first five hex characters of the SHA-1 hash are sent to HIBP; the remaining 35 are compared on the device. Padded responses help obscure response size. SHA-1 is used only for API compatibility, not for credential storage.

HIBP and network infrastructure can still observe request metadata, including the IP address and hash prefix. No password is deliberately written to disk or logged by this app. Python/Tkinter hold plaintext in memory and cannot guarantee secure erasure. Do not use this tool on an untrusted computer. A failed lookup or a password not found in HIBP does not prove it is safe.

This tool is not an authentication service or password manager: it has no user accounts, database, login or tokens.

## Tests

```bash
python -m unittest discover -s tests -v
```

Tests cover common passwords, passphrases, Unicode, generation and the breach API request/response handling. Network requests are mocked, so the tests do not contact HIBP.

## References

- [zxcvbn Python](https://pypi.org/project/zxcvbn/)
- [HIBP API documentation](https://haveibeenpwned.com/API/v3#PwnedPasswords)
- [Python secrets](https://docs.python.org/3/library/secrets.html)

## Optional authentication example

The [auth_demo](auth_demo/README.md) folder contains a separate local FastAPI example of registration, login, Argon2id password hashing and expiring bearer sessions. It is not needed to run the desktop application.
