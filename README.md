# Password Checker

A Python desktop app that estimates password strength as you type. Generate a random password locally or choose **Check online** to look for it in known breaches.

## Why a checklist can mislead

`Password1!` has uppercase and lowercase letters, a number and a symbol. It still follows a common pattern. The app uses [zxcvbn](https://pypi.org/project/zxcvbn/) to estimate how predictable an entry is. The checklist describes the input without assigning points.

| Common pattern | Longer passphrase |
| --- | --- |
| ![Password Checker rates Password1! as weak](docs/weak.png) | ![Password Checker rates a four-word sample as very strong](docs/passphrase.png) |

Both examples are public. Never use them as passwords.

## Run the desktop app

Use Python 3.10 or newer with Tkinter. Run `python -m tkinter` to check your installation. On Debian or Ubuntu, install `python3-tk` if needed.

```bash
git clone https://github.com/AdaMen7/Password_Checker.git
cd Password_Checker
python -m venv .venv
```

**Windows PowerShell**

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe passwordc.py
```

**macOS or Linux**

```bash
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python passwordc.py
```

## How it works

- [Desktop interface](passwordc.py) updates the estimate after a short typing pause. A background thread handles online requests. Editing the input discards stale results.
- [Scoring and generation](security.py) support estimates up to 128 characters. The generator uses Python’s [secrets](https://docs.python.org/3/library/secrets.html) module for lengths from 12 to 128. Generated passwords start hidden.
- [Optional authentication demo](auth_demo/README.md) illustrates registration and expiring sessions using FastAPI, SQLite and Argon2id. It runs separately from the desktop app and is intended for local study.

## Privacy and limits

Scoring and generation work offline. **Check online** sends the first five hexadecimal characters of the password’s SHA-1 hash to the [Have I Been Pwned range API](https://haveibeenpwned.com/API/v3#PwnedPasswords). The app checks the remaining characters locally. The service can see the prefix and your IP address.

The desktop app does not save passwords or automatically copy them. Clearing the field cannot guarantee erasure from memory. A high score or an empty breach result cannot guarantee safety.

## Run the tests

With the virtual environment activated, run these commands from the repository root.

```bash
python -m pip install -r auth_demo/requirements.txt
python -m unittest discover -s tests -v
python -m unittest auth_demo.test_app -v
```

Breach tests use mock responses. The three Tkinter tests need a display. On headless Linux with Xvfb installed, run `xvfb-run -a python -m unittest discover -s tests -v` to include them.
