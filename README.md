# Password Manager

A local, offline password manager with a graphical interface. Everything —
your master password check, your saved logins, and the encryption — stays
on your own computer. Nothing is ever sent over the internet.

## How it works (security overview)

- You set one **Master Password** the first time you run the app.
- Your master password is never stored. Instead, it's run through
  **PBKDF2-HMAC-SHA256** (390,000 iterations) to derive an encryption key.
- Every saved password is encrypted with that key using **Fernet**
  (AES-128 + HMAC integrity check), before being written to a local
  SQLite database file (`vault.db`).
- On future launches, entering the correct master password re-derives the
  same key and unlocks your vault. There is no "forgot password" — if you
  lose the master password, the data can't be recovered. That's what makes
  it secure.

## What you need installed

1. **Python 3.9 or newer**
   Check with:
   ```
   python3 --version
   ```
   If you don't have Python, download it from https://www.python.org/downloads/
   (Windows/Mac installers include Tkinter automatically — see step 2 note).

2. **Tkinter** (the GUI toolkit) — used for the window and buttons.
   - **Windows / macOS (python.org installer):** already included, nothing to do.
   - **Linux (Debian/Ubuntu):** install it with:
     ```
     sudo apt-get install python3-tk
     ```
   - **Linux (Fedora):**
     ```
     sudo dnf install python3-tkinter
     ```

3. **One Python package: `cryptography`**
   Install it with:
   ```
   pip install -r requirements.txt
   ```
   (or `pip3 install cryptography` if you don't use the requirements file)

That's it — no database server, no internet connection, no other apps needed.

## How to run it

1. Download/copy the `password_manager` folder to your computer.
2. Open a terminal (Command Prompt, PowerShell, or Terminal app) and navigate
   into the folder:
   ```
   cd path/to/password_manager
   ```
3. Install the one dependency (only needed the first time):
   ```
   pip install -r requirements.txt
   ```
4. Run the app:
   ```
   python main.py
   ```
   (On some systems the command is `python3 main.py`)

A window will open:
- **First time:** you'll be asked to create a master password (type it twice to confirm).
- **Every time after:** you'll enter your master password to unlock your saved logins.

## Using the app

- **Add New** — save a new login (service name, username, password). You can
  click "Generate Strong Password" to auto-create one.
- **View / Copy** — double-click an entry (or select it and click "View / Copy")
  to reveal the password and copy it to your clipboard.
- **Delete** — remove a saved entry.
- **Change Master Password** — updates your master password and automatically
  re-encrypts every saved entry under the new key.
- **Lock Vault** — returns to the login screen without closing the app.

## Where your data lives

Everything is stored in a single file: `vault.db`, created in the same
folder as `main.py`. To back up your vault, copy that file somewhere safe.
To start completely fresh, close the app and delete `vault.db` (you'll be
prompted to create a new master password next launch — but any old data
will be gone unless you kept a backup).

## Project files

| File                    | Purpose                                             |
|-------------------------|------------------------------------------------------|
| `main.py`               | The GUI application (entry point — run this)        |
| `crypto_utils.py`       | Key derivation + encryption/decryption logic        |
| `db.py`                 | SQLite database access                              |
| `password_generator.py` | Strong random password generation                   |
| `vault.db`              | Your encrypted data (created on first run)          |
| `requirements.txt`      | The one pip dependency needed                       |
