# Secure Data Lab

A Python desktop lab for teaching cryptography. Sign in with a password and an authenticator code, then run individual algorithms, build pipelines, or encrypt and verify files. Accounts can use Oracle Database or local SQLite.

## Setup on Windows

Requires Python 3.9 or newer. From PowerShell in the project directory:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

If Python is installed but outside your PATH, use the full path to its executable in the first command.

## Run the desktop app from IntelliJ IDEA

Open the project in IntelliJ IDEA and run this command from its PowerShell Terminal:

```powershell
.\.venv\Scripts\python.exe gui.py
```

Enter your Oracle username, password, and `host:port/service_name` in the connection window. Use the same values that work in SQL Developer. After connecting, choose **Create account** to display an authenticator QR, or **Sign in** to use an existing account. The authenticator prompt opens after the password passes verification.

For a local SQLite session, run `.\.venv\Scripts\python.exe gui.py --sqlite`.

## Use the lab

See the [two-page user manual](docs/Secure_Data_Lab_User_Manual.pdf) for algorithm controls, pipeline examples, key import and export, and hybrid file encryption.

On first launch with Oracle, the app creates `SECURE_LOGIN_USERS` in the configured schema. The Oracle user needs permission to connect, create a table, and allocate space. With SQLite, the app upgrades an existing local file. Accounts created before TOTP require authenticator setup before login.

## Register and log in

1. Choose **Create account**, enter a username and password, and scan the QR with an authenticator app. You can also enter the displayed setup key manually as a time-based key. Treat the QR and setup key as credentials.
2. Choose **Sign in**. After the password is verified, enter the current six-digit authenticator code. The code is valid for its current 30-second period. If your code is about to expire, wait for the next one.
3. A code accepted for login cannot be reused in the same period, including across concurrent login attempts. Wait for the authenticator to show the next code before logging in again.
4. Five failed OTP attempts, including reuse of an accepted code, lock OTP verification for five minutes. Password failures have their own counter and lock. A correct password only resets the password counter.

Passwords are salted and hashed with PBKDF2-HMAC-SHA256 (600,000 iterations). SQL uses named bind parameters. The authenticator keys are stored in the database so the app can verify codes. Keep that schema and its backups private.

## Run the tests

```powershell
.\.venv\Scripts\python.exe -m unittest -v
```

The suite covers SQLite login and lockout, cipher known-answer vectors, all lab hashes, RSA and DSS operations, pipeline composition, and file package round trips and integrity failures.

Built by Moagi Makhudu, BSc Information Technology student.
