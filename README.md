# Secure Login System

A Python desktop and command-line app with password hashing, authenticator codes, independent login lockouts, and security logging. It supports both Oracle Database and local SQLite files.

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

Enter your Oracle username, password, and `host:port/service_name` in the connection window. Use the same values that work in SQL Developer. After connecting, choose **Create account** to display an authenticator QR, or **Sign in** to use an existing account. The authenticator prompt opens after the password passes verification. The desktop app and command-line app share the same accounts and lockout state when pointed at the same database.

For a local SQLite session, run `.\.venv\Scripts\python.exe gui.py --sqlite`.

## Run the command line with Oracle

Use the username and service name from your working Oracle connection. The username is the Oracle schema account, separate from the accounts registered in the application. On first launch, the application creates `SECURE_LOGIN_USERS` in that schema. The Oracle user needs permission to connect, create a table, and allocate space in the target tablespace.

```powershell
$env:ORACLE_USER = 'your_schema_user'
$env:ORACLE_DSN = 'localhost:1521/orclpdb'
$oracleCredential = Get-Credential -UserName $env:ORACLE_USER -Message 'Enter the Oracle schema password'
$env:ORACLE_PASSWORD = $oracleCredential.GetNetworkCredential().Password
try {
    .\.venv\Scripts\python.exe main.py --oracle
} finally {
    Remove-Item Env:ORACLE_PASSWORD
    Remove-Variable oracleCredential
}
```

Replace the example DSN with the actual `host:port/service_name` from Oracle SQL Developer. The connection uses [python-oracledb Thin mode](https://python-oracledb.readthedocs.io/en/stable/user_guide/connection_handling.html).

## Run locally with SQLite

```powershell
.\.venv\Scripts\python.exe main.py
```

An existing SQLite file is upgraded in place. Accounts created before TOTP have no authenticator key and are blocked at login. For a local demo, register a fresh account with a new username. Oracle builds its own table in the selected schema. SQLite accounts are not copied automatically.

## Register and log in

1. Choose **Register**, enter a username and password, and scan the terminal QR with an authenticator app. You can also enter the displayed setup key manually as a time-based key. Treat the QR and setup key as credentials.
2. Choose **Log in**. After the password is verified, enter the current six-digit authenticator code. The code is valid for its current 30-second period. If your code is about to expire, wait for the next one.
3. A code accepted for login cannot be reused in the same period, including across concurrent login attempts. Wait for the authenticator to show the next code before logging in again.
4. Five failed OTP attempts, including reuse of an accepted code, lock OTP verification for five minutes. Password failures have their own counter and lock. A correct password only resets the password counter.

Passwords are salted and hashed with PBKDF2-HMAC-SHA256 (600,000 iterations). SQL uses named bind parameters. The authenticator keys are stored in the database so the app can verify codes. Keep that schema and its backups private.

## Run the tests

```powershell
.\.venv\Scripts\python.exe -m unittest -v
```

The tests use temporary SQLite databases and cover valid and invalid codes, reuse, concurrent login, lockout, and upgrading an existing SQLite database.

Built by Moagi Makhudu, BSc Information Technology student.
