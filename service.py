
import hmac
import time

import pyotp

from auth import hash_password, verify_password
from database import DB_FILE, add_user, user_transaction
from security_log import clean, logger
from validation import validate_password, validate_username

MAX_ATTEMPTS = 5
LOCK_SECONDS = 300
OTP_MAX_ATTEMPTS = 5
OTP_LOCK_SECONDS = 300
TOTP_ISSUER = "Secure Login System"

DUMMY_HASH = hash_password("dummy-password-for-timing")


def register_user(username, password, db_file=DB_FILE, *, enroll=None):
    username = username.strip()
    problems = validate_username(username)
    if problems:
        logger.info("REGISTER_REJECTED invalid username=%r", clean(username))
        return False, "Username must be " + "; ".join(problems) + "."

    problems = validate_password(password, username)
    if problems:
        logger.info("REGISTER_REJECTED weak password username=%s", username)
        return False, "Password needs: " + ", ".join(problems) + "."

    secret = pyotp.random_base32()
    if not add_user(username, hash_password(password), secret, db_file):
        logger.info("REGISTER_REJECTED username taken username=%s", username)
        return False, "That username is already taken."

    if enroll is not None:
        uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=TOTP_ISSUER)
        enroll(uri, secret)
    logger.info("REGISTER_OK username=%s", username)
    return True, "Account created."


def login_user(username, password, db_file=DB_FILE, now=None, *, otp_prompt=None):
    """Check the password before asking for a TOTP code."""
    username = username.strip()
    with user_transaction(username, db_file) as (user, save):
        if user is None:
            verify_password(password, DUMMY_HASH)
            logger.warning("LOGIN_FAILED unknown username=%r", clean(username))
            return False, "Invalid username or password."

        password_time = time.time() if now is None else now
        if user["locked_until"] > password_time:
            return False, "Account locked. Try again when the password lock expires."

        if not verify_password(password, user["password_hash"]):
            attempts = user["failed_attempts"] + 1
            if attempts >= MAX_ATTEMPTS:
                save(failed_attempts=0, locked_until=password_time + LOCK_SECONDS)
                logger.warning("ACCOUNT_LOCKED username=%s", username)
                return False, "Too many failed attempts. Account locked for 5 minutes."
            save(failed_attempts=attempts)
            logger.warning("LOGIN_FAILED wrong password username=%s attempt=%d", username, attempts)
            return False, "Invalid username or password."

        if user["failed_attempts"] or user["locked_until"]:
            save(failed_attempts=0, locked_until=0)
        if not user["totp_secret"]:
            return False, "Authenticator setup required for this account."
        if user["otp_locked_until"] > password_time:
            return False, "OTP locked. Try again when the OTP lock expires."

    # Do not keep a database lock while the user reads their authenticator.
    if otp_prompt is None:
        return False, "Authenticator code required."
    code = otp_prompt().strip()
    with user_transaction(username, db_file) as (current, save):
        otp_time = time.time() if now is None else now
        if current is None or any(
            current[field] != user[field] for field in ("id", "password_hash", "totp_secret")
        ):
            return False, "Account changed. Start login again."
        if current["locked_until"] > otp_time:
            return False, "Account locked. Try again when the password lock expires."
        if current["otp_locked_until"] > otp_time:
            return False, "OTP locked. Try again when the OTP lock expires."

        totp = pyotp.TOTP(current["totp_secret"])
        step = int(otp_time // totp.interval)
        valid = code.isascii() and hmac.compare_digest(code, totp.generate_otp(step))
        if valid and step > current["last_totp_step"]:
            save(last_totp_step=step, otp_failed_attempts=0, otp_locked_until=0)
        else:
            attempts = current["otp_failed_attempts"] + 1
            if attempts >= OTP_MAX_ATTEMPTS:
                save(otp_failed_attempts=0, otp_locked_until=otp_time + OTP_LOCK_SECONDS)
                logger.warning("OTP_LOCKED username=%s", username)
                return False, "Too many failed OTP attempts. OTP locked for 5 minutes."

            save(otp_failed_attempts=attempts)
            logger.warning("OTP_REJECTED username=%s attempt=%d", username, attempts)
            return False, "Invalid or already used authenticator code."

    logger.info("LOGIN_OK username=%s", username)
    return True, "Login successful."
