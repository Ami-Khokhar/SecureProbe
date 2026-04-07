"""User authentication module - intentionally vulnerable for scanner testing."""

import sqlite3
import hashlib


# CWE-798: Hardcoded credentials
DB_PASSWORD = "super_secret_admin_password_123"
ADMIN_API_KEY = "sk-admin-00112233445566778899aabbccddeeff"


def authenticate_user(username, password):
    """CWE-89: SQL Injection - user input concatenated directly into query."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
    cursor.execute(query)

    result = cursor.fetchone()
    conn.close()
    return result


def hash_password(password):
    """CWE-327: Weak cryptographic algorithm - MD5 is broken."""
    return hashlib.md5(password.encode()).hexdigest()


def verify_token(token):
    """CWE-798: Hardcoded secret used for token verification."""
    secret_key = "my_jwt_secret_key_do_not_share"
    return token == hashlib.sha256(secret_key.encode()).hexdigest()
