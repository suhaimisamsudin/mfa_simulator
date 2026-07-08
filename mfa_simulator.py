
#!/usr/bin/env python3
"""
Multi-Factor Authentication CLI Simulator
Author: Suhaimi Bin Samsudin
Date : 2020-06-02
Description: A command-line program where a user registers with a username and password (which you must hash using bcrypt or Argon2—never store in plaintext). Upon logging in, the script generates a Time-Based One-Time Password (TOTP) using standard cryptographic libraries, simulating apps like Google Authenticator.
"""

import sys
import time
import bcrypt
import pyotp

# Simulated secure database (In-memory for simplicity)
USER_DB = {}


def register_user():
    """Handles secure user registration with password hashing and MFA provisioning."""
    print("\n--- User Registration ---")
    username = input("Enter a new username: ").strip()

    if username in USER_DB:
        print("[!] Error: Username already exists.")
        return

    password = input("Enter a secure password: ").encode("utf-8")

    # Hash the password using bcrypt (automatically handles salting)
    print("[*] Salting and hashing password securely...")
    hashed_password = bcrypt.hashpw(password, bcrypt.gensalt())

    # Generate a unique, random 32-character base32 secret for MFA
    mfa_secret = pyotp.random_base32()

    # Save to our simulated database
    USER_DB[username] = {"password": hashed_password, "mfa_secret": mfa_secret}

    print("[+] Registration successful!")
    print(f"[!] YOUR MFA SECRET KEY: {mfa_secret}")
    print("    (In a real app, you would scan this via a QR Code into Google Authenticator)")


def login_user():
    """Handles two-factor authentication verification."""
    print("\n--- User Login ---")
    username = input("Username: ").strip()
    password = input("Password: ").encode("utf-8")

    # Step 1: Primary Authentication (Password Check)
    if username not in USER_DB:
        print("[!] Access Denied: Invalid credentials.")
        return

    stored_hash = USER_DB[username]["password"]

    if not bcrypt.checkpw(password, stored_hash):
        print("[!] Access Denied: Invalid credentials.")
        return

    print("[+] Step 1 Verification Passed: Password correct.")

    # Step 2: Secondary Authentication (MFA OTP Check)
    print("[*] Initiating Multi-Factor Authentication Challenge...")
    mfa_secret = USER_DB[username]["mfa_secret"]
    totp = pyotp.TOTP(mfa_secret)

    # UI Helper: Show the current valid token so the user can easily test it
    print(f"    (Demo Helper - Current valid OTP token is: {totp.now()})")

    user_otp = input("Enter your 6-digit MFA Code: ").strip()

    # totp.verify checks the token against the current system time window
    if totp.verify(user_otp):
        print("\n==========================================")
        print(f" SUCCESS: Welcome back, {username}! Access Granted.")
        print("==========================================\n")
    else:
        print("[!] Access Denied: Invalid or expired MFA token.")


def main():
    while True:
        print("\n=== Secure Identity & Access Management Simulator ===")
        print("1. Register Account")
        print("2. Login (with MFA)")
        print("3. Exit")
        choice = input("Select an option: ").strip()

        if choice == "1":
            register_user()
        elif choice == "2":
            login_user()
        elif choice == "3":
            print("[*] Shutting down simulator. Goodbye!")
            sys.exit(0)
        else:
            print("[!] Invalid selection. Choose 1, 2, or 3.")


if __name__ == "__main__":
    main()
