
import re
import math
import secrets
import string
import sqlite3
import hashlib


# -------------------------------
# Database Setup
# -------------------------------

def initialize_database():
    conn = sqlite3.connect("password_history.db")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS password_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            password_hash TEXT UNIQUE
        )
    """)

    conn.commit()
    conn.close()


# -------------------------------
# Password Hashing
# -------------------------------

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


# -------------------------------
# Check Password Reuse
# -------------------------------

def check_password_reuse(password):
    conn = sqlite3.connect("password_history.db")
    cursor = conn.cursor()

    hashed = hash_password(password)

    cursor.execute(
        "SELECT * FROM password_history WHERE password_hash = ?",
        (hashed,)
    )

    result = cursor.fetchone()

    conn.close()

    return result is not None


# -------------------------------
# Save Password History
# -------------------------------

def save_password(password):
    conn = sqlite3.connect("password_history.db")
    cursor = conn.cursor()

    hashed = hash_password(password)

    try:
        cursor.execute(
            "INSERT INTO password_history (password_hash) VALUES (?)",
            (hashed,)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        print("Password already exists in history.")

    conn.close()


# -------------------------------
# Password Strength Analysis
# -------------------------------

def evaluate_password(password):

    score = 0
    feedback = []

    # Length check
    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        feedback.append("Use at least 12 characters.")

    # Uppercase check
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Add uppercase letters.")

    # Lowercase check
    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Add lowercase letters.")

    # Number check
    if re.search(r"\d", password):
        score += 1
    else:
        feedback.append("Include numbers.")

    # Special character check
    if re.search(r"[^a-zA-Z0-9]", password):
        score += 1
    else:
        feedback.append("Include special characters.")

    # Repeated character check
    if len(set(password)) < len(password) * 0.5:
        feedback.append("Avoid excessive repeated characters.")
    else:
        score += 1

    # Password reuse check
    if check_password_reuse(password):
        feedback.append("This password has been used before.")
        score = 0

    # Strength classification
    if score >= 7:
        strength = "Strong"
    elif score >= 5:
        strength = "Moderate"
    else:
        strength = "Weak"

    return strength, score, feedback


# -------------------------------
# Generate Strong Password
# -------------------------------

def generate_password(length=16):

    if length < 12:
        raise ValueError("Password length should be at least 12.")

    characters = (
        string.ascii_letters +
        string.digits +
        string.punctuation
    )

    while True:
        password = ''.join(
            secrets.choice(characters)
            for _ in range(length)
        )

        if (
            re.search(r"[A-Z]", password)
            and re.search(r"[a-z]", password)
            and re.search(r"\d", password)
            and re.search(r"[^a-zA-Z0-9]", password)
        ):
            return password


# -------------------------------
# Main Program
# -------------------------------

def main():

    initialize_database()

    print("=" * 45)
    print("       PASSWORD STRENGTH CHECKER")
    print("=" * 45)

    password = input("Enter your password: ")

    strength, score, feedback = evaluate_password(password)

    print("\nPassword Strength:", strength)
    print("Score:", score, "/ 7")

    if feedback:
        print("\nSuggestions:")
        for suggestion in feedback:
            print("-", suggestion)
    else:
        print("Your password meets all basic checks!")

    # Generate alternative
    if strength != "Strong":
        print("\nSuggested Strong Password:")
        print(generate_password())

    # Save password only after evaluation
    if not check_password_reuse(password):
        save_password(password)

    print("\nPassword evaluation completed.")


if __name__ == "__main__":
    main()
