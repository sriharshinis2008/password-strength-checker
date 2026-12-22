
import getpass
import math
import string

COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456", "12345678", "123456789",
    "qwerty", "qwerty123", "abc123", "letmein", "admin", "welcome", "iloveyou",
    "monkey", "dragon", "football", "login", "master", "hello", "india123",
    "admin123", "root", "passw0rd", "p@ssw0rd", "111111", "000000",
}

SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
]


def has_sequence(password, length=4):
    """Return True if the password has a run like 'abcd', '1234' or 'qwer'."""
    pw = password.lower()
    for seq in SEQUENCES:
        for text in (seq, seq[::-1]):
            for i in range(len(text) - length + 1):
                if text[i:i + length] in pw:
                    return True
    return False


def has_repeats(password, count=3):
    """Return True if the same character appears `count` times in a row."""
    run = 1
    for i in range(1, len(password)):
        run = run + 1 if password[i] == password[i - 1] else 1
        if run >= count:
            return True
    return False


def estimate_entropy(password):
    """Rough entropy in bits = length * log2(size of character pool)."""
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)
    if any(c == " " for c in password):
        pool += 1
    if pool == 0:
        return 0.0
    return len(password) * math.log2(pool)


def check_password(password):
    """
    Analyse a password.
    Returns (score, label, feedback_list) where score is 0-100.
    """
    feedback = []

    if not password:
        return 0, "Empty", ["Password cannot be empty."]

    score = 0

    # Length (up to 40 points)
    length = len(password)
    if length >= 16:
        score += 40
    elif length >= 12:
        score += 32
    elif length >= 8:
        score += 20
    else:
        score += 5
        feedback.append("Use at least 8 characters (12 or more is better).")
    if 8 <= length < 12:
        feedback.append("Try 12 or more characters for better security.")

    # Character variety (up to 40 points, 10 each)
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in string.punctuation for c in password)

    for present, points, msg in (
        (has_lower, 10, "Add lowercase letters."),
        (has_upper, 10, "Add uppercase letters."),
        (has_digit, 10, "Add numbers."),
        (has_symbol, 10, "Add symbols such as ! @ # $ %."),
    ):
        if present:
            score += points
        else:
            feedback.append(msg)

    # Entropy bonus (up to 20 points)
    entropy = estimate_entropy(password)
    score += min(20, int(entropy / 4))

    # Penalties
    if password.lower() in COMMON_PASSWORDS:
        score = min(score, 10)
        feedback.append("This is a very common password. Avoid it.")
    if has_repeats(password):
        score -= 10
        feedback.append("Avoid repeating the same character 3 or more times.")
    if has_sequence(password):
        score -= 10
        feedback.append("Avoid sequences like 'abcd', '1234' or 'qwer'.")
    if password.isalpha() or password.isdigit():
        score -= 10
        feedback.append("Do not use only letters or only numbers.")

    score = max(0, min(100, score))

    if score < 30:
        label = "Very Weak"
    elif score < 50:
        label = "Weak"
    elif score < 70:
        label = "Moderate"
    elif score < 85:
        label = "Strong"
    else:
        label = "Very Strong"

    if not feedback:
        feedback.append("Great password. No improvements needed.")

    return score, label, feedback


def read_password():
    """Read a password with hidden input where possible."""
    try:
        return getpass.getpass("Enter a password (hidden): ")
    except (EOFError, KeyboardInterrupt):
        raise
    except Exception:
        # Some editors/consoles do not support hidden input.
        return input("Enter a password: ")


def main():
    print("=" * 40)
    print("     PASSWORD STRENGTH CHECKER")
    print("=" * 40)
    print("Type 'q' at any prompt to quit.\n")

    while True:
        try:
            password = read_password()
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye!")
            break

        if password.lower() == "q":
            print("Goodbye!")
            break

        score, label, feedback = check_password(password)
        bar = "#" * (score // 5) + "-" * (20 - score // 5)

        print(f"\nStrength : {label}")
        print(f"Score    : {score}/100  [{bar}]")
        print(f"Entropy  : about {estimate_entropy(password):.0f} bits")
        print("Suggestions:")
        for tip in feedback:
            print(f"  - {tip}")
        print()


if __name__ == "__main__":
    main()
