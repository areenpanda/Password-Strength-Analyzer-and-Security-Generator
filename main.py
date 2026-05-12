"""
Project: Password Strength Analyser & Secure Generator
=========================================================
"""
import re
import secrets
import string
import math

# Common weak passwords (abbreviated list)
COMMON_PASSWORDS = {
    "password", "123456", "qwerty", "abc123", "letmein",
    "admin", "welcome", "monkey", "dragon", "master",
    "sunshine", "princess", "football", "iloveyou", "pass"
}

# Password Strength Scorer (returns 0-100)
def score_password(password: str) -> dict:
    
    score = 0
    feedback = []

    # Length scoring: +4 per character, caps at 20
    len_pts = min(len(password), 20) * 4
    score += len_pts
    if len(password) < 8:
        score -= 100
        feedback.append("Your password has to have at least 8 characters.")
    elif len(password) < 11:
        score -= 20
        feedback.append("Consider using 11 or more characters.")

    # Different Characters
    con_upper = bool(re.search(r'[A-Z]', password))
    con_lower = bool(re.search(r'[a-z]', password))
    con_digit = bool(re.search(r'\d', password))
    con_symbol = bool(re.search(r'[^a-zA-Z0-9]', password))

    if con_upper:  score += 10
    else: feedback.append("Add uppercase letters")
    if con_lower:  score += 10
    else: feedback.append("Add lowercase letters")
    if con_digit:  score += 10
    else: feedback.append("Add numbers")
    if con_symbol: score += 15
    else: feedback.append("Add symbols (e.g. !@#$)")

    # No repitition (more than 2 characters in a row)
    if not re.search(r'(.)\1\1', password):
        score += 10
    else:
        feedback.append("Make sure there are no repeating characters (Ex.: '111 or aaa')")

    # Common password check
    if password.lower() in COMMON_PASSWORDS:
        score -= 35
        feedback.append("This is a very common password, we recommed you change it.")
    else:
        score += 20

    # Only letters or numbers
    if re.fullmatch(r'[a-zA-Z]+', password):
        score -= 20
        feedback.append("It seems your password is only letters, mix in numbers and digits.")
    elif re.fullmatch(r'\d+', password):
        score -= 15
        feedback.append("It seems your password is only numbers, mix in letters and symbols")
    
    score = max(0, min(score, 100))
    return {"score": score, "feedback": feedback}

def estimate_crack_time(password: str) -> str:
    charset_size = 0
    if re.search(r'[a-z]', password): charset_size += 26
    if re.search(r'[A-Z]', password): charset_size += 26
    if re.search(r'\d', password): charset_size += 10
    if re.search(r'[^a-zA-Z0-9]', password): charset_size += 32

    if charset_size == 0:
        return "instant"

    seconds = (charset_size ** len(password)) / 1e9

    if seconds < 1: return "less than a second"
    elif seconds < 60: return f"{seconds:.1f} seconds"
    elif seconds < 3600: return f"{seconds/60:.1f} minutes"
    elif seconds < 86400: return f"{seconds/3600:.1f} hours"
    elif seconds < 31536000:return f"{seconds/86400:.1f} days"
    elif seconds < 3.154e10:return f"{seconds/31536000:.1f} years"
    else:
        exp = int(math.log10(seconds / 31536000))
        return f"10^{exp} + years (practically uncrackable)"

def generate_password(length=16, use_symbols=True) -> str:
    alphabet = string.ascii_letters + string.digits
    if use_symbols:
        alphabet += string.punctuation

    # Guarantee at least one of each type
    guaranteed = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
    ]
    if use_symbols:
        guaranteed.append(secrets.choice(string.punctuation))

    remaining = [secrets.choice(alphabet) for _ in range(length - len(guaranteed))]
    pwd_list = guaranteed + remaining

    secrets.SystemRandom().shuffle(pwd_list)
    return "".join(pwd_list)


# ── Main Demo ─────────────────────────────────────────────────────────────────
test_passwords = ["password", "Hello1!", "Tr0ub4dor&3", "correct-horse-battery"]
print("Password Strength Analysis: \n")
for pwd in test_passwords:
    result = score_password(pwd)
    crack  = estimate_crack_time(pwd)
    rating = (
        "🔴 Very Weak" if result["score"] < 20 else
        "🟠 Weak"      if result["score"] < 40 else
        "🟡 Fair"      if result["score"] < 60 else
        "🟢 Strong"    if result["score"] < 80 else
        "💪 Very Strong"
    )
    print(f"Password: {pwd}")
    print(f"Score: {result['score']}/100  {rating}")
    if crack: print(f"Crack time: {crack}")
    if result["feedback"]:
        for tip in result["feedback"]: print(f" ❌ {tip}")
    print()

print("Generated Passwords: ")
for _ in range(5): print(generate_password(16))