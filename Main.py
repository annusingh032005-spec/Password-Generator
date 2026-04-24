"""
🔐 Python Password Generator
Generate strong, customizable passwords with strength analysis and history.
"""

import random
import string
import secrets
import re
import json
from datetime import datetime


# ─────────────────────────────────────────────
#  CHARACTER SETS
# ─────────────────────────────────────────────

LOWERCASE  = string.ascii_lowercase          # a-z
UPPERCASE  = string.ascii_uppercase          # A-Z
DIGITS     = string.digits                   # 0-9
SYMBOLS    = "!@#$%^&*()-_=+[]{}|;:,.<>?"   # special chars
AMBIGUOUS  = "0O1lI"                         # easily confused chars


# ─────────────────────────────────────────────
#  CORE GENERATOR
# ─────────────────────────────────────────────

def generate_password(
    length=16,
    use_upper=True,
    use_lower=True,
    use_digits=True,
    use_symbols=True,
    exclude_ambiguous=False,
    custom_exclude="",
):
    """Generate a cryptographically secure random password."""

    if length < 4:
        raise ValueError("Password length must be at least 4.")
    if not any([use_upper, use_lower, use_digits, use_symbols]):
        raise ValueError("At least one character type must be selected.")

    pool = ""
    required_chars = []

    if use_lower:
        chars = LOWERCASE
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in AMBIGUOUS)
        pool += chars
        required_chars.append(secrets.choice(chars))

    if use_upper:
        chars = UPPERCASE
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in AMBIGUOUS)
        pool += chars
        required_chars.append(secrets.choice(chars))

    if use_digits:
        chars = DIGITS
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in AMBIGUOUS)
        pool += chars
        required_chars.append(secrets.choice(chars))

    if use_symbols:
        pool += SYMBOLS
        required_chars.append(secrets.choice(SYMBOLS))

    if custom_exclude:
        pool = "".join(c for c in pool if c not in custom_exclude)

    if not pool:
        raise ValueError("Character pool is empty after exclusions.")

    remaining = length - len(required_chars)
    password_list = required_chars + [secrets.choice(pool) for _ in range(remaining)]
    random.SystemRandom().shuffle(password_list)
    return "".join(password_list)


# ─────────────────────────────────────────────
#  PASSPHRASE GENERATOR
# ─────────────────────────────────────────────

WORD_LIST = [
    "apple", "brave", "cloud", "dance", "eagle", "flame", "grace", "house",
    "ivory", "jewel", "kneel", "lemon", "maple", "noble", "ocean", "pearl",
    "queen", "river", "stone", "tiger", "ultra", "vivid", "water", "xenon",
    "yacht", "zebra", "amber", "blaze", "crisp", "delta", "frost", "gloom",
    "haven", "jolly", "karma", "lunar", "mango", "orbit", "piano", "quest",
    "rapid", "solar", "talon", "umbra", "valor", "witch", "storm", "truce",
    "pixel", "stark", "swift", "prism", "magic", "forge", "scout", "vapor"
]

def generate_passphrase(num_words=4, separator="-", capitalize=True, add_number=True):
    """Generate a memorable passphrase from random words."""
    words = [secrets.choice(WORD_LIST) for _ in range(num_words)]
    if capitalize:
        words = [w.capitalize() for w in words]
    phrase = separator.join(words)
    if add_number:
        phrase += separator + str(secrets.randbelow(9000) + 1000)
    return phrase


# ─────────────────────────────────────────────
#  STRENGTH ANALYZER
# ─────────────────────────────────────────────

def analyze_strength(password):
    """Analyze password strength and return a detailed report."""
    score = 0
    feedback = []
    checks = {}

    length = len(password)

    # Length scoring
    if length >= 20:
        score += 30
        checks["length"] = ("✅", f"Excellent length ({length} chars)")
    elif length >= 16:
        score += 25
        checks["length"] = ("✅", f"Good length ({length} chars)")
    elif length >= 12:
        score += 15
        checks["length"] = ("⚠️ ", f"Moderate length ({length} chars) — aim for 16+")
    elif length >= 8:
        score += 8
        checks["length"] = ("❌", f"Short ({length} chars) — use at least 12")
    else:
        score += 2
        checks["length"] = ("❌", f"Very short ({length} chars) — highly insecure")

    # Character variety
    has_lower  = bool(re.search(r'[a-z]', password))
    has_upper  = bool(re.search(r'[A-Z]', password))
    has_digit  = bool(re.search(r'\d', password))
    has_symbol = bool(re.search(r'[^a-zA-Z0-9]', password))

    checks["lowercase"] = ("✅", "Has lowercase letters")  if has_lower  else ("❌", "Missing lowercase letters")
    checks["uppercase"] = ("✅", "Has uppercase letters")  if has_upper  else ("❌", "Missing uppercase letters")
    checks["digits"]    = ("✅", "Has digits")             if has_digit  else ("❌", "Missing digits")
    checks["symbols"]   = ("✅", "Has special symbols")    if has_symbol else ("⚠️ ", "No special symbols — recommended")

    variety = sum([has_lower, has_upper, has_digit, has_symbol])
    score += variety * 15

    # Uniqueness
    unique_ratio = len(set(password)) / length
    if unique_ratio > 0.8:
        score += 10
        checks["uniqueness"] = ("✅", "High character uniqueness")
    elif unique_ratio > 0.6:
        score += 5
        checks["uniqueness"] = ("⚠️ ", "Some repeated characters")
    else:
        checks["uniqueness"] = ("❌", "Many repeated characters")
        feedback.append("Avoid repeating characters.")

    # Sequential patterns
    seq_count = sum(
        1 for i in range(len(password) - 2)
        if ord(password[i+1]) == ord(password[i]) + 1
        and ord(password[i+2]) == ord(password[i]) + 2
    )
    if seq_count > 2:
        score -= 10
        checks["sequential"] = ("❌", "Contains sequential patterns (abc, 123)")
        feedback.append("Avoid sequences like 'abc' or '123'.")
    else:
        checks["sequential"] = ("✅", "No obvious sequential patterns")

    score = max(0, min(100, score))

    # Grade
    if score >= 85:
        grade, label = "A+", "🔒 Very Strong"
    elif score >= 70:
        grade, label = "A",  "🟢 Strong"
    elif score >= 55:
        grade, label = "B",  "🟡 Moderate"
    elif score >= 35:
        grade, label = "C",  "🟠 Weak"
    else:
        grade, label = "D",  "🔴 Very Weak"

    # Crack time estimate
    charset_size = (
        (26 if has_lower else 0) + (26 if has_upper else 0) +
        (10 if has_digit else 0) + (32 if has_symbol else 0)
    )
    combos = charset_size ** length
    crack_time = format_crack_time(combos / 1_000_000_000)

    return {"score": score, "grade": grade, "label": label,
            "checks": checks, "feedback": feedback, "crack_time": crack_time}


def format_crack_time(seconds):
    if seconds < 1:           return "Instantly"
    elif seconds < 60:        return f"{seconds:.0f} seconds"
    elif seconds < 3600:      return f"{seconds/60:.0f} minutes"
    elif seconds < 86400:     return f"{seconds/3600:.1f} hours"
    elif seconds < 31536000:  return f"{seconds/86400:.0f} days"
    elif seconds < 3.154e9:   return f"{seconds/31536000:.0f} years"
    elif seconds < 3.154e12:  return f"{seconds/3.154e9:.0f} thousand years"
    elif seconds < 3.154e15:  return f"{seconds/3.154e12:.0f} million years"
    else:                     return "Billions of years ♾️"


# ─────────────────────────────────────────────
#  DISPLAY HELPERS
# ─────────────────────────────────────────────

def banner():
    print("=" * 58)
    print("  🔐  PYTHON PASSWORD GENERATOR  🔐")
    print("=" * 58)

def strength_bar(score, width=28):
    filled = int((score / 100) * width)
    fill_char = "█" if score >= 70 else ("▓" if score >= 40 else "░")
    bar = fill_char * filled + "─" * (width - filled)
    return f"[{bar}] {score}/100"

def print_strength_report(report):
    print("\n  📊 STRENGTH ANALYSIS")
    print("  " + "─" * 52)
    print(f"  Score : {strength_bar(report['score'])}")
    print(f"  Rating: {report['label']}  (Grade: {report['grade']})")
    print(f"  Crack : ⏱️  {report['crack_time']} to brute-force\n")
    print("  Checks:")
    for icon, msg in report["checks"].values():
        print(f"    {icon}  {msg}")
    if report["feedback"]:
        print("\n  💡 Tips:")
        for tip in report["feedback"]:
            print(f"    → {tip}")


# ─────────────────────────────────────────────
#  HISTORY
# ─────────────────────────────────────────────

HISTORY_FILE = "password_history.json"

def load_history():
    try:
        with open(HISTORY_FILE) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return []

def save_to_history(password, label, strength_label):
    history = load_history()
    history.append({
        "password": password,
        "label": label or "(no label)",
        "strength": strength_label,
        "created": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    })
    with open(HISTORY_FILE, "w") as f:
        json.dump(history[-50:], f, indent=2)

def show_history():
    history = load_history()
    if not history:
        print("\n  No history found.\n")
        return
    print("\n  📜 RECENT PASSWORDS (last 10)")
    print("  " + "─" * 52)
    for i, entry in enumerate(reversed(history[-10:]), 1):
        print(f"  {i:>2}. [{entry['created']}]  {entry['strength']}")
        print(f"      Label   : {entry['label']}")
        print(f"      Password: {entry['password']}")
        print()


# ─────────────────────────────────────────────
#  INPUT HELPERS
# ─────────────────────────────────────────────

def yes_no(prompt, default=True):
    tag = "Y/n" if default else "y/N"
    raw = input(f"  {prompt} ({tag}): ").strip().lower()
    return default if raw == "" else raw in ("y", "yes")

def get_int(prompt, min_val, max_val, default):
    while True:
        raw = input(f"  {prompt} [{default}]: ").strip()
        if raw == "":
            return default
        try:
            val = int(raw)
            if min_val <= val <= max_val:
                return val
            print(f"  ⚠️  Enter a number between {min_val} and {max_val}.")
        except ValueError:
            print("  ⚠️  Please enter a valid integer.")


# ─────────────────────────────────────────────
#  MENU ACTIONS
# ─────────────────────────────────────────────

def menu_generate_password():
    print("\n  ⚙️  CONFIGURE YOUR PASSWORD")
    print("  " + "─" * 40)

    length      = get_int("Length", 4, 128, 16)
    use_upper   = yes_no("Include uppercase (A-Z)?", True)
    use_lower   = yes_no("Include lowercase (a-z)?", True)
    use_digits  = yes_no("Include digits (0-9)?", True)
    use_symbols = yes_no("Include symbols (!@#...)?", True)
    excl_ambig  = yes_no("Exclude ambiguous chars (0,O,1,l,I)?", False)
    custom_excl = input("  Custom chars to exclude (blank = none): ").strip()
    count       = get_int("How many passwords?", 1, 20, 1)

    passwords = []
    for _ in range(count):
        try:
            pwd = generate_password(
                length=length, use_upper=use_upper, use_lower=use_lower,
                use_digits=use_digits, use_symbols=use_symbols,
                exclude_ambiguous=excl_ambig, custom_exclude=custom_excl,
            )
            passwords.append(pwd)
        except ValueError as e:
            print(f"  ❌ Error: {e}")
            return

    print("\n  " + "=" * 52)
    print("  🔑  GENERATED PASSWORDS")
    print("  " + "=" * 52)
    for i, pwd in enumerate(passwords, 1):
        print(f"  {i:>2}. {pwd}")
    print("  " + "=" * 52)

    report = analyze_strength(passwords[0])
    print_strength_report(report)

    if yes_no("\n  Save to history?", True):
        label = input("  Label (e.g. Gmail, Bank): ").strip()
        for pwd in passwords:
            save_to_history(pwd, label, report["label"])
        print(f"  ✅ Saved {len(passwords)} password(s).")


def menu_generate_passphrase():
    print("\n  📝  PASSPHRASE GENERATOR")
    print("  " + "─" * 40)

    num_words  = get_int("Number of words", 3, 10, 4)
    separator  = input("  Separator (default: -): ").strip() or "-"
    capitalize = yes_no("Capitalize each word?", True)
    add_number = yes_no("Append a random number?", True)

    passphrase = generate_passphrase(num_words, separator, capitalize, add_number)
    print(f"\n  🔑 Passphrase: {passphrase}")

    report = analyze_strength(passphrase)
    print_strength_report(report)

    if yes_no("\n  Save to history?", True):
        label = input("  Label: ").strip()
        save_to_history(passphrase, label, report["label"])
        print("  ✅ Saved.")


def menu_analyze():
    print("\n  🔍  ANALYZE A PASSWORD")
    print("  " + "─" * 40)
    pwd = input("  Enter password to analyze: ").strip()
    if not pwd:
        print("  ⚠️  No password entered.")
        return
    print_strength_report(analyze_strength(pwd))


# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

def main():
    banner()
    print("\n  Generate strong, secure passwords instantly.\n")

    while True:
        print("\n  MAIN MENU")
        print("  ─────────────────────────────")
        print("  1. Generate Password")
        print("  2. Generate Passphrase")
        print("  3. Analyze a Password")
        print("  4. View History")
        print("  5. Quit")

        choice = input("\n  Choose (1-5): ").strip()

        if   choice == "1": menu_generate_password()
        elif choice == "2": menu_generate_passphrase()
        elif choice == "3": menu_analyze()
        elif choice == "4": show_history()
        elif choice == "5":
            print("\n  🔐 Stay secure! Goodbye!\n")
            break
        else:
            print("  ⚠️  Please enter 1 through 5.")


if __name__ == "__main__":
    main()
