import hashlib
import secrets
import string
import math

# 1. Simulated Secure Database Storage
# Real databases NEVER store plaintext passwords. They store cryptographic hashes.
# This dictionary simulates a database holding a user's previous hashed passwords.
MOCK_DATABASE_HASHES = {
    # The string "Password123!" hashed with SHA-256
    "old_password_1": "6cfa1e0b5030f2c0cf6d52f6f5cf9e735520a27329977800e4b7b3dd61081395",
    # The string "SoniyaSecure2026!" hashed with SHA-256
    "old_password_2": "fb58cde813d11b333cf49df29c670a4a81b37651817dd3f1246114eb3176664c"
}

# 2. Local Threat Intelligence / Blocklist
# Simple local dictionary list to catch incredibly common, weak passwords
COMMON_PASSWORDS_BLOCKLIST = ["password", "12345678", "qwerty", "admin123", "letmein123"]

def calculate_entropy(password):
    """
    Calculates thermodynamic password entropy in bits.
    Formula: Entropy = Length * log2(Pool Size)
    """
    pool_size = 0
    if any(c in string.ascii_lowercase for c in password): pool_size += 26
    if any(c in string.ascii_uppercase for c in password): pool_size += 26
    if any(c in string.digits for c in password): pool_size += 10
    if any(c in string.punctuation for c in password): pool_size += 32

    if pool_size == 0 or len(password) == 0:
        return 0
    
    entropy = len(password) * math.log2(pool_size)
    return round(entropy, 2)

def generate_strong_alternative():
    """
    Generates a cryptographically secure random password alternative.
    Uses the 'secrets' module instead of 'random' because 'secrets' uses 
    hardware-seeded entropy sources safe for security engineering.
    """
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    # Enforce a secure default length of 16 characters
    return "".join(secrets.choice(alphabet) for _ in range(16))

def analyze_password(password):
    print("\n" + "="*40)
    print("      CYBERSECURITY ASSESSMENT REPORT     ")
    print("="*40)
    
    # --- Feature 1: Database Reuse Check (Cryptographic Hash Verification) ---
    # Convert input to SHA-256 hash to safely compare against our "database"
    input_hash = hashlib.sha256(password.encode()).hexdigest()
    if input_hash in MOCK_DATABASE_HASHES.values():
        print("[CRITICAL] REUSE DETECTED: This password matches a previously used password in our system database!")
        print("RESULT: REJECTED BY DATABASE POLICY")
        return

    # --- Feature 2: Uniqueness / Common Word Check ---
    if password.lower() in COMMON_PASSWORDS_BLOCKLIST:
        print("[CRITICAL] KNOWN WEAKNESS: This password exists in common global dictionaries.")
        print("RESULT: REJECTED BY THREAT INTEL BLOCKLIST")
        return

    # --- Feature 3: Length & Complexity Analysis (Entropy) ---
    length = len(password)
    entropy = calculate_entropy(password)
    
    print(f"[*] Password Length: {length} characters")
    print(f"[*] Calculated Entropy: {entropy} bits")
    
    # Establish metrics evaluation based on standard security rules
    if length < 12:
        rating = "WEAK (Length must be greater than or equal to 12 characters)"
    elif entropy < 60:
        rating = "FAIR (Increase character variety to push entropy past 60 bits)"
    elif entropy < 80:
        rating = "STRONG"
    else:
        rating = "EXCELLENT / MILITARY-GRADE"
        
    print(f"[*] Structural Rating: {rating}")
    print("-" * 40)
    
    # --- Feature 4: Suggest Strong Alternative ---
    print("[+] Secure Alternative Recommendation:")
    print(f"    Suggested: {generate_strong_alternative()}")
    print("="*40 + "\n")

# --- Interactive Test Interface ---
if __name__ == "__main__":
    print("Password Security Analyzer Script Loaded Successfully.")
    print("Try typing 'Password123!' to test the database reuse check.")
    user_input = input("Enter a test password to evaluate: ").strip()
    analyze_password(user_input)