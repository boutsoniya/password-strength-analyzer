# Cryptographic Password Strength & Entropy Analyzer

A lightweight, zero-dependency Python command-line utility engineered to evaluate password strength using information theory, dictionary-attack mitigation, and simulated zero-knowledge database validation.

This tool moves away from arbitrary, naive checklist validation patterns (e.g., "must contain one special character") and focuses on quantifying computational resistance against automated brute-force systems like Hashcat or John the Ripper.

---

## 🛠️ Key Architectural Features

### 1. Information Theory Entropy Quantification
Instead of estimating complexity, the script measures deterministic thermodynamic entropy in bits using Shannon's underlying logic:

$$Entropy = L \times \log_2(R)$$

Where $L$ represents the string length and $R$ is the size of the active pool of characters (radix) dynamically derived from the character sets present in the input:
*   Lowercase alphabet ($+26$)
*   Uppercase alphabet ($+26$)
*   Numeric digits ($+10$)
*   Special symbols/punctuation ($+32$)

### 2. Zero-Knowledge Reuse Prevention Simulation
Simulates production-level database hygiene guidelines for historical tracking. The system never stores or evaluates passwords in plaintext. Instead, incoming credentials are down-sampled into static cryptographic digests via `SHA-256`:

$$\text{Plaintext Pass} \xrightarrow{\text{SHA-256}} 64\text{-character Hexadecimal Digest}$$

These digests are verified against a one-way hashed schema to detect reuse violations, simulating standard data-at-rest protection requirements.

### 3. Pre-Computed Threat Intelligence Filtering
Implements an optimized blocklist screening check to evaluate passwords against known weak dictionaries. This catches vulnerabilities early in the processing flow before expensive calculations or backend storage interactions happen.

### 4. CSPRNG-Backed Alternate Generation
When an alternative string configuration is requested, the system utilizes Python's native `secrets` module instead of the standard `random` module. This enforces a Cryptographically Secure Pseudo-Random Number Generator (CSPRNG) seeded via operating system-level hardware entropy sources, neutralizing seed-prediction attacks.

---

## 📋 Security Design Blueprint