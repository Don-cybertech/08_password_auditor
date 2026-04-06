<h1 align="center">
  🔐 Password Auditor — Full Audit Suite
</h1>

<p align="center">
  <b>Analyse password strength, detect breaches, and generate secure passwords.</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge&logo=python&logoColor=white"/>
  <img src="https://img.shields.io/badge/HIBP-k--Anonymity-red?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/Entropy-Scoring-purple?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/Portfolio-Project%20%2308-orange?style=for-the-badge"/>
</p>

---

## 📸 Screenshots

### 1. Auditing a password
![Audit](screenshots/01_audit.png)

### 2. Generating strong passwords
![Generate](screenshots/02_generate.png)

### 3. Bulk audit from file
![Bulk](screenshots/03_bulk.png)

---

## 🧠 What It Does

| Feature | Description |
|---|---|
| **Strength Analysis** | Scores 0–100 across length, charset, entropy, and patterns |
| **Breach Detection** | Checks HaveIBeenPwned using k-anonymity (password never leaves your PC) |
| **Password Generator** | Cryptographically secure random passwords and passphrases |
| **Bulk Audit** | Audit an entire file of passwords at once with summary stats |

---

## 🏗️ Architecture

```
08_password_auditor/
├── password_auditor.py    ← CLI entry point (Rich interface)
├── strength_checker.py    ← Scoring engine (entropy, patterns, charset)
├── breach_checker.py      ← HaveIBeenPwned k-anonymity API
├── password_generator.py  ← Cryptographically secure generator
└── requirements.txt
```

### Scoring Breakdown

| Category | Max Points | What it checks |
|---|---|---|
| Length | 25 | Minimum 16+ for full score |
| Character sets | 25 | Lowercase, uppercase, digits, symbols |
| Entropy | 20 | Bits of randomness |
| Patterns | −40 | Common sequences, keyboard walks, dates, years |
| Bonus | +10 | Passphrase structure, character uniqueness |

### Grades

| Grade | Score |
|---|---|
| 🟢 EXCELLENT | 80–100 |
| 🟩 STRONG | 60–79 |
| 🟡 FAIR | 40–59 |
| 🟠 WEAK | 20–39 |
| 🔴 CRITICAL | 0–19 |

---

## ⚙️ Setup

```cmd
cd 08_password_auditor
pip install -r requirements.txt
```

---

## 🚀 Usage

### Audit a password (secure prompt)
```cmd
python password_auditor.py audit
```

### Audit a password inline
```cmd
python password_auditor.py audit -p "MyPassword123!"
```

### Audit without breach check (offline)
```cmd
python password_auditor.py audit --no-breach
```

### Generate 5 random passwords
```cmd
python password_auditor.py generate
```

### Generate a passphrase
```cmd
python password_auditor.py generate --passphrase --words 5
```

### Generate a PIN
```cmd
python password_auditor.py generate --pin
```

### Bulk audit a file
```cmd
python password_auditor.py bulk -f passwords.txt
```

---

## 🔐 Security Design

| Feature | Implementation |
|---|---|
| **k-Anonymity** | Only the first 5 chars of the SHA-1 hash are sent to HIBP |
| **Password never transmitted** | Full password stays on your machine |
| **Cryptographic generation** | Uses Python `secrets` module (not `random`) |
| **Pattern detection** | Catches sequences, keyboard walks, dates, years, common words |

---

## 🛠️ Skills Demonstrated

- **SHA-1 hashing** and k-anonymity implementation
- **Entropy calculation** (Shannon entropy in bits)
- **REST API** consumption (HaveIBeenPwned)
- **Regex pattern matching** for password analysis
- **Cryptographically secure** random generation (`secrets` module)
- **Rich** terminal UI with colour-coded output
- **Argparse** multi-command CLI design

---

## 👨‍💻 Author

## Egwu Donatus Achema

cybersecurity Analyst | Python Developer

GitHub: @Don-cybertech

LinkedIn: (https://www.linkedin.com/in/egwu-donatus-achema-8a9251378/)

Gmail: (donatusachema@gmail.com)

Part of: Cybersecurity Portfolio
**Don Achema** — [@Don-cybertech](https://github.com/Don-cybertech)  
Cybersecurity Student | Python Security Tools Portfolio
