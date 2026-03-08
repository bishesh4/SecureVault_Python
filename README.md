# SecureVault — Secure File Transfer System
**Module:** ST5062CEM Programming and Algorithm 2  
**Assignment:** Coursework 1 — Individual  
**College:** Softwarica College of IT & E-Commerce  
**Topic:** Secure File Transfer System

---

## How to Run

### 1. Install Python
Download from https://python.org (version 3.8+)

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Launch the app
```bash
python main.py
```

### 4. Run unit tests
```bash
python -m unittest test_securevault.py -v
```

---

## Project Structure

```
SecureVault_Python/
├── main.py              ← Entry point — run this
├── gui.py               ← Tkinter desktop GUI (SecureVaultApp class)
├── crypto_engine.py     ← AES-256-CBC engine (AESCipher class)
├── data_structures.py   ← Custom LinkedList (TransferHistory + FileNode)
├── test_securevault.py  ← Unit tests (30 test cases)
├── requirements.txt     ← Python dependencies
└── README.md
```

---

## CW Requirements Met

| Requirement | Implementation |
|---|---|
| OOP | `AESCipher`, `PasswordStrengthChecker`, `SecureVaultApp`, `TransferHistory`, `FileNode` classes |
| Data Structures | Custom `TransferHistory` (Singly Linked List) — NOT Python list |
| Algorithms | AES-256-CBC, PBKDF2-SHA256, HMAC-SHA256, custom password scorer |
| GUI | Tkinter form-based desktop GUI with 4 tabs |
| Unit Testing | 30 unit tests in `test_securevault.py` using `unittest` |

---

## Git & GitHub Setup

```bash
# Initialise repo
git init
git add .
git commit -m "Initial commit: SecureVault project structure"

# Create repo on GitHub, then:
git remote add origin https://github.com/YOUR_USERNAME/SecureVault.git
git push -u origin main

# Regular commits during development
git add .
git commit -m "Add AES encryption engine"
git push

git add .
git commit -m "Add Tkinter GUI"
git push

git add .
git commit -m "Add unit tests"
git push
```

---

## Security Design

| Component | Detail |
|---|---|
| Algorithm | AES-256-CBC |
| Key Derivation | PBKDF2-SHA256, 310,000 iterations |
| Integrity | HMAC-SHA256 (Encrypt-then-MAC) |
| Salt | 128-bit random per file |
| IV | 128-bit random per file |
| Vault format | `[salt(16)][iv(16)][hmac(32)][ciphertext]` |
