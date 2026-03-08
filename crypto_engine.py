"""
crypto_engine.py - AES-256 Encryption/Decryption Engine
SecureVault: Secure File Transfer System
Module: ST5062CEM Programming and Algorithm 2

Uses OOP to encapsulate all cryptographic logic.
Implements AES-256-CBC with PBKDF2 key derivation.

Classes:
    PasswordStrengthChecker  - Custom password strength scorer
    AESCipher                - AES-256-CBC encrypt/decrypt engine
"""

import os
import hashlib
import hmac
import struct
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend


# ── Constants ──────────────────────────────────────────────
SALT_SIZE    = 16       # 128-bit random salt
IV_SIZE      = 16       # 128-bit AES block size (CBC)
KEY_SIZE     = 32       # 256-bit key
PBKDF2_ITER  = 310_000  # OWASP 2023 recommended iterations
HMAC_SIZE    = 32       # 256-bit HMAC-SHA256


class PasswordStrengthChecker:
    """
    Custom password strength scorer.

    Evaluates passphrase strength based on:
    - Length scoring (graduated scale)
    - Character variety (uppercase, lowercase, digits, symbols)
    - Entropy estimation (unique character ratio)

    Does NOT use any external password library.
    Implements own scoring algorithm from scratch.
    """

    # Strength level definitions: (min_score, label, hex_color)
    LEVELS = [
        (0,  "Very Weak",   "#ef4444"),
        (25, "Weak",        "#f97316"),
        (45, "Fair",        "#f59e0b"),
        (65, "Strong",      "#84cc16"),
        (80, "Very Strong", "#10b981"),
    ]

    @staticmethod
    def score(password: str) -> dict:
        """
        Scores a password on a scale of 0-100.

        Algorithm:
            1. Length score:   up to 50 points
            2. Variety score:  up to 45 points
            3. Entropy score:  up to 15 points

        Args:
            password (str): The passphrase to evaluate
        Returns:
            dict: { 'score': int, 'level': str, 'color': str }
        """
        if not password:
            return {"score": 0, "level": "No passphrase", "color": "#6b7280"}

        score = 0

        # ── Step 1: Length scoring ──
        length = len(password)
        if length >= 8:  score += 15
        if length >= 12: score += 15
        if length >= 16: score += 10
        if length >= 24: score += 10

        # ── Step 2: Character variety (manual charCode checks) ──
        has_lower  = False
        has_upper  = False
        has_digit  = False
        has_symbol = False

        for ch in password:
            code = ord(ch)
            if   97  <= code <= 122: has_lower  = True
            elif 65  <= code <= 90:  has_upper  = True
            elif 48  <= code <= 57:  has_digit  = True
            else:                    has_symbol = True

        if has_lower:  score += 10
        if has_upper:  score += 10
        if has_digit:  score += 10
        if has_symbol: score += 15

        # ── Step 3: Entropy ratio (unique chars / total) ──
        unique_chars = len(set(password))
        entropy      = (unique_chars / length) * 15
        score       += round(entropy)

        # Cap at 100
        score = min(score, 100)

        # ── Map score to level ──
        level_info = PasswordStrengthChecker.LEVELS[0]
        for min_score, label, color in PasswordStrengthChecker.LEVELS:
            if score >= min_score:
                level_info = (min_score, label, color)

        return {
            "score": score,
            "level": level_info[1],
            "color": level_info[2]
        }


class AESCipher:
    """
    AES-256-CBC Encryption and Decryption Engine.

    Encapsulates all cryptographic operations:
    - Key derivation via PBKDF2-SHA256
    - Encryption with AES-256-CBC + PKCS7 padding
    - Integrity verification via HMAC-SHA256
    - Secure random IV and salt generation

    File format (.vault):
    ┌──────────┬──────┬──────────┬────────────────────┐
    │ salt(16) │iv(16)│ hmac(32) │  ciphertext (var)  │
    └──────────┴──────┴──────────┴────────────────────┘
    """

    def __init__(self):
        self.backend = default_backend()

    def _derive_keys(self, passphrase: str, salt: bytes) -> tuple:
        """
        Derives two 256-bit keys from the passphrase using PBKDF2-SHA256.
        One key for AES encryption, one for HMAC integrity check.

        Args:
            passphrase (str): User-supplied passphrase
            salt       (bytes): 16-byte random salt
        Returns:
            tuple: (aes_key: bytes, hmac_key: bytes)
        """
        # Derive 64 bytes total: first 32 for AES, last 32 for HMAC
        key_material = hashlib.pbkdf2_hmac(
            hash_name   = "sha256",
            password    = passphrase.encode("utf-8"),
            salt        = salt,
            iterations  = PBKDF2_ITER,
            dklen       = KEY_SIZE * 2   # 64 bytes
        )
        aes_key  = key_material[:KEY_SIZE]   # bytes 0-31
        hmac_key = key_material[KEY_SIZE:]   # bytes 32-63
        return aes_key, hmac_key

    def _compute_hmac(self, key: bytes, data: bytes) -> bytes:
        """
        Computes HMAC-SHA256 over data for integrity verification.

        Args:
            key  (bytes): HMAC key (32 bytes)
            data (bytes): Data to authenticate
        Returns:
            bytes: 32-byte HMAC digest
        """
        return hmac.new(key, data, hashlib.sha256).digest()

    def encrypt(self, plaintext: bytes, passphrase: str) -> bytes:
        """
        Encrypts plaintext bytes using AES-256-CBC.

        Steps:
            1. Generate random salt (16 bytes) and IV (16 bytes)
            2. Derive AES key + HMAC key via PBKDF2-SHA256
            3. Apply PKCS7 padding to plaintext
            4. Encrypt with AES-256-CBC
            5. Compute HMAC-SHA256 over ciphertext for integrity
            6. Assemble: salt + iv + hmac + ciphertext

        Args:
            plaintext  (bytes): Raw file data
            passphrase (str):   User passphrase
        Returns:
            bytes: Complete .vault file content
        Raises:
            ValueError: If passphrase is empty
        """
        if not passphrase:
            raise ValueError("Passphrase cannot be empty")

        # Step 1: Generate random parameters
        salt = os.urandom(SALT_SIZE)
        iv   = os.urandom(IV_SIZE)

        # Step 2: Derive keys
        aes_key, hmac_key = self._derive_keys(passphrase, salt)

        # Step 3: Apply PKCS7 padding (AES requires 16-byte block alignment)
        padder        = padding.PKCS7(128).padder()
        padded_data   = padder.update(plaintext) + padder.finalize()

        # Step 4: Encrypt with AES-256-CBC
        cipher      = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=self.backend)
        encryptor   = cipher.encryptor()
        ciphertext  = encryptor.update(padded_data) + encryptor.finalize()

        # Step 5: Compute HMAC over ciphertext (Encrypt-then-MAC)
        mac = self._compute_hmac(hmac_key, iv + ciphertext)

        # Step 6: Assemble output: [salt][iv][hmac][ciphertext]
        return salt + iv + mac + ciphertext

    def decrypt(self, vault_data: bytes, passphrase: str) -> bytes:
        """
        Decrypts a .vault file back to original plaintext.

        Steps:
            1. Parse salt, iv, hmac, ciphertext from vault data
            2. Re-derive keys using same salt + passphrase
            3. Verify HMAC integrity (reject if tampered)
            4. Decrypt with AES-256-CBC
            5. Remove PKCS7 padding

        Args:
            vault_data (bytes): Complete .vault file content
            passphrase (str):   Original passphrase
        Returns:
            bytes: Original plaintext file data
        Raises:
            ValueError: If HMAC fails (wrong key or tampered file)
            ValueError: If file format is invalid
        """
        min_size = SALT_SIZE + IV_SIZE + HMAC_SIZE + 16  # at least one block
        if len(vault_data) < min_size:
            raise ValueError("Invalid .vault file — file is too small or corrupted")

        # Step 1: Parse components from binary layout
        offset     = 0
        salt       = vault_data[offset : offset + SALT_SIZE];  offset += SALT_SIZE
        iv         = vault_data[offset : offset + IV_SIZE];     offset += IV_SIZE
        stored_mac = vault_data[offset : offset + HMAC_SIZE];   offset += HMAC_SIZE
        ciphertext = vault_data[offset:]

        # Step 2: Re-derive keys
        aes_key, hmac_key = self._derive_keys(passphrase, salt)

        # Step 3: Verify HMAC — reject if tampered or wrong passphrase
        expected_mac = self._compute_hmac(hmac_key, iv + ciphertext)
        if not hmac.compare_digest(stored_mac, expected_mac):
            raise ValueError(
                "Authentication failed!\n"
                "Wrong passphrase OR the file has been tampered with."
            )

        # Step 4: Decrypt AES-256-CBC
        cipher    = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=self.backend)
        decryptor = cipher.decryptor()
        padded    = decryptor.update(ciphertext) + decryptor.finalize()

        # Step 5: Remove PKCS7 padding
        unpadder  = padding.PKCS7(128).unpadder()
        plaintext = unpadder.update(padded) + unpadder.finalize()

        return plaintext
