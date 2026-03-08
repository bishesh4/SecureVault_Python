"""
test_securevault.py - Unit Tests
SecureVault: Secure File Transfer System
Module: ST5062CEM Programming and Algorithm 2

Unit tests covering:
- AESCipher encryption and decryption
- PasswordStrengthChecker scoring
- TransferHistory linked list operations

Run with:
    python -m unittest test_securevault.py -v
"""

import unittest
import os
import datetime

from crypto_engine import AESCipher, PasswordStrengthChecker
from data_structures import TransferHistory, FileNode


# ──────────────────────────────────────────────────────────
#  TEST: AESCipher
# ──────────────────────────────────────────────────────────

class TestAESCipher(unittest.TestCase):
    """Unit tests for the AESCipher encryption engine."""

    def setUp(self):
        """Set up test fixtures before each test."""
        self.cipher     = AESCipher()
        self.passphrase = "TestPassphrase123!"
        self.plaintext  = b"Hello, SecureVault! This is test data for encryption."

    def test_encrypt_returns_bytes(self):
        """Encrypted output should be bytes."""
        result = self.cipher.encrypt(self.plaintext, self.passphrase)
        self.assertIsInstance(result, bytes)

    def test_encrypted_size_larger_than_input(self):
        """Vault file should be larger than plaintext (salt+iv+hmac overhead)."""
        result = self.cipher.encrypt(self.plaintext, self.passphrase)
        self.assertGreater(len(result), len(self.plaintext))

    def test_decrypt_recovers_original(self):
        """Decryption should return the exact original plaintext."""
        vault_data = self.cipher.encrypt(self.plaintext, self.passphrase)
        recovered  = self.cipher.decrypt(vault_data, self.passphrase)
        self.assertEqual(recovered, self.plaintext)

    def test_wrong_passphrase_raises_error(self):
        """Decryption with wrong passphrase should raise ValueError."""
        vault_data = self.cipher.encrypt(self.plaintext, self.passphrase)
        with self.assertRaises(ValueError):
            self.cipher.decrypt(vault_data, "WrongPassphrase!")

    def test_tampered_data_raises_error(self):
        """Modified ciphertext should fail HMAC verification."""
        vault_data = bytearray(self.cipher.encrypt(self.plaintext, self.passphrase))
        vault_data[80] ^= 0xFF   # Flip bits in ciphertext area
        with self.assertRaises(ValueError):
            self.cipher.decrypt(bytes(vault_data), self.passphrase)

    def test_empty_passphrase_raises_error(self):
        """Empty passphrase should raise ValueError."""
        with self.assertRaises((ValueError, Exception)):
            self.cipher.encrypt(self.plaintext, "")

    def test_different_encryptions_produce_different_output(self):
        """Same plaintext encrypted twice should produce different output (random IV/salt)."""
        result1 = self.cipher.encrypt(self.plaintext, self.passphrase)
        result2 = self.cipher.encrypt(self.plaintext, self.passphrase)
        self.assertNotEqual(result1, result2)

    def test_encrypt_large_file(self):
        """Should handle large data (1MB)."""
        large_data = os.urandom(1024 * 1024)  # 1 MB
        vault      = self.cipher.encrypt(large_data, self.passphrase)
        recovered  = self.cipher.decrypt(vault, self.passphrase)
        self.assertEqual(recovered, large_data)

    def test_encrypt_small_file(self):
        """Should handle very small data (1 byte)."""
        tiny_data = b"X"
        vault     = self.cipher.encrypt(tiny_data, self.passphrase)
        recovered = self.cipher.decrypt(vault, self.passphrase)
        self.assertEqual(recovered, tiny_data)

    def test_vault_header_structure(self):
        """Vault file should have correct header: salt(16)+iv(16)+hmac(32)."""
        vault = self.cipher.encrypt(self.plaintext, self.passphrase)
        # Minimum size: 16 (salt) + 16 (iv) + 32 (hmac) + 16 (one AES block)
        self.assertGreaterEqual(len(vault), 80)

    def test_invalid_vault_file_raises_error(self):
        """Too-small file should raise ValueError."""
        with self.assertRaises(ValueError):
            self.cipher.decrypt(b"too small", self.passphrase)

    def test_binary_file_round_trip(self):
        """Should correctly handle binary (non-text) data."""
        binary_data = bytes(range(256)) * 100
        vault       = self.cipher.encrypt(binary_data, self.passphrase)
        recovered   = self.cipher.decrypt(vault, self.passphrase)
        self.assertEqual(recovered, binary_data)


# ──────────────────────────────────────────────────────────
#  TEST: PasswordStrengthChecker
# ──────────────────────────────────────────────────────────

class TestPasswordStrengthChecker(unittest.TestCase):
    """Unit tests for the custom password strength algorithm."""

    def test_empty_password_score_zero(self):
        """Empty password should score 0."""
        result = PasswordStrengthChecker.score("")
        self.assertEqual(result["score"], 0)

    def test_short_password_very_weak(self):
        """Very short simple password should be Very Weak."""
        result = PasswordStrengthChecker.score("abc")
        self.assertLessEqual(result["score"], 25)

    def test_long_complex_password_strong(self):
        """Long complex password should score high."""
        result = PasswordStrengthChecker.score("MyS3cur3P@ssw0rd!XYZ")
        self.assertGreaterEqual(result["score"], 65)

    def test_score_returns_dict(self):
        """Score should return a dict with required keys."""
        result = PasswordStrengthChecker.score("test123")
        self.assertIn("score",  result)
        self.assertIn("level",  result)
        self.assertIn("color",  result)

    def test_score_between_0_and_100(self):
        """Score should always be between 0 and 100."""
        passwords = ["", "a", "abc123", "MyP@ssw0rd!", "A" * 50]
        for pwd in passwords:
            result = PasswordStrengthChecker.score(pwd)
            self.assertGreaterEqual(result["score"], 0)
            self.assertLessEqual(result["score"], 100)

    def test_longer_password_scores_higher(self):
        """Longer password should score higher than shorter (same chars)."""
        short  = PasswordStrengthChecker.score("Pass1!")
        long_  = PasswordStrengthChecker.score("Password123!@#XYZ")
        self.assertGreater(long_["score"], short["score"])

    def test_symbol_increases_score(self):
        """Adding symbols should increase the score."""
        without = PasswordStrengthChecker.score("Password123")
        with_   = PasswordStrengthChecker.score("Password123!@#")
        self.assertGreater(with_["score"], without["score"])

    def test_level_labels_exist(self):
        """All expected level labels should appear in valid ranges."""
        labels = set()
        for pwd in ["a", "abc123", "Abcd1234", "Abcd1234!@", "MyV3ryStr0ngP@ss!XYZ#2024"]:
            labels.add(PasswordStrengthChecker.score(pwd)["level"])
        self.assertGreater(len(labels), 1)  # Multiple levels returned


# ──────────────────────────────────────────────────────────
#  TEST: TransferHistory (LinkedList)
# ──────────────────────────────────────────────────────────

class TestTransferHistory(unittest.TestCase):
    """Unit tests for the custom Singly Linked List data structure."""

    def setUp(self):
        """Create a fresh history before each test."""
        self.history   = TransferHistory()
        self.timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def test_initial_size_zero(self):
        """New list should have size 0."""
        self.assertEqual(self.history.size(), 0)

    def test_head_none_initially(self):
        """Head should be None on empty list."""
        self.assertIsNone(self.history.head)

    def test_insert_increases_size(self):
        """Insert should increase size by 1."""
        self.history.insert("file.txt", "ENCRYPT", 1024, self.timestamp)
        self.assertEqual(self.history.size(), 1)

    def test_insert_at_head(self):
        """Most recently inserted item should be at head."""
        self.history.insert("first.txt",  "ENCRYPT", 100, self.timestamp)
        self.history.insert("second.txt", "ENCRYPT", 200, self.timestamp)
        self.assertEqual(self.history.head.filename, "second.txt")

    def test_display_returns_all_records(self):
        """Display should return all inserted records."""
        self.history.insert("a.txt", "ENCRYPT", 100, self.timestamp)
        self.history.insert("b.txt", "DECRYPT", 200, self.timestamp)
        self.history.insert("c.txt", "ENCRYPT", 300, self.timestamp)
        records = self.history.display()
        self.assertEqual(len(records), 3)

    def test_search_finds_existing(self):
        """Search should find an existing record."""
        self.history.insert("secret.txt", "ENCRYPT", 512, self.timestamp)
        found = self.history.search("secret.txt")
        self.assertIsNotNone(found)
        self.assertEqual(found.filename, "secret.txt")

    def test_search_returns_none_for_missing(self):
        """Search for non-existent filename should return None."""
        result = self.history.search("ghost.txt")
        self.assertIsNone(result)

    def test_delete_removes_record(self):
        """Delete should remove the matching record."""
        self.history.insert("file.txt", "ENCRYPT", 100, self.timestamp)
        result = self.history.delete("file.txt")
        self.assertTrue(result)
        self.assertEqual(self.history.size(), 0)

    def test_delete_returns_false_if_not_found(self):
        """Delete of non-existent record should return False."""
        result = self.history.delete("nonexistent.txt")
        self.assertFalse(result)

    def test_delete_head_node(self):
        """Deleting the head node should update head pointer."""
        self.history.insert("first.txt",  "ENCRYPT", 100, self.timestamp)
        self.history.insert("second.txt", "ENCRYPT", 200, self.timestamp)
        self.history.delete("second.txt")   # second is at head
        self.assertEqual(self.history.head.filename, "first.txt")

    def test_clear_empties_list(self):
        """Clear should remove all records."""
        self.history.insert("a.txt", "ENCRYPT", 100, self.timestamp)
        self.history.insert("b.txt", "DECRYPT", 200, self.timestamp)
        self.history.clear()
        self.assertEqual(self.history.size(), 0)
        self.assertIsNone(self.history.head)

    def test_len_dunder_method(self):
        """len() should return correct count."""
        self.history.insert("x.txt", "ENCRYPT", 50, self.timestamp)
        self.history.insert("y.txt", "ENCRYPT", 50, self.timestamp)
        self.assertEqual(len(self.history), 2)

    def test_file_node_str(self):
        """FileNode __str__ should produce expected format."""
        node = FileNode("test.txt", "ENCRYPT", 1024, "2025-01-01 12:00:00")
        s    = str(node)
        self.assertIn("test.txt",  s)
        self.assertIn("ENCRYPT",   s)
        self.assertIn("1024",      s)

    def test_multiple_inserts_and_traversal(self):
        """Linked list should correctly traverse all nodes."""
        files = ["a.txt", "b.txt", "c.txt", "d.txt", "e.txt"]
        for f in files:
            self.history.insert(f, "ENCRYPT", 100, self.timestamp)
        records   = self.history.display()
        filenames = [r.filename for r in records]
        # All files present (order is reversed — newest first)
        for f in files:
            self.assertIn(f, filenames)


# ──────────────────────────────────────────────────────────
#  ENTRY POINT
# ──────────────────────────────────────────────────────────

if __name__ == "__main__":
    unittest.main(verbosity=2)
