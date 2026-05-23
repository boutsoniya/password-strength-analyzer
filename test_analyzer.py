import unittest
# Note: Ensure your core file matches this exact import name string
from Password_Strength_Analyzer import calculate_entropy, MOCK_DATABASE_HASHES, COMMON_PASSWORDS_BLOCKLIST
import hashlib

class TestPasswordAnalyzer(unittest.TestCase):

    def test_entropy_empty_string(self):
        """Ensure empty strings return 0 bits of entropy."""
        self.assertEqual(calculate_entropy(""), 0)

    def test_entropy_lowercase_only(self):
        """Verify entropy math for single character pool selections."""
        # 'aaaa' has a pool size of 26 letters. 4 * log2(26) = ~18.8
        self.assertAlmostEqual(calculate_entropy("aaaa"), 18.8, places=1)

    def test_blocklist_presence(self):
        """Verify our threat intelligence components are accurately populated."""
        self.assertIn("password", COMMON_PASSWORDS_BLOCKLIST)
        self.assertIn("12345678", COMMON_PASSWORDS_BLOCKLIST)

    def test_database_hashes_are_valid_sha256(self):
        """Verify mock database contains legitimate 64-character hex digests."""
        for key, hash_val in MOCK_DATABASE_HASHES.items():
            self.assertEqual(len(hash_val), 64)
            # Ensure it is valid hexadecimal
            int(hash_val, 16) 

if __name__ == "__main__":
    unittest.main()