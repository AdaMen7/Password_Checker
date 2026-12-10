import hashlib
import unittest
from unittest.mock import patch

from security import (
    GROUPS, evaluate_password, generate_password, split_password_hash,
    find_breach_count, lookup_breach,
)


class PasswordTests(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(evaluate_password("")["score"], 0)

    def test_common_password(self):
        self.assertLess(evaluate_password("Password@123")["score"], 3)

    def test_sequence(self):
        self.assertLess(evaluate_password("1234567890123456")["score"], 3)

    def test_passphrase(self):
        self.assertGreaterEqual(evaluate_password("violet canoe lantern pebble")["score"], 3)

    def test_space_not_special(self):
        self.assertFalse(evaluate_password("hello world")["criteria"]["special"])

    def test_unicode(self):
        self.assertTrue(evaluate_password("hello 🔒")["criteria"]["special"])

    def test_length_limit(self):
        with self.assertRaises(ValueError):
            evaluate_password("a" * 129)

    def test_generator(self):
        for length in (12, 20, 128):
            password = generate_password(length)
            self.assertEqual(len(password), length)
            for group in GROUPS:
                self.assertTrue(any(c in group for c in password))

    def test_invalid_generator_length(self):
        for length in (0, 11, 129):
            with self.assertRaises(ValueError):
                generate_password(length)

    def test_hash_split(self):
        prefix, suffix = split_password_hash("password")
        self.assertEqual(prefix, "5BAA6")
        self.assertEqual(prefix + suffix, hashlib.sha1(b"password").hexdigest().upper())

    def test_breach_parser(self):
        suffix = "A" * 35
        data = f"{suffix}:42\r\n{'B' * 35}:0"
        self.assertEqual(find_breach_count(data, suffix), 42)
        self.assertEqual(find_breach_count(data, "B" * 35), 0)
        self.assertEqual(find_breach_count(data, "C" * 35), 0)

    def test_bad_response(self):
        for response in ("", "not a hash:12", "A" * 35 + ":bad"):
            with self.assertRaises(ValueError):
                find_breach_count(response, "A" * 35)

    @patch("security.urlopen")
    def test_request_sends_only_prefix(self, mock_open):
        prefix, suffix = split_password_hash("password")
        mock_open.return_value.__enter__.return_value.read.return_value = (
            f"{suffix}:123\r\n".encode("ascii")
        )
        self.assertEqual(lookup_breach(prefix, suffix), 123)
        request = mock_open.call_args.args[0]
        self.assertEqual(request.full_url, "https://api.pwnedpasswords.com/range/" + prefix)
        self.assertEqual(request.get_header("Add-padding"), "true")

    @patch("security.urlopen", side_effect=TimeoutError)
    def test_network_failure(self, mock_open):
        with self.assertRaises(TimeoutError):
            lookup_breach("ABCDE", "A" * 35)


if __name__ == "__main__":
    unittest.main()
