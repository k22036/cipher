import unittest
from src import Caesar, cbc
from src.cbc import encrypt, decrypt

import random, string


def random_str(n):
    randlst = [random.choice(string.ascii_letters) for i in range(n)]
    return ''.join(randlst)


class TestCBC(unittest.TestCase):
    def test_encrypt_decrypt(self):
        """ランダムな ASCII 英字列と鍵の組み合わせで、暗号化と復号の往復を確認する。"""
        for i in range(100):
            text = random_str(100)
            key = random.randint(1, 26)
            self.assertEqual(text, decrypt(encrypt(text, key), key))

    def test_shift_round_trip_for_every_byte_and_key(self):
        """鍵 1〜26 のそれぞれで、全 256 バイト値の折り返しと復元を確認する。"""
        values = bytes(range(256))
        for key in range(1, 27):
            with self.subTest(key=key):
                shifted = bytes(cbc._shift_byte(value, key) for value in values)
                restored = bytes(cbc._shift_byte(value, -key) for value in shifted)
                self.assertEqual(shifted, values[key:] + values[:key])
                self.assertEqual(restored, values)

    def test_cbc_chains_ciphertext_before_shifting(self):
        """既知の暗号文を使い、XOR とシフトの順序や暗号文の連鎖を確認する。"""
        cipher = bytes.fromhex("55 21 6c")
        self.assertEqual(encrypt("ABC", 10), cipher)
        self.assertEqual(decrypt(cipher, 10), "ABC")

    def test_utf8_round_trip(self):
        """全ての鍵で、空文字や多バイト文字を含む平文の復元と暗号文の型・長さを確認する。"""
        for text in ("", " ", "n", "Hello, World! 123", "日本語と絵文字🙂"):
            for key in range(1, 27):
                with self.subTest(text=text, key=key):
                    cipher = encrypt(text, key)
                    self.assertIsInstance(cipher, bytes)
                    self.assertEqual(len(cipher), len(text.encode("utf-8")))
                    self.assertEqual(decrypt(cipher, key), text)


class TestCaesar(unittest.TestCase):
    def test_shift_preserves_non_ascii_letters_and_other_characters(self):
        """大文字・小文字の折り返しと、ASCII 英字以外の文字の保持を確認する。"""
        text = "Zz 123!? 日本語Éé🙂"
        cipher = "Cc 123!? 日本語Éé🙂"
        self.assertEqual(Caesar.encrypt(text, 3), cipher)
        self.assertEqual(Caesar.decrypt(cipher, 3), text)
