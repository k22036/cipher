import runpy
import unittest
from base64 import b64decode
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import call, patch
from src import Caesar, cbc

import random, string


# 平文 AB、鍵 10 の固定値。長さ 2（8 バイトのビッグエンディアン）、IV a5、暗号文本体 ee b6 の順。
AB_CIPHERTEXT = bytes.fromhex("00 00 00 00 00 00 00 02 a5 ee b6")


def random_str(n):
    randlst = [random.choice(string.ascii_letters) for i in range(n)]
    return ''.join(randlst)


class TestCBC(unittest.TestCase):
    def test_encrypt_decrypt(self):
        """ランダムな ASCII 英字列と鍵の組み合わせで、暗号化と復号の往復を確認する。"""
        for i in range(100):
            text = random_str(100)
            key = random.randint(1, 26)
            self.assertEqual(text, cbc.decrypt(cbc.encrypt(text, key), key))

    def test_encrypt_and_decrypt_reject_invalid_keys(self):
        """範囲外の鍵と整数以外の鍵を、暗号化と復号の両方で拒否する。"""
        text = "ABC"
        ciphertext = cbc.encrypt(text, 10)
        for operation, data in ((cbc.encrypt, text), (cbc.decrypt, ciphertext)):
            for key in (-1, 0, 27, 1.0, "1", True, False, None):
                with self.subTest(operation=operation.__name__, key=key):
                    with self.assertRaisesRegex(ValueError, "^CBC key must be an integer between 1 and 26$"):
                        operation(data, key)

    def test_key_validation_precedes_input_processing(self):
        """UTF-8 に変換できない平文やヘッダーのない暗号文でも、先に鍵を検証する。"""
        for operation, data in ((cbc.encrypt, "\ud800"), (cbc.decrypt, b"")):
            with self.subTest(operation=operation.__name__):
                with self.assertRaisesRegex(ValueError, "^CBC key must be an integer between 1 and 26$"):
                    operation(data, 0)

    def test_shift_round_trip_for_every_byte_and_key(self):
        """鍵 1〜26 のそれぞれで、全 256 バイト値の折り返しと復元を確認する。"""
        values = bytes(range(256))
        for key in range(1, 27):
            with self.subTest(key=key):
                shifted = bytes(cbc._shift_byte(value, key) for value in values)
                restored = bytes(cbc._shift_byte(value, -key) for value in shifted)
                self.assertEqual(shifted, values[key:] + values[:key])
                self.assertEqual(restored, values)

    def test_encrypt_matches_fixed_ciphertext(self):
        """固定した平文・鍵・IV から期待する保存データが得られることを確認する。"""
        with patch("src.cbc.secrets.token_bytes", return_value=b"\xa5"):
            ciphertext = cbc.encrypt("AB", 10)

        self.assertEqual(ciphertext, AB_CIPHERTEXT)

    def test_decrypt_matches_fixed_plaintext(self):
        """固定の暗号文と鍵から期待する平文が得られることを確認する。"""
        self.assertEqual(cbc.decrypt(AB_CIPHERTEXT, 10), "AB")

    def test_cbc_with_explicit_iv_matches_hand_calculated_bytes(self):
        """初回は IV、2 バイト目以降は直前の暗号文で XOR することを双方向で確認する。"""
        key = 0x0A
        iv = 0xBF
        plaintext = b"ABC"
        # 1: (0x41 ^ 0xBF) + 0x0A = 0x108 → 0x08
        # 2: (0x42 ^ 0x08) + 0x0A = 0x54
        # 3: (0x43 ^ 0x54) + 0x0A = 0x21
        ciphertext = bytes.fromhex("08 54 21")

        self.assertEqual(cbc._encrypt_bytes(plaintext, key, iv), ciphertext)
        self.assertEqual(cbc._decrypt_bytes(ciphertext, key, iv), plaintext)

    def test_encrypt_generates_an_iv_for_each_call(self):
        """暗号化ごとの IV 生成と、異なる IV による暗号文本体の変化および復元を確認する。"""
        text = "ABC"
        key = 10
        with patch("src.cbc.secrets.token_bytes", side_effect=[b"\x00", b"\xbf"]) as token_bytes:
            first = cbc.encrypt(text, key)
            second = cbc.encrypt(text, key)

        self.assertEqual(token_bytes.call_args_list, [call(1), call(1)])
        self.assertEqual(first[8], 0x00)
        self.assertEqual(second[8], 0xBF)
        self.assertNotEqual(first[9:], second[9:])
        self.assertEqual(cbc.decrypt(first, key), text)
        self.assertEqual(cbc.decrypt(second, key), text)

    def test_decrypt_rejects_missing_iv_and_length_mismatches(self):
        """IV が欠けている入力や、宣言された長さと実際のバイト数が異なる入力を拒否することを確認する。"""
        length = bytes.fromhex("00 00 00 00 00 00 00 03")
        ciphertext = bytes.fromhex("55 21 6c")
        for label, cipher in (
            ("空の入力", b""),
            ("空の平文で IV が欠落", bytes(8)),
            ("暗号文本体があり IV が欠落", length + ciphertext),
            ("IV が 2 バイト", length + b"\x0a\x0b" + ciphertext),
            ("暗号文本体が途中で切れている", length + b"\x0a" + ciphertext[:-1]),
        ):
            with self.subTest(label=label):
                with self.assertRaisesRegex(ValueError, "CBC header|CBC ciphertext length"):
                    cbc.decrypt(cipher, 10)

    def test_utf8_round_trip(self):
        """空文字や多バイト文字を全ての鍵で復元し、長さ情報と IV を含むバイト列を確認する。"""
        for text in ("", " ", "n", "Hello, World! 123", "日本語と絵文字🙂"):
            for key in range(1, 27):
                with self.subTest(text=text, key=key):
                    cipher = cbc.encrypt(text, key)
                    self.assertIsInstance(cipher, bytes)
                    self.assertEqual(len(cipher), 9 + len(text.encode("utf-8")))
                    self.assertEqual(cbc.decrypt(cipher, key), text)

    def test_sample_displays_base64_and_restores_plaintext(self):
        """制御文字を含む保存データがサンプルに1行で表示され、復号できることを確認する。"""
        output = StringIO()
        # 暗号文本体が 10 バイトなので、長さフィールドに NUL と改行が入る。IV はタブで固定する。
        with patch("secrets.token_bytes", return_value=b"\t"):
            expected = cbc.encrypt("HelloWorld", 10)
            with redirect_stdout(output):
                runpy.run_path(cbc.__file__, run_name="__main__")

        lines = output.getvalue().splitlines()
        self.assertEqual(len(lines), 4)
        label, encoded = lines[2].split(": ", 1)
        self.assertEqual(label, "Cipher")
        self.assertEqual(b64decode(encoded, validate=True), expected)
        self.assertEqual(lines[3], "Decrypted Text: HelloWorld")


class TestCaesar(unittest.TestCase):
    def test_shift_preserves_non_ascii_letters_and_other_characters(self):
        """大文字・小文字の折り返しと、ASCII 英字以外の文字の保持を確認する。"""
        text = "Zz 123!? 日本語Éé🙂"
        cipher = "Cc 123!? 日本語Éé🙂"
        self.assertEqual(Caesar.encrypt(text, 3), cipher)
        self.assertEqual(Caesar.decrypt(cipher, 3), text)
