# パラメータ
key = 10  # 1 - 26 の範囲で指定


def _shift_byte(value: int, shift: int) -> int:
    # XOR の結果は 0〜255 のどの値にもなり得るため、256 を法としてシフトする。
    return (value + shift) % 256


def _encrypt_bytes(plaintext: bytes, key: int, iv: int) -> bytes:
    """平文のバイト列を暗号化する。iv には 0〜255 の整数を指定する。"""
    prev = iv
    result = bytearray()
    for byte in plaintext:
        # 先頭は IV、以降は直前の暗号文で XOR してからシフトする。
        prev = _shift_byte(byte ^ prev, key)
        result.append(prev)
    return bytes(result)


def _decrypt_bytes(ciphertext: bytes, key: int, iv: int) -> bytes:
    """暗号文のバイト列を復号する。iv には 0〜255 の整数を指定する。"""
    prev = iv
    result = bytearray()
    for byte in ciphertext:
        # シフトを戻してから XOR し、次の XOR には入力の暗号文バイトを使う。
        result.append(_shift_byte(byte, -key) ^ prev)
        prev = byte
    return bytes(result)


def encrypt(text: str, key: int) -> bytes:
    """平文を UTF-8 に変換し、暗号文をバイト列で返す。"""
    # 教材用の初期化ベクトルには鍵の値を使う。
    return _encrypt_bytes(text.encode("utf-8"), key, iv=key)


def decrypt(text: bytes, key: int) -> str:
    """暗号文を復号し、復元したバイト列を UTF-8 の文字列に戻す。

    復元したバイト列が有効な UTF-8 でない場合は UnicodeDecodeError を送出する。
    """
    return _decrypt_bytes(text, key, iv=key).decode("utf-8")


if __name__ == "__main__":
    text = "HelloWorld"
    print("Text  : " + text)
    print("Key   : " + str(key))
    cipher = encrypt(text, key)
    print("Cipher: " + cipher.hex())
    decrypted_text = decrypt(cipher, key)
    print("Decrypted Text: " + decrypted_text)
