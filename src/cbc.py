import secrets
from base64 import b64decode, b64encode
from struct import Struct


# パラメータ
key = 10  # 1 - 26 の範囲で指定

# 保存時は [暗号文本体の長さ（8 バイト、ビッグエンディアン）][IV（1 バイト）][暗号文本体] の順に並べる。
# 復号時はヘッダーの後ろに残るバイト数を記録した長さと照合し、欠落や余分なバイトを検出する。
_HEADER = Struct(">QB")


def _validate_key(key: int) -> None:
    if isinstance(key, bool) or not isinstance(key, int) or not 1 <= key <= 26:
        raise ValueError("CBC key must be an integer between 1 and 26")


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
    """平文を UTF-8 に変換して暗号化し、長さ情報と IV を付けて返す。

    鍵が 1〜26 の整数でない場合は ValueError を送出する。
    """
    _validate_key(key)
    plaintext = text.encode("utf-8")
    # この実装のブロック長に合わせ、暗号化ごとに 1 バイトの IV を生成する。
    iv = secrets.token_bytes(1)[0]
    ciphertext = _encrypt_bytes(plaintext, key, iv)
    return _HEADER.pack(len(ciphertext), iv) + ciphertext


def decrypt(text: bytes, key: int) -> str:
    """先頭の長さ情報と IV を読み取り、暗号文本体を UTF-8 の文字列に戻す。

    鍵が 1〜26 の整数でない場合や、ヘッダーが欠けている場合、暗号文本体の長さが一致しない場合は
    ValueError を送出する。
    復元したバイト列が有効な UTF-8 でない場合は UnicodeDecodeError を送出する。
    """
    _validate_key(key)
    if len(text) < _HEADER.size:
        raise ValueError("CBC header is incomplete")

    length, iv = _HEADER.unpack_from(text)
    if len(text) - _HEADER.size != length:
        raise ValueError("CBC ciphertext length does not match the header")

    return _decrypt_bytes(text[_HEADER.size:], key, iv).decode("utf-8")


if __name__ == "__main__":
    text = "HelloWorld"
    print("Text  : " + text)
    print("Key   : " + str(key))
    cipher = encrypt(text, key)
    encoded_cipher = b64encode(cipher).decode("ascii")
    print("Cipher: " + encoded_cipher)
    decrypted_text = decrypt(b64decode(encoded_cipher, validate=True), key)
    print("Decrypted Text: " + decrypted_text)
