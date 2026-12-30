# パラメータ
key = 10  # 1 - 26 の範囲で指定


def _shift_byte(value: int, shift: int) -> int:
    # XOR の結果は 0〜255 のどの値にもなり得るため、256 を法としてシフトする。
    return (value + shift) % 256


def encrypt(text: str, key: int) -> bytes:
    """平文を UTF-8 に変換し、暗号文をバイト列で返す。"""
    # 教材用の初期化ベクトルには鍵の値を使う。
    vector = key
    result = bytearray()
    for byte in text.encode("utf-8"):
        # XOR の後にシフトし、得られた暗号文バイトを次の XOR に使う。
        vector = _shift_byte(byte ^ vector, key)
        result.append(vector)
    return bytes(result)


def decrypt(text: bytes, key: int) -> str:
    """暗号文を復号し、復元したバイト列を UTF-8 の文字列に戻す。

    復元したバイト列が有効な UTF-8 でない場合は UnicodeDecodeError を送出する。
    """
    vector = key
    result = bytearray()
    for byte in text:
        # 暗号化と逆順に処理し、次の XOR には入力の暗号文バイトを使う。
        result.append(_shift_byte(byte, -key) ^ vector)
        vector = byte
    return result.decode("utf-8")


if __name__ == "__main__":
    text = "HelloWorld"
    print("Text  : " + text)
    print("Key   : " + str(key))
    cipher = encrypt(text, key)
    print("Cipher: " + cipher.hex())
    decrypted_text = decrypt(cipher, key)
    print("Decrypted Text: " + decrypted_text)
