def encrypt(text, shift):
    """ASCII 英字だけをシフトし、対象外の文字はそのまま残す。"""
    result = []
    for char in text:
        if "A" <= char <= "Z":
            base = ord("A")
        elif "a" <= char <= "z":
            base = ord("a")
        else:
            result.append(char)
            continue
        # A または a を起点とする位置に直し、26 文字の範囲で折り返す。
        result.append(chr((ord(char) - base + shift) % 26 + base))
    return "".join(result)


def decrypt(text, shift):
    """暗号化と逆方向に同じ文字数だけシフトする。"""
    return encrypt(text, -shift)


if __name__ == "__main__":
    text = "HelloWorld"
    shift = 3
    print("Text  : " + text)
    print("Shift : " + str(shift))
    print("Cipher: " + encrypt(text, shift))
    print("Text  : " + decrypt(encrypt(text, shift), shift))
