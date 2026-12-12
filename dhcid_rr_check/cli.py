import os
import sys

DIGITS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def check_bytes(data: bytes) -> tuple:
    def error(code: str) -> tuple:
        return 1, ("error " + code + "\n").encode("ascii")

    if len(data) > 4096:
        return error("too-long")
    if b"\0" in data:
        return error("bad-encoding")
    try:
        value = data.decode("utf-8")
    except UnicodeDecodeError:
        return error("bad-encoding")
    if value.startswith("\ufeff"):
        return error("bad-shape")

    value = value.replace("(", "").replace(")", "")
    for separator in "\t\r\n":
        value = value.replace(separator, " ")
    tokens = [token for token in value.split(" ") if token]
    if not tokens:
        return error("bad-shape")
    first = tokens[0]
    if all("A" <= char <= "Z" or "a" <= char <= "z" for char in first):
        if first.lower() != "dhcid":
            return error("bad-type")
        tokens = tokens[1:]
    value = "".join(tokens)
    if not any(char in DIGITS for char in value):
        return error("bad-shape")
    if any(char not in DIGITS and char != "=" for char in value):
        return error("bad-alphabet")

    digits = value.rstrip("=")
    pads = len(value) - len(digits)
    if ("=" in digits or pads > 2 or
            (pads == 0 and len(digits) % 4 != 0) or
            (pads == 1 and (len(digits) % 4 != 3 or DIGITS.index(digits[-1]) % 4 != 0)) or
            (pads == 2 and (len(digits) % 4 != 2 or DIGITS.index(digits[-1]) % 16 != 0))):
        return error("bad-padding")
    decoded = bytearray()
    bits = 0
    count = 0
    for char in digits:
        bits = (bits << 6) | DIGITS.index(char)
        count += 6
        if count >= 8:
            count -= 8
            decoded.append((bits >> count) & 255)
            bits &= (1 << count) - 1
    if len(decoded) < 3:
        return error("bad-length")
    identifier = decoded[0] * 256 + decoded[1]
    if identifier == 0xffff:
        return error("reserved-identifier")
    if identifier not in (0, 1, 2):
        return error("unknown-identifier")
    digest = decoded[2]
    if digest == 0:
        return error("reserved-digest")
    if digest == 1:
        if len(decoded) != 35:
            return error("bad-length")
        return 0, b""
    return error("unknown-digest")


def main(argv=None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if len(argv) != 1:
        sys.stderr.write("usage\n")
        return 2
    try:
        fd = os.open(argv[0], os.O_RDONLY)
        try:
            data = bytearray()
            while len(data) < 4097:
                chunk = os.read(fd, 4097 - len(data))
                if not chunk:
                    break
                data.extend(chunk)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
    except OSError:
        sys.stderr.write("unreadable\n")
        return 2
    code, output = check_bytes(bytes(data))
    sys.stdout.buffer.write(output)
    return code


if __name__ == "__main__":
    sys.exit(main())
