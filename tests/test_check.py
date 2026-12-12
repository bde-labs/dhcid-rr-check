import os
import subprocess
import sys
import unittest

from dhcid_rr_check import cli


DIGITS = cli.DIGITS


def encode(data):
    result = ""
    for offset in range(0, len(data), 3):
        chunk = data[offset:offset + 3]
        number = int.from_bytes(chunk, "big") << (8 * (3 - len(chunk)))
        result += "".join(DIGITS[(number >> shift) & 63] for shift in (18, 12, 6, 0)[:len(chunk) + 1])
        result += "=" * (3 - len(chunk))
    return result.encode("ascii")


def record(identifier=1, digest=1, tail=bytes(range(32))):
    return b"DHCID " + encode(identifier.to_bytes(2, "big") + bytes([digest]) + tail)


CLEAN = encode(b"\x00\x01\x01" + bytes(range(32)))


class CheckTests(unittest.TestCase):
    def expect(self, data, code=None):
        expected = (0, b"") if code is None else (1, ("error " + code + "\n").encode())
        self.assertEqual(cli.check_bytes(data), expected)

    def test_clean_identifier_0x0000(self): self.expect(record(0))
    def test_clean_identifier_0x0001(self): self.expect(record(1))
    def test_clean_identifier_0x0002(self): self.expect(record(2))
    def test_clean_other_digest_bytes(self): self.expect(record(tail=b"\xab" * 32))
    def test_clean_without_mnemonic(self): self.expect(CLEAN)
    def test_clean_lowercase_and_mixed_case(self):
        for token in (b"dhcid", b"DhCiD"): self.expect(token + b" " + CLEAN)
    def test_clean_single_character_pieces(self): self.expect(b"DHCID " + b" ".join(bytes([c]) for c in CLEAN))
    def test_single_letters_are_reserved_digest(self): self.expect(b"DHCID A A A A", "reserved-digest")
    def test_clean_parentheses_and_newline(self):
        with open("samples/clean.txt", "rb") as f: self.expect(f.read())
    def test_empty_file(self): self.expect(b"", "bad-shape")
    def test_whitespace_only(self): self.expect(b" \t\r\n", "bad-shape")
    def test_parentheses_only(self): self.expect(b"(()())", "bad-shape")
    def test_pads_only(self): self.expect(b"DHCID ===", "bad-shape")
    def test_lone_mnemonic(self): self.expect(b"DHCID", "bad-shape")
    def test_bad_type_words(self):
        for word in (b"TXT", b"IN", b"A", b"AAAA"): self.expect(word + b" " + CLEAN, "bad-type")
    def test_lone_aaaa(self): self.expect(b"AAAA", "bad-type")
    def test_glued_letters(self): self.expect(b"DHCIDAAAA", "bad-type")
    def test_letter_pieces_without_mnemonic(self): self.expect(b"A A A A", "bad-type")
    def test_marker_not_echoed(self):
        result = cli.check_bytes(b"MARKERVALUE")
        self.assertEqual(result, (1, b"error bad-type\n"))
    def test_glued_canonical(self): self.expect(b"DHCID" + CLEAN, "bad-padding")
    def test_bad_padding_missing(self): self.expect(b"DHCID AA", "bad-padding")
    def test_bad_padding_three_equals(self): self.expect(b"DHCID A===", "bad-padding")
    def test_bad_padding_equals_in_middle(self): self.expect(b"DHCID AA=A", "bad-padding")
    def test_bad_padding_spare_bits(self): self.expect(b"DHCID AB==", "bad-padding")
    def test_bad_alphabet_urlsafe(self): self.expect(b"DHCID AA-_", "bad-alphabet")
    def test_bad_alphabet_other(self):
        for char in (b";", b".", b"\v", b"\f", "\u00a0".encode()): self.expect(b"DHCID AA==" + char, "bad-alphabet")
    def test_bad_length_one_octet(self): self.expect(b"DHCID " + encode(b"\0"), "bad-length")
    def test_bad_length_two_octets(self): self.expect(b"DHCID " + encode(b"\0\1"), "bad-length")
    def test_two_octet_ffff_is_bad_length(self): self.expect(b"DHCID " + encode(b"\xff\xff"), "bad-length")
    def test_sha256_short_and_long(self):
        for length in (31, 33): self.expect(record(tail=b"\0" * length), "bad-length")
    def test_split_pad_then_short_length(self): self.expect(b"DHCID AA ==", "bad-length")
    def test_reserved_identifier_stops(self): self.expect(record(65535, 9, b"\0" * 8), "reserved-identifier")
    def test_unknown_identifier_stops(self): self.expect(record(3), "unknown-identifier")
    def test_swapped_identifier(self): self.expect(record(256), "unknown-identifier")
    def test_reserved_digest_both_lengths(self):
        for length in (0, 32): self.expect(record(0, 0, b"\0" * length), "reserved-digest")
    def test_unknown_digest_lengths(self):
        for length in (0, 4, 32): self.expect(record(2, 2, b"\x44" * length), "unknown-digest")
    def test_too_long_beats_nul(self): self.expect(b"\0" + b"A" * 4096, "too-long")
    def test_4096_all_letters_is_bad_type(self): self.expect(b"A" * 4096, "bad-type")
    def test_nul_bad_encoding(self): self.expect(b"DHCID AA==\0", "bad-encoding")
    def test_non_utf8_bad_encoding(self): self.expect(b"DHCID \xff", "bad-encoding")
    def test_leading_bom(self): self.expect(b"\xef\xbb\xbf" + record(), "bad-shape")
    def test_later_bom_bad_alphabet(self): self.expect(b"DHCID AA==\xef\xbb\xbf", "bad-alphabet")
    def test_later_mnemonic_not_dropped(self): self.expect(CLEAN + b" DHCID", "bad-padding")


class Stream:
    def __init__(self):
        self.buffer = self
        self.data = b""
    def write(self, value):
        self.data += value.encode() if isinstance(value, str) else value


class CommandTests(unittest.TestCase):
    def run_main(self, args):
        stdout, stderr = Stream(), Stream()
        old_out, old_err = sys.stdout, sys.stderr
        try:
            sys.stdout, sys.stderr = stdout, stderr
            result = cli.main(args)
        finally:
            sys.stdout, sys.stderr = old_out, old_err
        return result, stdout.data, stderr.data

    def test_usage_arg_count(self):
        for args in ([], ["one", "two"]): self.assertEqual(self.run_main(args), (2, b"", b"usage\n"))
    def test_usage_hides_newline_argument(self): self.assertEqual(self.run_main(["x", "MARKERVALUE\n"]), (2, b"", b"usage\n"))
    def test_dash_h_is_a_path(self): self.assertEqual(self.run_main(["-h"]), (2, b"", b"unreadable\n"))
    def test_missing_path_unreadable(self): self.assertEqual(self.run_main(["MARKERVALUE-missing"]), (2, b"", b"unreadable\n"))
    def test_directory_unreadable(self): self.assertEqual(self.run_main(["samples"]), (2, b"", b"unreadable\n"))
    def test_clean_sample_file(self): self.assertEqual(self.run_main(["samples/clean.txt"]), (0, b"", b""))
    def test_fail_sample_file(self): self.assertEqual(self.run_main(["samples/fail.txt"]), (1, b"error unknown-digest\n", b""))
    def test_both_module_entry_points(self):
        for module in ("dhcid_rr_check", "dhcid_rr_check.cli"):
            result = subprocess.run([sys.executable, "-B", "-m", module, "samples/clean.txt"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))
    def test_os_errors_and_close_error(self):
        def fail(*args): raise OSError("hidden")
        old_open, old_read, old_close = os.open, os.read, os.close
        try:
            os.open = fail
            self.assertEqual(self.run_main(["x"]), (2, b"", b"unreadable\n"))
            os.open = old_open
            os.read = fail
            self.assertEqual(self.run_main(["samples/clean.txt"]), (2, b"", b"unreadable\n"))
            os.read = old_read
            def close_then_fail(fd):
                old_close(fd)
                raise OSError("hidden")
            os.close = close_then_fail
            self.assertEqual(self.run_main(["samples/clean.txt"]), (0, b"", b""))
        finally:
            os.open, os.read, os.close = old_open, old_read, old_close


if __name__ == "__main__":
    unittest.main()
