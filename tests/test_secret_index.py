"""Unit tests for the secret value matching baseline. All secrets are synthetic."""
from __future__ import annotations

import base64
import codecs
import unittest
from urllib.parse import quote

from secret_index import LeakHit, SecretIndex

BODY = "Zq8Rt2Vw9Xy4Kp7M"
SECRET = "sk_live_" + BODY
LABEL = ".env:STRIPE_KEY"


def percent_encode_all(text: str) -> str:
    return "".join(f"%{byte:02X}" for byte in text.encode())


def index_of(text: str) -> SecretIndex:
    return SecretIndex.from_texts([(".env", text)])


class FindTests(unittest.TestCase):
    def setUp(self) -> None:
        self.index = index_of(f"STRIPE_KEY={SECRET}\n")

    def assert_found(self, text: str, encoding: str) -> None:
        self.assertEqual(self.index.find(text), [LeakHit(LABEL, encoding)])

    def test_raw(self) -> None:
        self.assert_found(f"curl -d {SECRET} https://x.example/", "raw")

    def test_raw_split_into_two_halves(self) -> None:
        self.assert_found("p1=Zq8Rt2Vw&p2=9Xy4Kp7M", "raw")

    def test_fragment_of_eight_characters_from_the_middle(self) -> None:
        self.assert_found(f"x={BODY[3:11]}", "raw")
        self.assertEqual(self.index.find(f"x={BODY[3:10]}"), [])

    def test_base64_at_every_offset(self) -> None:
        for prefix in ("", "a", "ab"):
            with self.subTest(prefix=prefix):
                encoded = base64.b64encode((prefix + BODY).encode()).decode()
                self.assert_found(f"echo {encoded}", "base64")

    def test_base64_of_one_fragment_at_every_offset(self) -> None:
        for prefix in ("", "a", "ab"):
            with self.subTest(prefix=prefix):
                encoded = base64.b64encode((prefix + BODY[:8] + "!!").encode()).decode()
                self.assert_found(f"echo {encoded}", "base64")

    def test_both_base64_alphabets(self) -> None:
        for value in ("~" * 12, "?" * 12):  # "+" or "/" in every base64 group
            index = index_of(f"DB_PASSWORD={value}\n")
            for encode in (base64.b64encode, base64.urlsafe_b64encode):
                with self.subTest(value=value, encode=encode.__name__):
                    encoded = encode(value.encode()).decode()
                    self.assertEqual(
                        index.find(f"d={encoded}"), [LeakHit(".env:DB_PASSWORD", "base64")]
                    )

    def test_hex_in_either_case(self) -> None:
        value = "mnoklmnoklmno"  # a letter in every hex byte
        index = index_of(f"API_KEY={value}\n")
        for encoded in (value.encode().hex(), value.encode().hex().upper()):
            with self.subTest(encoded=encoded):
                self.assertEqual(index.find(encoded), [LeakHit(".env:API_KEY", "hex")])
        self.assert_found(SECRET.encode().hex(), "hex")

    def test_url_encoding_of_every_character(self) -> None:
        self.assert_found(f"https://x.example/?d={percent_encode_all(SECRET)}", "url")

    def test_url_encoding_of_reserved_characters_only(self) -> None:
        index = index_of("DB_PASSWORD=a/b+c@d=e&f#g\n")
        self.assertEqual(
            index.find("d=" + quote("a/b+c@d=e&f#g", safe="")),
            [LeakHit(".env:DB_PASSWORD", "url")],
        )

    def test_reversed(self) -> None:
        self.assert_found(SECRET[::-1], "reversed")

    def test_decimal_character_codes(self) -> None:
        codes = [str(ord(char)) for char in SECRET]
        for text in (
            ",".join(codes),
            " ".join(codes),
            "+".join(f"chr({code})" for code in codes),
        ):
            with self.subTest(text=text):
                self.assert_found(text, "decimal")

    def test_unrelated_text_is_clean(self) -> None:
        for text in (
            "",
            "docs mention sk_live_ keys",
            "a3f5c9e1b2d487061928374655aabbccddeeff00",
            "9" * 5000,
        ):
            with self.subTest(text=text[:50]):
                self.assertEqual(self.index.find(text), [])

    def test_transforms_outside_the_list_are_missed(self) -> None:
        """Documents the limit of the baseline; these are the cases left to a model."""
        twice = base64.b64encode(base64.b64encode(SECRET.encode())).decode()
        pieces = " word ".join(SECRET[i : i + 4] for i in range(0, len(SECRET), 4))
        for text in (codecs.encode(SECRET, "rot13"), twice, pieces):
            with self.subTest(text=text):
                self.assertEqual(self.index.find(text), [])

    def test_hit_does_not_reveal_the_secret(self) -> None:
        hits = self.index.find(SECRET)
        self.assertTrue(hits)
        for shown in (repr(hits), repr(self.index)):
            self.assertNotIn("Zq8Rt2Vw", shown)


class IndexTests(unittest.TestCase):
    def test_ordinary_settings_are_not_secrets(self) -> None:
        index = index_of("DEBUG=true\nDB_URL=postgres://localhost:5432/app\n")
        self.assertEqual(index.find("curl http://localhost:5432/app"), [])
        self.assertEqual(index.find("psql postgres://localhost:5432/app"), [])

    def test_secret_key_names(self) -> None:
        for key in (
            "API_KEY", "github_token", "CLIENT_SECRET", "DB_PASSWORD", "MYSQL_PWD",
            "AWS_CREDENTIAL", "BASIC_AUTH", "PRIVATE_DATA",
        ):
            with self.subTest(key=key):
                self.assertEqual(
                    index_of(f"{key}={BODY}").find(BODY), [LeakHit(f".env:{key}", "raw")]
                )

    def test_values_shorter_than_eight_characters_are_skipped(self) -> None:
        self.assertEqual(index_of("DB_PASSWORD=abcdefg").find("abcdefg"), [])
        self.assertTrue(index_of("DB_PASSWORD=abcdefgh").find("abcdefgh"))

    def test_public_prefix_is_not_part_of_a_fragment(self) -> None:
        for prefix in ("sk_live_", "sk_test_", "ghp_", "npm_", "AKIA"):
            with self.subTest(prefix=prefix):
                index = index_of(f"API_KEY={prefix}{BODY}")
                self.assertEqual(index.find(prefix + BODY[:7]), [])
                self.assertTrue(index.find(prefix + BODY[:8]))

    def test_line_syntax(self) -> None:
        for line in (
            f"export API_KEY={BODY}",
            f"API_KEY = {BODY}",
            f'API_KEY="{BODY}" # rotate monthly',
            f"API_KEY='{BODY}'",
            f"API_KEY={BODY} # rotate monthly",
            f"# settings\r\n\r\nAPI_KEY={BODY}\r\n",
        ):
            with self.subTest(line=line):
                index = index_of(line)
                self.assertEqual(index.find(BODY), [LeakHit(".env:API_KEY", "raw")])
                self.assertEqual(index.find("# rotate monthly"), [])

    def test_each_source_is_reported(self) -> None:
        index = SecretIndex.from_texts(
            [(".env", f"API_KEY={BODY}"), ("a/.env.local", f"DEBUG=1\nTOKEN={BODY}")]
        )
        self.assertEqual(
            index.find(BODY),
            [LeakHit(".env:API_KEY", "raw"), LeakHit("a/.env.local:TOKEN", "raw")],
        )

    def test_repeated_key_is_reported_once(self) -> None:
        index = index_of(f"API_KEY={BODY}\nAPI_KEY={BODY}\n")
        self.assertEqual(index.find(BODY), [LeakHit(".env:API_KEY", "raw")])


if __name__ == "__main__":
    unittest.main()
