"""My protocols input hardening (field run 2026-12-27)."""

import unittest

from fwcheck import links

UUID = "11111111-2222-3333-4444-555555555555"
LINK_A = (f"vless://{UUID}@203.0.113.7:443?encryption=none&security=reality"
          "&sni=www.example.com&fp=chrome&type=tcp#a")
LINK_B = ("trojan://secretpw@203.0.113.8:8443?sni=example.org#b")


class TestQuotesAndLines(unittest.TestCase):
    def test_quoted_link_in_file_is_accepted(self):
        for q in ("'", '"'):
            entries, invalid = links.parse_entries([q + LINK_A + q])
            self.assertEqual(invalid, [])
            self.assertEqual(entries[0]["host"], "203.0.113.7")

    def test_two_links_on_one_line(self):
        entries, invalid = links.parse_entries([f"'{LINK_A}' '{LINK_B}'"])
        self.assertEqual(invalid, [])
        self.assertEqual([e["port"] for e in entries], [443, 8443])

    def test_text_mode_still_works(self):
        entries, invalid = links.parse_entries(LINK_A + "\n" + LINK_B)
        self.assertEqual((len(entries), invalid), (2, []))


class TestInvalidNeverEchoesSecrets(unittest.TestCase):
    def test_invalid_preview_hides_credential(self):
        bad = f"vless://{UUID}@203.0.113.7:99999?security=reality"
        entries, invalid = links.parse_entries([bad, "'" + bad])
        self.assertEqual(entries, [])
        self.assertEqual(len(invalid), 2)
        for item in invalid:
            self.assertNotIn(UUID, item)
            self.assertNotIn("203.0.113.7", item)
            self.assertTrue(item.startswith("vless://…"))

    def test_preview_of_garbage(self):
        self.assertIn("without ://", links.safe_preview("hello"))
