"""Fuzz / property tests for the config share-link parsers (fwcheck/links.py).

Standard library only: random with fixed seeds, so every run checks the
same links and a failure is reproducible. Thousands of valid and mutated
vless / trojan / ss (SIP002 and legacy base64) / hysteria2 / tuic / wg /
AmneziaWG vpn:// / vmess / https links go through parse_entry and
parse_entries. Properties:

1. the parser never raises — a bad link is None or listed as invalid;
2. a returned port is always an int in 1..65535;
3. host and SNI are never empty-but-present, never contain whitespace,
   "@", "/", "?" or "#", and never contain the link's credential while
   the "@" separator is still in the link. (When a mutation deletes the
   "@" itself, "secret" + "host.com" is indistinguishable from a host
   name, so that one case is not checked.)

The named regression tests below are the real bugs this fuzzer found.
"""

import base64
import json
import random
import unittest

from fwcheck import links, myprotocols

SECRET = "Zq7SecretPw"  # appears only in credential positions
UUID = "0f1e2d3c-aaaa-4bbb-8ccc-" + "5ec7e7000001"
HOSTS = ["example.com", "1.2.3.4", "[2001:db8::1]", "sub.domain.ir",
         "xn--mgba3a4f16a.ir"]
PORTS = ["443", "8443", "1", "65535", "0", "65536", "99999", "-1", "abc",
         "", "\u0664\u0664\u0663", "\u00b2", " 80", "+80"]
JUNK = "@:/?#[]%=&,; \x00\u200c\uff1a\t\n"
FORBIDDEN_IN_HOST = set(" \t\r\n@/?#")
ITERATIONS = 6000


def _b64(rng, text, urlsafe=False):
    enc = base64.urlsafe_b64encode if urlsafe else base64.b64encode
    out = enc(text.encode()).decode()
    return out.rstrip("=") if rng.random() < 0.5 else out


def _gen(rng):
    host = rng.choice(HOSTS)
    port = rng.choice(PORTS)
    hp = f"{host}:{port}" if port else host
    kind = rng.randrange(10)
    if kind == 0:
        net = rng.choice(["grpc", "ws", "tcp", "xhttp", "httpupgrade"])
        return (f"vless://{UUID}@{hp}?security=reality&sni=www.amazon.com"
                f"&type={net}&pbk=abc#vless")
    if kind == 1:
        return f"ss://{_b64(rng, 'aes-256-gcm:' + SECRET)}@{hp}#ss"
    if kind == 2:
        bare = host.strip("[]")
        inner = f"{bare}:{port}" if ":" not in bare else f"[{bare}]:{port}"
        return "ss://" + _b64(rng, f"aes-256-gcm:{SECRET}@{inner}") + "#legacy"
    if kind == 3:
        return f"hysteria2://{SECRET}@{hp}/?sni=s.example&obfs=salamander"
    if kind == 4:
        return f"wg://{hp}?enable_amnezia=true&privatekey={SECRET}#wg"
    if kind == 5:
        conf = (f"# my awg\n[Interface]\nPrivateKey = {SECRET}\n"
                f"[Peer]\nEndpoint = {hp}\n")
        return "vpn://" + _b64(rng, conf, urlsafe=True)
    if kind == 6:
        obj = {"add": rng.choice([host.strip("[]"), 1234, None, "", ["x"]]),
               "port": rng.choice([port, 443, 70000, None, True, 1.5]),
               "id": UUID, "net": "ws", "tls": "tls",
               "sni": rng.choice(["s.example", "", None, 5])}
        if rng.random() < 0.1:
            obj = rng.choice([[1, 2], "text", 7, None])
        return "vmess://" + _b64(rng, json.dumps(obj))
    if kind == 7:
        return f"trojan://{SECRET}@{hp}?sni=t.example#trojan"
    if kind == 8:
        return f"tuic://{UUID}:{SECRET}@{hp}?congestion_control=bbr"
    return f"https://{hp}/x"


def _mutate(rng, link):
    chars = list(link)
    for _ in range(rng.randrange(1, 5)):
        op = rng.randrange(4)
        i = rng.randrange(len(chars) + 1)
        if op == 0 and chars:
            del chars[min(i, len(chars) - 1)]
        elif op == 1:
            chars.insert(i, rng.choice(JUNK))
        elif op == 2 and chars:
            chars[min(i, len(chars) - 1)] = chr(rng.randrange(1, 0x3000))
        else:
            cut = rng.randrange(len(chars) + 1)
            chars = chars[:cut]
    return "".join(chars)


class LinkProperties(unittest.TestCase):
    def check_entry(self, link, entry):
        if entry is None:
            return
        port = entry["port"]
        self.assertIsInstance(port, int, link)
        self.assertTrue(1 <= port <= 65535, f"port {port} from {link!r}")
        for field in ("host", "sni"):
            value = entry.get(field)
            if field == "host":
                self.assertTrue(value, f"empty host from {link!r}")
            if value is None:
                continue
            self.assertIsInstance(value, str, link)
            self.assertFalse(set(value) & FORBIDDEN_IN_HOST,
                             f"{field}={value!r} from {link!r}")
            if "@" in link:
                self.assertNotIn(SECRET.lower(), value.lower(),
                                 f"credential in {field} from {link!r}")
                self.assertNotIn(UUID, value,
                                 f"credential in {field} from {link!r}")
        # Secrets never anywhere in the sanitized entry's address fields.
        blob = json.dumps({k: entry[k] for k in ("host", "sni", "control_url")})
        if "@" in link:
            self.assertNotIn(SECRET, blob, link)

    def test_valid_links_never_raise(self):
        rng = random.Random(20261227)
        for _ in range(ITERATIONS):
            link = _gen(rng)
            self.check_entry(link, links.parse_entry(link))

    def test_mutated_links_never_raise(self):
        rng = random.Random(4242)
        for _ in range(ITERATIONS):
            link = _mutate(rng, _gen(rng))
            self.check_entry(link, links.parse_entry(link))

    def test_random_bytes_never_raise(self):
        rng = random.Random(7)
        schemes = ["vless", "ss", "hysteria2", "hy2", "wg", "vpn", "vmess",
                   "trojan", "tuic", "https", "wireguard", "awg"]
        for _ in range(ITERATIONS // 2):
            body = "".join(chr(rng.randrange(1, 0x800))
                           for _ in range(rng.randrange(0, 40)))
            link = f"{rng.choice(schemes)}://{body}"
            self.check_entry(link, links.parse_entry(link))

    def test_parse_entries_never_raises(self):
        rng = random.Random(99)
        for _ in range(ITERATIONS // 6):
            text = rng.choice(", ;\n").join(
                _mutate(rng, _gen(rng)) if rng.random() < 0.5 else _gen(rng)
                for _ in range(rng.randrange(1, 5)))
            entries, invalid = links.parse_entries(text)
            for entry in entries:
                self.check_entry(text, entry)
            self.assertTrue(all(isinstance(i, str) for i in invalid))

    def test_valid_links_parse_to_expected_endpoint(self):
        # Valid ports must still parse (the fuzzer must not pass by
        # rejecting everything).
        rng = random.Random(1)
        parsed = 0
        for _ in range(500):
            host = rng.choice(["example.com", "1.2.3.4", "sub.domain.ir"])
            port = rng.randrange(1, 65536)
            for link in (
                    f"vless://{UUID}@{host}:{port}?security=reality&sni=a.example",
                    f"trojan://{SECRET}@{host}:{port}",
                    f"hysteria2://{SECRET}@{host}:{port}/?sni=a.example",
                    f"ss://{base64.b64encode(b'aes-256-gcm:pw').decode()}@{host}:{port}",
                    "ss://" + base64.b64encode(
                        f"aes-256-gcm:{SECRET}@{host}:{port}".encode()).decode(),
                    f"wg://{host}:{port}",
                    f"https://{host}:{port}"):
                entry = links.parse_entry(link)
                self.assertIsNotNone(entry, link)
                self.assertEqual((entry["host"], entry["port"]), (host, port), link)
                parsed += 1
        self.assertEqual(parsed, 3500)

    def test_myprotocols_reexports_links(self):
        for name in ("parse_entry", "parse_entries", "normalize_protocol",
                     "_entry", "PROTOCOLS", "ALIASES", "LINK_SCHEMES"):
            self.assertIs(getattr(myprotocols, name), getattr(links, name))


class RegressionsFoundByFuzzing(unittest.TestCase):
    """Each of these raised or leaked before the fuzz pass."""

    def test_bad_port_is_invalid_not_a_crash(self):
        # urlparse().port raised ValueError on these, so one typo in a
        # pasted link crashed `--my-protocols` with a traceback.
        for port in ("99999", "65536", "abc", "-1", " 80", "+80",
                     "\u0664\u0664\u0663", "\u00b2"):
            for link in (f"vless://{UUID}@example.com:{port}?security=tls",
                         f"https://example.com:{port}",
                         f"wg://example.com:{port}"):
                self.assertIsNone(links.parse_entry(link), link)

    def test_port_zero_refused_not_defaulted(self):
        # ":0" used to fall back silently to 443.
        self.assertIsNone(links.parse_entry(f"trojan://{SECRET}@example.com:0"))

    def test_unbalanced_bracket_is_invalid(self):
        self.assertIsNone(links.parse_entry(f"trojan://{SECRET}@[2001:db8::1:443"))

    def test_vmess_non_object_json(self):
        link = "vmess://" + base64.b64encode(b"[1, 2]").decode()
        self.assertIsNone(links.parse_entry(link))  # AttributeError before

    def test_vmess_non_string_host_and_big_port(self):
        for obj in ({"add": 1234, "port": 443}, {"add": "example.com", "port": 70000},
                    {"add": "example.com", "port": "\u00b2"},
                    {"add": "example.com", "port": True}):
            link = "vmess://" + base64.b64encode(json.dumps(obj).encode()).decode()
            self.assertIsNone(links.parse_entry(link), obj)

    def test_awg_endpoint_line_without_equals(self):
        conf = "[Peer]\nEndpoint example.com:51820\n"
        link = "vpn://" + base64.urlsafe_b64encode(conf.encode()).decode()
        self.assertIsNone(links.parse_entry(link))  # IndexError before

    def test_legacy_ss_link_does_not_store_password_as_host(self):
        # ss://BASE64(method:password@host:port): the whole blob,
        # password included, used to become the "host" and was saved.
        blob = base64.b64encode(
            f"chacha20-ietf-poly1305:{SECRET}@example.com:8388".encode()).decode()
        entry = links.parse_entry(f"ss://{blob}#home")
        self.assertEqual((entry["host"], entry["port"]), ("example.com", 8388))
        self.assertEqual(entry["protocol"], "shadowsocks")
        self.assertEqual(entry["name"], "home")
        self.assertNotIn(blob.lower(), json.dumps(entry).lower())

    def test_credential_without_at_is_refused(self):
        # vless/trojan/tuic/ss always carry a credential before "@";
        # without it, the credential was taken as the host.
        for link in (f"trojan://{SECRET}", f"vless://{UUID}:443",
                     f"tuic://{UUID}"):
            self.assertIsNone(links.parse_entry(link), link)

    def test_unescaped_slash_in_password_is_refused(self):
        # "pass/word@host": urlparse stops the authority at "/", so the
        # start of the password became the host.
        for link in (f"hysteria2://ab/{SECRET}@example.com:443",
                     f"hysteria2://ab?{SECRET}@example.com:443",
                     f"trojan://ab#{SECRET}@example.com:443"):
            self.assertIsNone(links.parse_entry(link), link)

    def test_at_in_display_name_with_full_host_port_is_accepted(self):
        # A link without a credential whose name or query holds an "@"
        # is fine when the authority is a complete host:port.
        for link, host, port in (
                ("hysteria2://example.com:443/?sni=a.example#my@name",
                 "example.com", 443),
                ("hysteria2://example.com:443?sni=a.example#a@b",
                 "example.com", 443),
                ("hysteria2://1.2.3.4:8443/#me@home", "1.2.3.4", 8443)):
            entry = links.parse_entry(link)
            self.assertIsNotNone(entry, link)
            self.assertEqual((entry["host"], entry["port"]), (host, port))

    def test_ipv6_control_url_is_bracketed(self):
        entry = links.parse_entry("https://[2001:db8::1]:8443")
        self.assertEqual(entry["host"], "2001:db8::1")
        self.assertEqual(entry["control_url"], "https://[2001:db8::1]:8443")

    def test_mangled_sni_param_falls_back_to_host(self):
        entry = links.parse_entry(
            f"vless://{UUID}@example.com:443?security=tls&sni=bad%20name")
        self.assertEqual(entry["sni"], "example.com")


if __name__ == "__main__":
    unittest.main()
