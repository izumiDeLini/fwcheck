"""Phase 3 (v0.8.3): core recommendation + version-stamp refresh."""

import unittest

from fwcheck import __version__, profile as profile_mod, ranking


def rows(*specs):
    """Synthetic ranked rows: (id, label, core, score)."""
    return [{"id": i, "label": label, "core": core, "score": score,
             "verdict": ranking.verdict_for(score), "note": ""}
            for i, label, core, score in specs]


class CoreRecommendation(unittest.TestCase):
    def test_reality_top_recommends_xray(self):
        rec = ranking.recommend_core(rows(
            ("vless-reality-grpc", "VLESS + REALITY (gRPC)", "xray", 90),
            ("vless-reality-xhttp", "VLESS + REALITY (XHTTP)", "xray", 90),
            ("vless-reality-tcp", "VLESS + REALITY (TCP)", "both", 90),
            ("shadowsocks", "Shadowsocks 2022", "both", 67),
        ))
        self.assertEqual(rec["core"], "xray")
        self.assertIn("Best core for you: Xray", rec["line"])
        self.assertIn("sing-box", rec["reason"])

    def test_hysteria2_top_recommends_sing_box(self):
        rec = ranking.recommend_core(rows(
            ("hysteria2", "Hysteria2", "sing-box", 50),
            ("shadowsocks", "Shadowsocks 2022", "both", 40),
        ))
        self.assertEqual(rec["core"], "sing-box")

    def test_shadowsocks_top_is_either(self):
        rec = ranking.recommend_core(rows(
            ("shadowsocks", "Shadowsocks 2022", "both", 69),
            ("shadowtls", "ShadowTLS", "sing-box", 55),
        ))
        self.assertEqual(rec["core"], "either")
        self.assertIn("decide", rec["reason"])

    def test_amneziawg_top_is_app_note(self):
        rec = ranking.recommend_core(rows(
            ("amneziawg", "AmneziaWG", "app", 50),
            ("wireguard", "WireGuard", "both", 40),
        ))
        self.assertEqual(rec["core"], "app")
        self.assertIn("neither", rec["line"])

    def test_nothing_measured_no_recommendation(self):
        self.assertIsNone(ranking.recommend_core(rows(
            ("hysteria2", "Hysteria2", "sing-box", None))))

    def test_render_shows_core_tags_and_line(self):
        text = ranking.render_ranking(rows(
            ("vless-reality-grpc", "VLESS + REALITY (gRPC)", "xray", 90),
            ("hysteria2", "Hysteria2", "sing-box", 30),
        ))
        self.assertIn("[Xray]", text)
        self.assertIn("[sing-box]", text)
        self.assertIn("Best for you: VLESS + REALITY (gRPC)", text)
        self.assertIn("Best core for you: Xray", text)

    def test_every_method_has_a_core(self):
        for mid, _label, _scorer, _note, _loss, core, *_rest in ranking.METHODS:
            self.assertIn(core, ("xray", "sing-box", "both", "app"), mid)


class VersionStamp(unittest.TestCase):
    def test_touch_refreshes_version_keeps_created_at(self):
        prof = {"tool": {"name": "fwcheck", "version": "0.8.1"},
                "created_at": "2026-12-14T15:06:00+01:00"}
        profile_mod.touch(prof)
        self.assertEqual(prof["tool"]["version"], __version__)
        self.assertEqual(prof["created_at"], "2026-12-14T15:06:00+01:00")
        self.assertIn("updated_at", prof)


if __name__ == "__main__":
    unittest.main()
