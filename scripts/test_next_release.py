import unittest

from next_release import next_tag


class NextReleaseTests(unittest.TestCase):
    def test_patch_is_default(self):
        self.assertEqual(next_tag(["v0.1.0", "v0.2.0"], ["fix: repair", "docs: update"]), "v0.2.1")

    def test_minor_prefix(self):
        self.assertEqual(next_tag(["v0.1.0"], ["fix: repair", "minor: add feature"]), "v0.2.0")

    def test_major_wins(self):
        self.assertEqual(next_tag(["v0.1.0"], ["minor: add", "major: break"]), "v1.0.0")

    def test_prefix_must_start_subject(self):
        self.assertEqual(next_tag(["v1.2.3"], ["docs: mention minor: release"]), "v1.2.4")

    def test_ignores_non_semver_tags(self):
        self.assertEqual(next_tag(["v1.2.3", "v1.2.4-rc1"], ["fix: repair"]), "v1.2.4")


if __name__ == "__main__":
    unittest.main()
