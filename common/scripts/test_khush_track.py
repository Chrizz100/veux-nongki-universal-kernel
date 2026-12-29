#!/usr/bin/env python3
"""Der KHush-Tracker nimmt nur veroeffentlichte Versionen."""
import sys, unittest
sys.dont_write_bytecode = True
import khush_track as k


def listing(*tags):
    return "".join(f"{i:040x}\trefs/tags/{t}\n" for i, t in enumerate(tags, 1))


class TrackTests(unittest.TestCase):
    def newest(self, *tags):
        return k.newest_release(listing(*tags))[0]

    def test_order(self):
        self.assertEqual(self.newest("v0.1", "v0.2-beta.4", "v0.2-beta.10", "v0.2-beta.9"), "v0.2-beta.10")
        self.assertEqual(self.newest("v0.2-beta.4", "v0.2-rc.1"), "v0.2-rc.1")
        self.assertEqual(self.newest("v0.2", "v0.2-rc.3"), "v0.2")
        self.assertEqual(self.newest("v0.2", "v0.2.1", "v0.10-beta.1"), "v0.10-beta.1")

    def test_test_versions_are_ignored(self):
        self.assertEqual(self.newest("v0.2-beta.4", "v0.2-tests.2", "nightly", "v0.3-dev"), "v0.2-beta.4")
        with self.assertRaises(SystemExit):
            self.newest("v0.2-tests.2")

    def test_annotated_tag_points_to_the_commit(self):
        text = f"{'a' * 40}\trefs/tags/v0.3\n{'b' * 40}\trefs/tags/v0.3^{{}}\n"
        self.assertEqual(k.newest_release(text), ("v0.3", "b" * 40))


if __name__ == "__main__":
    unittest.main()
