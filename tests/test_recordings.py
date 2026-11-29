"""Recordings must not sit in config/www, which is served without a login."""
import importlib
import os
import tempfile
import unittest

import test_sip_forwarding  # registers the siedle_ut package

rec = importlib.import_module("siedle_ut.recordings")
const = importlib.import_module("siedle_ut.const")


def touch(path, content="x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as handle:
        handle.write(content)


class RecordingPathTest(unittest.TestCase):
    def test_default_path_is_not_public(self):
        self.assertFalse(rec.is_public_path(const.DEFAULT_RECORDING_PATH))
        self.assertNotEqual(const.DEFAULT_RECORDING_PATH, rec.LEGACY_RECORDING_PATH)

    def test_paths_below_www_are_public(self):
        for path in ("www", "www/siedle_recordings", "www/a/b/", "./www/x", "x/../www/y"):
            self.assertTrue(rec.is_public_path(path), path)
        for path in ("siedle_recordings", "media/www", "wwwx/rec", "/media/rec"):
            self.assertFalse(rec.is_public_path(path), path)

    def test_url_needs_the_api(self):
        self.assertEqual(rec.recording_url("e1", "doorbell_1.wav"),
                         "/api/siedle/recordings/e1/doorbell_1.wav")


class RecordingFileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = os.path.join(self.tmp.name, "rec", "doorbell")
        touch(os.path.join(self.dir, "doorbell_1.wav"))
        touch(os.path.join(self.tmp.name, "rec", "secret.wav"))
        touch(os.path.join(self.dir, "notes.txt"))

    def test_existing_recording_is_found(self):
        self.assertEqual(rec.recording_file(self.dir, "doorbell_1.wav"),
                         os.path.join(self.dir, "doorbell_1.wav"))

    def test_names_outside_the_directory_are_refused(self):
        for name in ("../secret.wav", "..", "sub/doorbell_1.wav",
                     os.path.join(self.tmp.name, "rec", "secret.wav")):
            self.assertIsNone(rec.recording_file(self.dir, name), name)

    def test_other_and_missing_files_are_refused(self):
        self.assertIsNone(rec.recording_file(self.dir, "notes.txt"))
        self.assertIsNone(rec.recording_file(self.dir, "missing.wav"))


class MoveRecordingsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old = os.path.join(self.tmp.name, "www", "siedle_recordings")
        self.new = os.path.join(self.tmp.name, "siedle_recordings")

    def test_files_move_and_the_old_folder_disappears(self):
        touch(os.path.join(self.old, "doorbell", "a.wav"))
        touch(os.path.join(self.old, "doorbell", "b.wav"))
        self.assertEqual(rec.move_recordings(self.old, self.new), 2)
        self.assertEqual(sorted(os.listdir(os.path.join(self.new, "doorbell"))), ["a.wav", "b.wav"])
        self.assertFalse(os.path.exists(self.old))
        self.assertTrue(os.path.isdir(os.path.join(self.tmp.name, "www")))

    def test_missing_old_folder_is_fine(self):
        self.assertEqual(rec.move_recordings(self.old, self.new), 0)
        self.assertFalse(os.path.exists(self.new))

    def test_existing_target_file_is_not_overwritten(self):
        touch(os.path.join(self.old, "doorbell", "a.wav"), "old")
        touch(os.path.join(self.new, "doorbell", "a.wav"), "new")
        self.assertEqual(rec.move_recordings(self.old, self.new), 0)
        with open(os.path.join(self.new, "doorbell", "a.wav")) as handle:
            self.assertEqual(handle.read(), "new")
        self.assertTrue(os.path.exists(os.path.join(self.old, "doorbell", "a.wav")))


if __name__ == "__main__":
    unittest.main()
