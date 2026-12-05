"""Door camera: the app asks the cloud for a video stream and pulls single JPEGs from it."""
import importlib
import unittest
from unittest import mock

import test_api_errors  # stubs requests and registers the siedle_ut package

api = test_api_errors.api
video = importlib.import_module("siedle_ut.video")

STREAM = {"id": "s1", "cameraId": "cam1", "videoSourceUrl": "https://sus2.siedle.com/v/s1/data"}


class ApiVideoTest(unittest.TestCase):
    def setUp(self):
        self.s = api.Siedle.__new__(api.Siedle)
        self.s._client = mock.MagicMock()
        self.s._contacts = [
            {"id": "p1", "type": "PHONE", "camera": {"id": "phonecam"}},
            {"id": "d1", "type": "DOOR", "camera": None},
            {"id": "d2", "type": "DOOR", "camera": {"id": "cam1"}},
        ]

    def test_camera_id_is_the_first_door_camera(self):
        self.assertEqual(self.s.get_camera_id(), "cam1")
        self.s._contacts = self.s._contacts[:2]
        self.assertIsNone(self.s.get_camera_id())

    def test_start_posts_the_camera_id(self):
        ok = mock.MagicMock(text="{}")
        ok.json.return_value = STREAM
        self.s._client.post.return_value = ok
        self.assertEqual(self.s.start_video_stream("cam1"), STREAM)
        url = self.s._client.post.call_args.args[0]
        self.assertTrue(url.endswith("/api/endpoint/v1/endpoint/videostreams"))
        self.assertEqual(self.s._client.post.call_args.kwargs["json"], {"cameraId": "cam1"})

    def test_image_is_fetched_from_the_stream_url(self):
        self.s._client.get.return_value = mock.MagicMock(content=b"\xff\xd8jpeg")
        self.assertEqual(self.s.get_video_image(STREAM["videoSourceUrl"]), b"\xff\xd8jpeg")
        self.assertEqual(self.s._client.get.call_args.args[0], STREAM["videoSourceUrl"])

    def test_the_token_only_goes_to_siedle_over_https(self):
        for url in ("http://sus2.siedle.com/v/s1/data", "https://sus.example/v/s1/data",
                    "https://siedle.com.evil.example/x", "https://evilsiedle.com/x",
                    "https://sus2.siedle.com@evil.example/x", "file:///etc/passwd", ""):
            with self.assertRaises(ValueError, msg=url):
                self.s.get_video_image(url)
        self.s._client.get.assert_not_called()
        self.s.get_video_image("https://video.siedle.com/x")
        self.s._client.get.assert_called_once()

    def test_stop_deletes_the_stream(self):
        self.s.stop_video_stream("s1")
        url = self.s._client.delete.call_args.args[0]
        self.assertTrue(url.endswith("/api/endpoint/v1/endpoint/videostreams/s1"))


class FakeApi:
    def __init__(self, camera_id="cam1"):
        self.camera_id = camera_id
        self.calls = []
        self.fail = set()

    def _do(self, name, result=None):
        self.calls.append(name)
        if name in self.fail:
            raise RuntimeError(name)
        return result

    def get_camera_id(self):
        return self.camera_id

    def start_video_stream(self, camera_id):
        return self._do("start", dict(STREAM))

    def get_video_image(self, url):
        return self._do("image", b"jpeg")

    def stop_video_stream(self, stream_id):
        return self._do("stop")


class DoorCameraStreamTest(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.api = FakeApi()
        self.stream = video.DoorCameraStream(self.api, clock=lambda: self.now)

    def test_stream_is_started_once_and_reused(self):
        self.assertEqual(self.stream.fetch(), b"jpeg")
        self.assertEqual(self.stream.fetch(), b"jpeg")
        self.assertEqual(self.api.calls, ["start", "image", "image"])
        self.assertTrue(self.stream.active)

    def test_stop_ends_the_stream_at_the_cloud(self):
        self.stream.fetch()
        self.stream.stop()
        self.stream.stop()
        self.assertEqual(self.api.calls, ["start", "image", "stop"])
        self.assertFalse(self.stream.active)

    def test_without_a_camera_the_cloud_is_never_asked(self):
        self.api.camera_id = None
        self.assertIsNone(self.stream.fetch())
        self.assertEqual(self.api.calls, [])

    def test_refused_start_is_not_retried_at_once(self):
        self.api.fail = {"start"}
        self.assertIsNone(self.stream.fetch())
        self.assertIsNone(self.stream.fetch())
        self.assertEqual(self.api.calls, ["start"])
        self.now += video.RETRY_AFTER_FAILURE + 1
        self.api.fail = set()
        self.assertEqual(self.stream.fetch(), b"jpeg")

    def test_log_does_not_contain_the_text_of_http_errors(self):
        err = RuntimeError("404 for url: https://sus2.siedle.com/v/secret")
        err.response = mock.Mock(status_code=404)
        self.assertEqual(video._describe(err), "RuntimeError (HTTP 404)")
        self.assertEqual(video._describe(RuntimeError("secret")), "RuntimeError")

    def test_failed_image_closes_the_stream(self):
        self.stream.fetch()
        self.api.fail = {"image"}
        self.assertIsNone(self.stream.fetch())
        self.assertEqual(self.api.calls, ["start", "image", "image", "stop"])
        self.assertFalse(self.stream.active)


if __name__ == "__main__":
    unittest.main()
