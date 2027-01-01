"""Door camera: the app asks the cloud for a video stream and pulls single JPEGs from it."""
import asyncio
import importlib
import sys
import time
import types
import unittest
from datetime import timedelta
from unittest import mock

import test_forwarding_switch  # stubs homeassistant
import test_api_errors  # stubs requests and registers the siedle_ut package

api = test_api_errors.api
video = importlib.import_module("siedle_ut.video")


class _Camera:
    hass = None


async def _still_stream(request, image_cb, content_type, interval):
    """Like Home Assistant: the stream ends with the first missing picture."""
    while image := await image_cb():
        request.pictures.append(image)
        await asyncio.sleep(0)


test_forwarding_switch._stub("homeassistant.components.camera", Camera=_Camera, CameraEntityFeature=int,
                             async_get_still_stream=_still_stream)
sys.modules["homeassistant.core"].callback = lambda func: func
camera = importlib.import_module("siedle_ut.camera")

STREAM = {"id": "s1", "cameraId": "cam1", "videoSourceUrl": "https://sus2.siedle.com/v/s1/data"}


class ApiVideoTest(unittest.TestCase):
    def setUp(self):
        self.s = api.Siedle.__new__(api.Siedle)
        self.s._client = mock.MagicMock()
        self.s._token = None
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

    def test_an_expired_token_is_refreshed_under_the_lock(self):
        with mock.patch.object(self.s, "_ensure_fresh_token") as fresh:
            self.s.get_video_image(STREAM["videoSourceUrl"])
            self.s.stop_video_stream("s1")
        self.assertEqual(fresh.call_count, 2)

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
        self.stream = video.DoorCameraStream(self.api, clock=lambda: self.now, sleep=self.sleep)

    def sleep(self, seconds):
        self.now += seconds

    def test_first_picture_may_take_a_moment(self):
        # Seen with a real camera: HTTP 404 right after the stream was started
        answers = [RuntimeError("404")] * 4 + [b"jpeg"]
        with mock.patch.object(self.api, "get_video_image", side_effect=answers) as image:
            self.assertEqual(self.stream.fetch(), b"jpeg")
        self.assertEqual(image.call_count, 5)
        self.assertEqual(self.api.calls, ["start"])
        self.assertLess(self.now, 100 + video.FIRST_PICTURE_TIMEOUT)

    def test_a_foreign_host_is_not_asked_again(self):
        with mock.patch.object(self.api, "get_video_image", side_effect=ValueError("host")) as image:
            self.assertIsNone(self.stream.fetch())
            self.assertIsNone(self.stream.fetch())
        self.assertEqual(image.call_count, 1)
        self.assertEqual(self.api.calls, ["start", "stop"])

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

    def test_a_missing_picture_does_not_end_a_running_stream(self):
        self.stream.fetch()
        self.api.fail = {"image"}
        self.assertIsNone(self.stream.fetch())
        self.assertTrue(self.stream.active)
        self.api.fail = set()
        self.assertEqual(self.stream.fetch(), b"jpeg")
        self.assertEqual(self.api.calls.count("start"), 1)

    def test_a_ring_gets_a_new_stream_at_once(self):
        # The one opened before the ring never delivers a picture
        answers = [RuntimeError("404"), RuntimeError("404"), b"jpeg"]

        def image(_url):
            if len(answers) == 2:
                self.stream.new_ring()  # while another thread is waiting
            result = answers.pop(0)
            if isinstance(result, Exception):
                raise result
            return result

        with mock.patch.object(self.api, "get_video_image", side_effect=image):
            self.assertEqual(self.stream.fetch(), b"jpeg")
        self.assertEqual(self.api.calls, ["start", "stop", "start"])

    def test_a_ring_ends_the_pause_after_a_refusal(self):
        self.api.fail = {"start"}
        self.stream.fetch()
        self.api.fail = set()
        self.stream.new_ring()
        self.assertEqual(self.stream.fetch(), b"jpeg")

    def test_a_dead_stream_is_replaced(self):
        # e.g. the stream of the last ring, asked again during the next one
        self.stream.fetch()
        self.now += 60
        self.api.fail = {"image"}
        self.assertIsNone(self.stream.fetch())
        self.assertFalse(self.stream.active)
        self.api.fail = set()
        self.assertIsNone(self.stream.fetch())  # no new stream without a ring
        self.stream.new_ring()
        self.assertEqual(self.stream.fetch(), b"jpeg")
        self.assertEqual(self.api.calls.count("start"), 2)


class CameraEntityTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.api = FakeApi()
        self.stream = video.DoorCameraStream(self.api)

    def entity(self):
        loop = asyncio.get_running_loop()
        hass = types.SimpleNamespace(
            loop=loop,
            async_add_executor_job=lambda func, *args: loop.run_in_executor(None, func, *args),
        )
        cam = camera.SiedleDoorCamera(hass, types.SimpleNamespace(entry_id="e"), self.stream, b"idle")
        cam.hass = hass
        return cam

    async def test_stream_is_closed_after_an_aborted_request(self):
        start = self.api.start_video_stream

        def slow_start(camera_id):
            time.sleep(0.2)
            return start(camera_id)

        self.api.start_video_stream = slow_start
        with mock.patch.object(camera, "STREAM_IDLE_SECONDS", 0.05):
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(self.entity().async_camera_image(), 0.02)
            await asyncio.sleep(0.5)
        self.assertEqual(self.api.calls, ["start", "image", "stop"])
        self.assertFalse(self.stream.active)

    async def test_an_open_view_waits_for_the_ring(self):
        for target, name, value in ((video, "FIRST_PICTURE_TIMEOUT", 0), (video, "STREAM_DEAD_AFTER", -1)):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        cam = self.entity()
        cam.content_type, cam.frame_interval = "image/jpeg", 0
        request = types.SimpleNamespace(
            pictures=[], transport=mock.Mock(**{"is_closing.return_value": False}))
        idle = [b"idle", b"idle\x00"]

        async def until(condition):
            for _ in range(200):
                if condition():
                    return
                await asyncio.sleep(0.01)
            self.fail(f"timeout: {request.pictures[-3:]} {self.api.calls[-5:]}")

        def ring(entry_id="e"):
            cam._handle_ring(types.SimpleNamespace(data={"entry_id": entry_id}))

        self.api.fail = {"image"}  # nobody has rung yet: 404
        view = asyncio.create_task(cam.handle_async_mjpeg_stream(request))
        await until(lambda: "stop" in self.api.calls)
        await asyncio.sleep(0.05)
        self.assertEqual(request.pictures, idle)
        self.assertEqual(self.api.calls.count("start"), 1)  # not asked over and over

        self.api.fail = set()
        ring("other")
        await asyncio.sleep(0.05)
        self.assertEqual(request.pictures, idle)
        for _ in range(2):  # the second ring works like the first
            self.api.fail = set()
            ring()
            await until(lambda: request.pictures[-1] == b"jpeg")
            self.api.fail = {"image"}  # the call is over
            await until(lambda: request.pictures[-2:] == idle)
            starts = self.api.calls.count("start")
            await asyncio.sleep(0.05)
            self.assertEqual(self.api.calls.count("start"), starts)
            self.assertFalse(view.done())

        request.transport.is_closing.return_value = True
        ring()
        await asyncio.wait_for(view, 2)  # the browser is gone
        await cam.async_will_remove_from_hass()

    async def test_an_answered_door_call_counts_like_a_ring(self):
        cam = self.entity()
        with mock.patch.object(self.stream, "new_ring") as ring:
            for data in ({"state": "ringing_out", "data": {"door_call": True}},
                         {"state": "connected", "data": {}}):
                cam._handle_call_state(types.SimpleNamespace(data={"entry_id": "e", **data}))
            ring.assert_not_called()
            cam._handle_call_state(types.SimpleNamespace(
                data={"entry_id": "e", "state": "connected", "data": {"door_call": True}}))
            ring.assert_called_once()

    async def test_an_old_picture_is_not_returned_as_a_new_one(self):
        cam = self.entity()
        self.assertEqual(await cam.async_camera_image(), b"jpeg")
        self.api.fail = {"image"}
        self.assertEqual(await cam.async_camera_image(), b"jpeg")  # still recent
        cam._last_image_time -= timedelta(seconds=camera.STREAM_IDLE_SECONDS + 1)
        self.assertIsNone(await cam.async_camera_image())
        await cam.async_will_remove_from_hass()


if __name__ == "__main__":
    unittest.main()
