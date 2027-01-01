"""Door camera pictures from the Siedle cloud (experimental).

The Siedle app does not get video over SIP. It asks the cloud for a video
stream of a camera and then pulls single JPEG pictures from the URL in the
answer, ignoring failed attempts. The app does this while a door call is
active; whether the cloud also answers without a call is not known.
"""
import logging
import threading
import time
from typing import Optional
from urllib.parse import urlsplit

_LOGGER = logging.getLogger(__name__)

# After a refused request, leave the cloud alone for a while
RETRY_AFTER_FAILURE = 30.0
# The cloud answers 404 until the camera delivers its first picture. Home
# Assistant gives up on a picture after 10 seconds.
FIRST_PICTURE_TIMEOUT = 7.0
FIRST_PICTURE_INTERVAL = 0.25
# A stream without a picture for this long is dead
STREAM_DEAD_AFTER = 15.0


def _describe(err: Exception) -> str:
    """Name an error without its text: HTTP errors carry the stream URL."""
    if isinstance(err, ValueError):
        return str(err)
    status = getattr(getattr(err, "response", None), "status_code", None)
    return f"{type(err).__name__} (HTTP {status})" if status else type(err).__name__


class DoorCameraStream:
    """Starts a video stream on demand and pulls pictures from it."""

    def __init__(self, api, clock=time.monotonic, sleep=time.sleep):
        self._api = api
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.RLock()
        self._stream: Optional[dict] = None
        self._retry_at = 0.0
        self._renew = False
        self._started_at = 0.0
        self._last_picture_at: Optional[float] = None  # of the current stream
        self._reported = False  # missing picture, once per stream

    @property
    def active(self) -> bool:
        return self._stream is not None

    def new_ring(self) -> None:
        """Use a new stream from now on; the one from before never gets pictures.

        Only sets a flag: fetch() may hold the lock for seconds.
        """
        self._renew = True

    def fetch(self) -> Optional[bytes]:
        """Return one JPEG picture, or None if there is none right now."""
        with self._lock:
            while True:
                if self._renew:
                    self._renew = False
                    self._retry_at = 0.0
                    self.stop()
                if self._stream is None and not self._start():
                    return None
                try:
                    image = self._api.get_video_image(self._stream["videoSourceUrl"])
                except ValueError as err:
                    # Not a Siedle address, asking again does not help
                    _LOGGER.warning("Door camera picture could not be loaded: %s", _describe(err))
                    self._retry_at = self._clock() + RETRY_AFTER_FAILURE
                    self.stop()
                    return None
                except Exception as err:
                    now = self._clock()
                    waited = now - self._started_at
                    if self._last_picture_at is None and waited < FIRST_PICTURE_TIMEOUT:
                        self._sleep(FIRST_PICTURE_INTERVAL)
                        continue
                    if self._last_picture_at is None and not self._reported:
                        # Normal while nobody rings
                        self._reported = True
                        _LOGGER.info(
                            "Door camera sent no picture within %.0f s: %s", waited, _describe(err)
                        )
                    if now - (self._last_picture_at or self._started_at) > STREAM_DEAD_AFTER:
                        # The call is over; the next ring ends the pause
                        self._retry_at = now + RETRY_AFTER_FAILURE
                        self.stop()
                    return None
                if self._last_picture_at is None:
                    _LOGGER.info(
                        "Door camera: first picture after %.1f s, %d bytes",
                        self._clock() - self._started_at, len(image),
                    )
                self._last_picture_at = self._clock()
                return image

    def _start(self) -> bool:
        """Ask the cloud for a stream."""
        if self._clock() < self._retry_at:
            return False
        camera_id = self._api.get_camera_id()
        if not camera_id:
            _LOGGER.debug("Door camera: no door contact has a camera")
            return False
        try:
            self._stream = self._api.start_video_stream(camera_id)
            host = urlsplit(self._stream["videoSourceUrl"]).hostname
        except Exception as err:
            _LOGGER.warning("Door camera stream was refused: %s", _describe(err))
            self._stream = None
            self._retry_at = self._clock() + RETRY_AFTER_FAILURE
            return False
        self._started_at, self._last_picture_at = self._clock(), None
        self._reported = False
        _LOGGER.info("Door camera stream started, pictures from %s", host)
        return True

    def stop(self) -> None:
        """End the stream at the cloud."""
        with self._lock:
            stream, self._stream = self._stream, None
            if stream is None:
                return
            try:
                self._api.stop_video_stream(stream["id"])
            except Exception as err:
                _LOGGER.debug("Door camera stream could not be stopped: %s", _describe(err))
