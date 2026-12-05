"""Door camera pictures from the Siedle cloud (experimental).

The Siedle app does not get video over SIP. It asks the cloud for a video
stream of a camera and then pulls single JPEG pictures from the URL in the
answer. The app does this while a door call is active; whether the cloud
also answers without a call is not known.
"""
import logging
import threading
import time
from typing import Optional

_LOGGER = logging.getLogger(__name__)

# After a refused request, leave the cloud alone for a while
RETRY_AFTER_FAILURE = 30.0


def _describe(err: Exception) -> str:
    """Name an error without its text: HTTP errors carry the stream URL."""
    if isinstance(err, ValueError):
        return str(err)
    status = getattr(getattr(err, "response", None), "status_code", None)
    return f"{type(err).__name__} (HTTP {status})" if status else type(err).__name__


class DoorCameraStream:
    """Starts a video stream on demand and pulls pictures from it."""

    def __init__(self, api, clock=time.monotonic):
        self._api = api
        self._clock = clock
        self._lock = threading.RLock()
        self._stream: Optional[dict] = None
        self._retry_at = 0.0

    @property
    def active(self) -> bool:
        return self._stream is not None

    def fetch(self) -> Optional[bytes]:
        """Return one JPEG picture, or None if there is none right now."""
        with self._lock:
            if self._stream is None:
                if self._clock() < self._retry_at:
                    return None
                camera_id = self._api.get_camera_id()
                if not camera_id:
                    return None
                try:
                    self._stream = self._api.start_video_stream(camera_id)
                    _LOGGER.info("Door camera stream started: %s", sorted(self._stream))
                except Exception as err:
                    _LOGGER.warning("Door camera stream was refused: %s", _describe(err))
                    self._retry_at = self._clock() + RETRY_AFTER_FAILURE
                    return None
            try:
                return self._api.get_video_image(self._stream["videoSourceUrl"])
            except Exception as err:
                _LOGGER.warning("Door camera picture could not be loaded: %s", _describe(err))
                self._retry_at = self._clock() + RETRY_AFTER_FAILURE
                self.stop()
                return None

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
