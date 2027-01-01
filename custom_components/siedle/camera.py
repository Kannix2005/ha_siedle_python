"""Siedle door camera (experimental).

The pictures come from the video stream endpoint of the Siedle cloud, see
video.py. Not tested with a real door camera yet.
"""
import asyncio
import logging
import os
from datetime import datetime, timedelta

from homeassistant.components.camera import (
    Camera,
    CameraEntityFeature,
    async_get_still_stream,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import DOMAIN, CONF_RECORDING_PATH, DEFAULT_RECORDING_PATH
from .video import DoorCameraStream

# End the cloud stream when nobody has asked for a picture for this long
STREAM_IDLE_SECONDS = 30
# How often a waiting view checks whether the browser is still there
VIEW_CHECK_SECONDS = 30

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Siedle camera platform."""
    # Only add camera if we have an API instance
    data = hass.data.get(DOMAIN, {}).get(entry.entry_id, {})
    if not data:
        return

    def load_idle_picture() -> bytes:
        with open(os.path.join(os.path.dirname(__file__), "static", "no_call.jpg"), "rb") as file:
            return file.read()

    idle_picture = await hass.async_add_executor_job(load_idle_picture)
    async_add_entities(
        [SiedleDoorCamera(hass, entry, DoorCameraStream(data["api"]), idle_picture)], True
    )


class SiedleDoorCamera(Camera):
    """Siedle door station camera entity.
    
    Pulls pictures from the Siedle cloud while somebody looks at the camera
    and keeps the last one for a short while.
    """

    _attr_has_entity_name = True
    _attr_name = "Türstation Kamera"
    _attr_supported_features = CameraEntityFeature(0)
    _attr_brand = "Siedle"
    _attr_model = "SUS2"

    def __init__(
        self, hass: HomeAssistant, entry: ConfigEntry, stream: DoorCameraStream, idle_picture: bytes
    ) -> None:
        """Initialize camera."""
        super().__init__()
        self._hass = hass
        self._entry = entry
        self._attr_unique_id = f"{entry.entry_id}_camera"
        self._last_image: bytes | None = None
        self._last_image_time: datetime | None = None
        self._stream = stream
        self._idle_picture = idle_picture
        self._idle_handle = None
        self._ring = asyncio.Event()

    async def async_added_to_hass(self) -> None:
        """Listen for the doorbell."""
        await super().async_added_to_hass()
        self.async_on_remove(
            self.hass.bus.async_listen(f"{DOMAIN}_doorbell", self._handle_ring)
        )
        self.async_on_remove(
            self.hass.bus.async_listen(f"{DOMAIN}_call_state", self._handle_call_state)
        )

    @callback
    def _handle_ring(self, event) -> None:
        """Get a new stream and wake up every open view."""
        if event.data.get("entry_id") != self._entry.entry_id:
            return
        self._stream.new_ring()
        self._ring.set()
        self._ring = asyncio.Event()

    @callback
    def _handle_call_state(self, event) -> None:
        """A door station that answered siedle.call_door sends pictures, too."""
        if event.data.get("state") == "connected" and event.data.get("data", {}).get("door_call"):
            self._handle_ring(event)

    async def handle_async_mjpeg_stream(self, request):
        """Serve live pictures to an open view.

        There are pictures only during a call. Home Assistant ends the stream
        with the first missing one, and the view then stays on "connecting"
        until it is opened again. So show a neutral picture and wait for the
        next ring instead; the last visitor must not look live either.
        """
        # Browsers show the last but one frame, and Home Assistant skips equal
        # ones: send it twice, different in a byte behind the end of the JPEG.
        pending = [self._idle_picture, self._idle_picture + b"\x00"]
        asking, live = True, False

        async def wait(ring: asyncio.Event, seconds: float) -> bool:
            """Wait for a ring; False if the browser is gone."""
            try:
                await asyncio.wait_for(ring.wait(), seconds)
            except (TimeoutError, asyncio.TimeoutError):
                pass
            return not (request.transport is None or request.transport.is_closing())

        async def next_picture() -> bytes | None:
            nonlocal asking, live
            while True:
                if pending:
                    return pending.pop(0)
                ring = self._ring
                if asking:
                    image = await self._async_fetch()
                    if image:
                        live = True
                        return image
                    if self._stream.active:
                        if not await wait(ring, 1):
                            return None
                        continue
                    asking = False
                    if live:
                        live = False
                        pending.extend([self._idle_picture, self._idle_picture + b"\x00"])
                        continue
                if not await wait(ring, VIEW_CHECK_SECONDS):
                    return None
                asking = ring.is_set() or self._stream.active

        return await async_get_still_stream(
            request, next_picture, self.content_type, self.frame_interval
        )

    @property
    def is_on(self) -> bool:
        """Return if camera is enabled."""
        return True

    @property
    def is_streaming(self) -> bool:
        """Return if a cloud video stream is open."""
        return self._stream.active

    @property
    def extra_state_attributes(self) -> dict:
        """Return extra state attributes."""
        attrs = {}
        if self._last_image_time:
            attrs["last_snapshot"] = self._last_image_time.isoformat()
        return attrs

    async def async_camera_image(
        self, width: int | None = None, height: int | None = None
    ) -> bytes | None:
        """Return a fresh picture from the door camera, or a recent one."""
        image = await self._async_fetch()
        if image:
            return image
        if (self._last_image_time is None
                or datetime.now() - self._last_image_time > timedelta(seconds=STREAM_IDLE_SECONDS)):
            # Do not pass the previous visitor off as the current picture
            return None
        return self._last_image

    async def _async_fetch(self) -> bytes | None:
        """Return a fresh picture from the cloud, or None."""
        try:
            image = await self.hass.async_add_executor_job(self._stream.fetch)
        finally:
            # Also after an aborted request: the job goes on and may still
            # open the stream.
            if self._idle_handle:
                self._idle_handle.cancel()
            self._idle_handle = self.hass.loop.call_later(STREAM_IDLE_SECONDS, self._stop_stream)
        if image:
            self._last_image = image
            self._last_image_time = datetime.now()
        return image

    def _stop_stream(self) -> None:
        self._idle_handle = None
        self.hass.async_add_executor_job(self._stream.stop)

    async def async_will_remove_from_hass(self) -> None:
        """End the cloud stream when the entity goes away."""
        if self._idle_handle:
            self._idle_handle.cancel()
            self._idle_handle = None
        await self.hass.async_add_executor_job(self._stream.stop)

    def set_snapshot(self, image_data: bytes) -> None:
        """Update camera with new snapshot image (called from SIP manager)."""
        self._last_image = image_data
        self._last_image_time = datetime.now()
        self.schedule_update_ha_state()

    async def async_update(self) -> None:
        """Update camera state — currently a no-op (passive entity)."""
        pass
