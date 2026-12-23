"""One doorbell press reaches us as a push (FCM) and as a SIP call.

Both have to count as one ring. While SIP is connected it stays in charge, it
knows the caller; the push only steps in when no call follows. All methods run
in the event loop.
"""
from typing import Callable, Optional

# The push arrives one to two seconds before the call
WAIT_FOR_SIP = 5.0
# A push and a call further apart than this are two rings
SAME_RING = 15.0


class RingMerger:
    """Reports a ring once, whichever way it arrives first."""

    def __init__(self, loop, sip_ready: Callable[[], bool]):
        self._loop = loop
        self._sip_ready = sip_ready
        self._waiting = None  # timer of a push that waits for its call
        # Time of the last ring reported one way whose counterpart is missing
        self._sip_at: Optional[float] = None
        self._push_at: Optional[float] = None

    @staticmethod
    def _same_ring(at: Optional[float], other: float) -> bool:
        return at is not None and abs(other - at) < SAME_RING

    def sip(self, fire: Callable[[], None]) -> None:
        """A doorbell call came in."""
        if self._waiting:
            self._waiting.cancel()
            self._waiting = None
        elif self._same_ring(self._push_at, self._loop.time()):
            self._push_at = None
            return
        else:
            self._sip_at = self._loop.time()
        fire()

    def push(self, fire: Callable[[], None], age: float = 0) -> None:
        """A doorbell push came in that was sent age seconds ago."""
        if self._same_ring(self._sip_at, self._loop.time() - age):
            self._sip_at = None
            return
        if self._waiting:
            return
        if self._sip_ready():
            self._waiting = self._loop.call_later(WAIT_FOR_SIP, self._report_push, fire)
        else:
            self._report_push(fire)

    def _report_push(self, fire: Callable[[], None]) -> None:
        self._waiting = None
        self._push_at = self._loop.time()
        fire()

    def close(self) -> None:
        """Forget a waiting push (entry unload)."""
        if self._waiting:
            self._waiting.cancel()
            self._waiting = None
