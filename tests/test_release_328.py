"""Doorbell pushes (FCM) and their merge with SIP, fixed in 3.2.8."""
import importlib
import json
import os
import tempfile
import time
import types
import unittest
from unittest import mock

from test_release_319 import _stub_homeassistant

_stub_homeassistant()
fcm = importlib.import_module("siedle_ut.fcm_handler")


def push(pid, sent=None, **data):
    data = data or {"type": "CALL", "tfcallid": pid, "sustimestamp": "2026-12-23T08:21:24Z"}
    return types.SimpleNamespace(
        persistent_id=pid, sent=int((time.time() if sent is None else sent) * 1000),
        app_data=[types.SimpleNamespace(key=k, value=v) for k, v in data.items()], raw_data=None)


class PushTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        hass = mock.MagicMock()
        hass.config.path = lambda *parts: os.path.join(tmp.name, parts[-1])
        self.rings, self.events = [], []
        hass.loop.call_soon_threadsafe = lambda func, *args: func(*args)
        hass.bus.async_fire = lambda name, data: self.events.append(name)
        self.handler = fcm.SiedleFCMHandler(
            hass=hass, entry_id="e1", access_token="t", on_ring=lambda fire, age: (self.rings.append(age), fire()))
        self.handler._client = types.SimpleNamespace(persistent_ids=[])

    def receive(self, message):
        self.handler._client.persistent_ids.append(message.persistent_id)  # done by the library
        self.handler._on_raw_message(message, "client")

    def test_a_plain_android_push_rings(self):
        self.receive(push("p1"))
        self.assertEqual(len(self.rings), 1)
        self.assertLess(self.rings[0], 1)  # the age of the push
        self.assertEqual(self.events, ["siedle_doorbell", "siedle_event"])

    def test_a_push_delivered_late_does_not_ring(self):
        self.receive(push("p1", sent=time.time() - 3600))
        self.assertEqual((self.rings, self.events), ([], []))

    def test_other_pushes_are_no_ring(self):
        self.receive(push("p1", type="CANCEL_CALL", tfcallid="x"))
        self.assertEqual((self.rings, self.events), ([], ["siedle_call_ended"]))

    def test_received_ids_survive_a_restart(self):
        for n in range(150):
            self.receive(push(f"p{n}", sent=0))
        ids = self.handler._load_received_ids()
        self.assertEqual((len(ids), ids[-1]), (100, "p149"))
        with open(self.handler._received_ids_file, "w") as handle:
            handle.write("{")
        self.assertEqual(self.handler._load_received_ids(), [])


class LoginTest(unittest.TestCase):
    def test_every_received_id_is_acknowledged(self):
        try:
            transport = importlib.import_module("siedle_ut.fcm_transport")
        except ImportError:
            self.skipTest("fcm-receiver is not installed")
        client = transport.SafeFCMClient()
        client.android_id, client.security_token = 1, 2
        client.persistent_ids = ["id-one", "id-two", "id-three"]
        packet = client._build_login_request_packet()
        for pid in client.persistent_ids:
            self.assertIn(pid.encode(), packet)


class FakeLoop:
    def __init__(self):
        self.now, self.timers = 100.0, []

    def time(self):
        return self.now

    def call_later(self, delay, func, *args):
        handle = mock.Mock(when=self.now + delay, func=lambda: func(*args), cancelled=False)
        handle.cancel = lambda: setattr(handle, "cancelled", True)
        self.timers.append(handle)
        return handle

    def advance(self, seconds):
        self.now += seconds
        due = [t for t in self.timers if t.when <= self.now and not t.cancelled]
        self.timers = [t for t in self.timers if t not in due]
        for timer in due:
            timer.func()


class RingMergeTest(unittest.TestCase):
    def setUp(self):
        self.ringing = importlib.import_module("siedle_ut.ringing")
        self.loop, self.sip_ready, self.fired = FakeLoop(), True, []
        self.merger = self.ringing.RingMerger(self.loop, lambda: self.sip_ready)

    def fcm(self):
        self.merger.push(lambda: self.fired.append("fcm"))

    def sip(self):
        self.merger.sip(lambda: self.fired.append("sip"))

    def test_push_before_sip_is_one_ring(self):
        self.fcm(); self.loop.advance(2); self.sip(); self.loop.advance(60)
        self.assertEqual(self.fired, ["sip"])

    def test_push_after_sip_is_one_ring(self):
        self.sip(); self.loop.advance(2); self.fcm(); self.loop.advance(60)
        self.assertEqual(self.fired, ["sip"])

    def test_push_delivered_late_belongs_to_the_call_of_its_time(self):
        self.sip(); self.loop.advance(40)
        self.merger.push(lambda: self.fired.append("fcm"), 41)  # sent just before the call
        self.loop.advance(60)
        self.assertEqual(self.fired, ["sip"])

    def test_push_alone_rings_after_a_short_wait(self):
        self.fcm(); self.loop.advance(1)
        self.assertEqual(self.fired, [])
        self.loop.advance(self.ringing.WAIT_FOR_SIP)
        self.assertEqual(self.fired, ["fcm"])
        self.sip()  # late, but the same ring
        self.assertEqual(self.fired, ["fcm"])

    def test_without_sip_the_push_rings_at_once(self):
        self.sip_ready = False
        self.fcm()
        self.assertEqual(self.fired, ["fcm"])

    def test_every_press_counts(self):
        # Siedle sends one push per ten minutes, SIP reports each press
        self.fcm(); self.loop.advance(2); self.sip()
        self.loop.advance(8); self.sip(); self.loop.advance(60); self.sip()
        self.assertEqual(self.fired, ["sip"] * 3)

    def test_nothing_rings_after_close(self):
        self.fcm(); self.merger.close(); self.loop.advance(60)
        self.assertEqual(self.fired, [])


if __name__ == "__main__":
    unittest.main()
