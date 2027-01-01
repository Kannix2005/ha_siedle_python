"""Regression tests for the 3.2.7 fixes."""
import importlib
import json
import logging
import os
import re
import struct
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

import test_forwarding_switch  # stubs homeassistant
from test_sip_forwarding import sm, rh, FakeSocket, hdr, response, SDP, CHALLENGE
from test_api_errors import api
from test_release_326 import in_dialog, invite, manager

DOORS = [
    {"id": "front", "type": "DOOR", "phone": {"callNumber": "1887"}},
    {"id": "back", "type": "DOOR", "phone": {"callNumber": 1888}},
]


def wait_for(condition):
    end = time.monotonic() + 2
    while not condition() and time.monotonic() < end:
        time.sleep(0.005)
    return condition()


def starts(messages):
    return [m.split("\r\n")[0] for m in messages]


def with_phone(targets="11,12", **kwargs):
    cfg = sm.SipConfig(host="192.168.178.1", port=5060, username="t", password="p",
                       display_name="Siedle Türstation")
    mgr = manager(external_config=cfg, forward_to_number=targets, forward_timeout=0, **kwargs)
    ext = sm.SipConnection(cfg, "External-SIP")
    ext._socket, ext._local_ip, ext._registered = FakeSocket(), "192.168.178.26", True
    mgr._external_conn = ext
    mgr._siedle_conn._registered = True
    mgr.rtp_bridge = mock.MagicMock(local_port_a=30000, local_port_b=30002, _running=False)
    mgr.rtp_bridge.setup.return_value = (30000, 30002)
    mgr.rtp_bridge.stun_discover_external_port.return_value = (None, None)
    mgr.rtp_bridge.start_recording.return_value = "/rec/doorbell/doorbell_x.wav"
    return mgr, mgr._siedle_conn._socket.sent, ext._socket.sent


class DtmfDoorChoiceTest(unittest.TestCase):
    """A key press opens the door that rang, never just the first one."""

    def press(self, caller, doors=DOORS):
        mgr = manager(dtmf_enabled=True, dtmf_door_code="#")
        mgr.siedle_api = mock.Mock()
        mgr.siedle_api.get_contacts.return_value = doors
        done = []
        msg = invite("a")
        msg.headers["From"] = f"<sip:{caller}@10.0.0.1>;tag=door"
        msg.header_list = [(k, msg.headers["From"] if k == "From" else v) for k, v in msg.header_list]
        mgr._handle_siedle_message(msg)
        with mock.patch.object(mgr, "_run_dtmf_action", side_effect=lambda *args: (
                sm.SipCallManager._run_dtmf_action(mgr, *args), done.append(True))):
            mgr._execute_dtmf_action("open_door", "#")
            self.assertTrue(wait_for(lambda: done))
        return mgr.siedle_api.openDoor

    def test_the_ringing_door_is_opened(self):
        self.press("1888").assert_called_once_with("back")
        self.press("1887").assert_called_once_with("front")

    def test_a_single_door_needs_no_match(self):
        self.press("999", DOORS[:1]).assert_called_once_with("front")

    def test_no_door_is_opened_if_it_is_unclear_which_one_rang(self):
        self.press("999").assert_not_called()

    def test_a_door_added_later_is_not_mistaken_for_the_known_one(self):
        mgr = manager()
        mgr.siedle_api = mock.Mock()
        mgr.siedle_api.get_contacts.return_value = DOORS[:1]
        call = sm.SipCall(call_id="a", from_uri="<sip:1888@10.0.0.1>;tag=x", to_uri="", from_tag="x",
                          invite_data=b"INVITE")

        def refresh():
            mgr.siedle_api.get_contacts.return_value = DOORS
            return True

        mgr.siedle_api.refresh_contacts.side_effect = refresh
        self.assertEqual(mgr._door_contact_id(call), "back")
        # Without a current list nothing may be opened on a guess
        mgr.siedle_api.get_contacts.return_value = DOORS[:1]
        mgr.siedle_api.refresh_contacts.side_effect = lambda: False
        with self.assertRaises(ValueError):
            mgr._door_contact_id(call)

    def test_no_event_for_an_action_that_failed(self):
        mgr = manager()
        mgr.siedle_api = mock.Mock()
        mgr.siedle_api.openDoor.side_effect = RuntimeError("403")
        mgr.siedle_api.get_contacts.return_value = DOORS[:1]
        done = []
        mgr.set_on_dtmf_action(lambda action, code: done.append(action))
        mgr._run_dtmf_action("open_door", "#", None)
        self.assertEqual(done, [])

    def test_opening_does_not_hold_up_the_audio_thread(self):
        mgr = manager(dtmf_enabled=True, dtmf_door_code="#")
        release = threading.Event()
        mgr.siedle_api = mock.Mock()
        mgr.siedle_api.get_contacts.return_value = DOORS[:1]
        mgr.siedle_api.openDoor.side_effect = lambda contact: release.wait(2)
        started = time.monotonic()
        mgr._execute_dtmf_action("open_door", "#")
        self.assertLess(time.monotonic() - started, 0.5)
        release.set()

    def test_history_learns_that_the_door_was_opened(self):
        mgr = manager()
        mgr.siedle_api = mock.Mock()
        mgr.siedle_api.get_contacts.return_value = DOORS
        states = []
        mgr.set_on_call_state_change(lambda state, data: states.append(data))
        mgr._handle_siedle_message(invite("a"))
        mgr._execute_dtmf_action("open_door", "#")
        self.assertTrue(wait_for(lambda: mgr._dtmf_door_opened))
        mgr._end_call()
        self.assertTrue(states[-1]["dtmf_door_opened"])
        mgr._handle_siedle_message(invite("b"))
        mgr._end_call()
        self.assertNotIn("dtmf_door_opened", states[-1])


class DtmfKeyTest(unittest.TestCase):
    def feed(self, detector, event, timestamp, copies=3):
        for seq in range(copies):  # the end packet is sent three times
            raw = struct.pack("!BBHII", 0x80, 101, seq, timestamp, 1) + bytes([event, 0x8A, 0, 160])
            detector.process_rtp(rh.RtpPacket.parse(raw))

    def test_each_key_press_counts_once(self):
        digits = []
        det = rh.DtmfDetector(on_digit=digits.append)
        self.addCleanup(det.reset)
        for event, timestamp in ((1, 1000), (1, 2000), (2, 3000), (1, 4000)):
            self.feed(det, event, timestamp)
        self.assertEqual(digits, ["1", "1", "2", "1"])

    def actions(self, keys, door, light):
        mgr = manager(dtmf_enabled=True, dtmf_door_code=door, dtmf_light_code=light)
        mgr.rtp_bridge = rh.RtpBridge()
        mgr._setup_dtmf_detection()
        self.addCleanup(mgr.rtp_bridge._dtmf_detector.reset)
        with mock.patch.object(mgr, "_execute_dtmf_action") as run:
            for key in keys:
                mgr.rtp_bridge.inject_dtmf_digit(key)
            before_pause = [c.args[0] for c in run.call_args_list]
            mgr.rtp_bridge._dtmf_detector._on_timeout()
            return before_pause, [c.args[0] for c in run.call_args_list]

    def test_a_complete_code_acts_at_once_and_only_once(self):
        self.assertEqual(self.actions("1234", "1234", "*"), (["open_door"], ["open_door"]))

    def test_a_code_inside_the_other_waits_for_the_pause(self):
        self.assertEqual(self.actions("12", "123", "12"), ([], ["toggle_light"]))
        self.assertEqual(self.actions("123", "123", "12"), (["open_door"], ["open_door"]))


class ForwardingTest(unittest.TestCase):
    def test_busy_target_leads_to_the_next_one(self):
        mgr, siedle, phone = with_phone()
        mgr._handle_siedle_message(invite("a"))
        mgr._handle_external_message(response(phone[0], 486, "Busy Here"))
        self.assertEqual([m.split()[0] + " " + m.split()[1].split("@")[0] for m in phone],
                         ["INVITE sip:11", "ACK sip:11", "INVITE sip:12"])
        self.assertIsNotNone(mgr._siedle_call)
        mgr._handle_external_message(response(phone[2], 486, "Busy Here"))
        self.assertIsNone(mgr._siedle_call)
        self.assertEqual(len(phone), 4)

    def test_ringing_door_call_gets_a_final_answer(self):
        mgr, siedle, phone = with_phone("11")
        mgr._handle_siedle_message(invite("a"))
        mgr._handle_external_message(response(phone[0], 486, "Busy Here"))
        self.assertEqual(starts(siedle)[-1], "SIP/2.0 480 Temporarily Unavailable")
        self.assertEqual(hdr(siedle[-1], "CSeq"), "1 INVITE")

    def test_a_replaced_call_is_finished_before_the_next(self):
        mgr, siedle, _ = with_phone("")
        mgr._handle_siedle_message(invite("a"))
        mgr._handle_siedle_message(invite("b"))
        final = [m for m in siedle if m.startswith("SIP/2.0 4")]
        self.assertEqual([hdr(m, "Call-ID") for m in final], ["a"])

    def test_cancel_gets_only_487(self):
        mgr, siedle, _ = with_phone("")
        mgr._handle_siedle_message(invite("a"))
        mgr._handle_siedle_message(in_dialog("CANCEL", "a"))
        self.assertEqual(starts(siedle)[-2:], ["SIP/2.0 200 OK", "SIP/2.0 487 Request Terminated"])

    def test_recording_end_keeps_the_conversation(self):
        mgr, _, phone = with_phone("11", recording_enabled=True, recording_path="/rec/doorbell")
        states = []
        mgr.set_on_call_state_change(lambda state, data: states.append((state, data)))
        mgr._handle_siedle_message(invite("a"))
        mgr._handle_external_message(response(phone[0], 200, "OK", body=SDP))
        self.assertEqual(mgr.state, sm.CallState.CONNECTED)
        # RtpBridge calls whatever was registered last when the time is up
        mgr.rtp_bridge.set_on_recording_stopped.assert_called_with(None)
        self.assertEqual(states[-1][1]["recording_file"], "/rec/doorbell/doorbell_x.wav")
        mgr._end_call()
        self.assertIsNone(mgr._current_recording_file)


class DoorCallTest(unittest.TestCase):
    def setUp(self):
        self.mgr, self.siedle, self.phone = with_phone("11")
        self.mgr.call_door("1887")
        self.invite = self.siedle[0]

    def answer(self, code, text="X", to=None, **kwargs):
        self.mgr._handle_siedle_message(response(to or self.invite, code, text, **kwargs))

    def test_hangup_while_ringing_cancels_at_the_door(self):
        self.mgr.hangup()
        self.assertTrue(self.siedle[-1].startswith("CANCEL sip:1887@"))
        self.assertEqual(hdr(self.siedle[-1], "Call-ID"), hdr(self.invite, "Call-ID"))
        # The door picked up at the same moment: finish that call as well
        self.answer(200, "OK", body=SDP)
        self.assertEqual([m.split()[0] for m in self.siedle[2:]], ["ACK", "BYE"])
        self.assertEqual(self.mgr.state, sm.CallState.IDLE)

    def test_rejection_is_acknowledged_without_cancel(self):
        self.answer(486, "Busy Here")
        self.assertEqual([m.split()[0] for m in self.siedle], ["INVITE", "ACK"])
        self.assertEqual(self.mgr.state, sm.CallState.IDLE)

    def test_repeated_200_rings_the_phone_only_once(self):
        self.answer(200, "OK", body=SDP)
        self.answer(200, "OK", body=SDP)
        self.assertEqual([m.split()[0] for m in self.siedle], ["INVITE", "ACK", "ACK"])
        self.assertEqual([m.split()[0] for m in self.phone], ["INVITE"])

    def test_forwarding_keeps_the_negotiated_audio_port(self):
        self.answer(200, "OK", body=SDP)
        self.mgr.rtp_bridge.setup.assert_called_once_with(None, None)
        self.assertIn("m=audio 30002 ", self.phone[0])

    def test_phone_that_rejects_ends_the_door_call_even_with_auto_answer(self):
        self.mgr.auto_answer = True
        self.answer(200, "OK", body=SDP)
        self.mgr._handle_external_message(response(self.phone[0], 486, "Busy Here"))
        self.mgr.rtp_bridge.setup.assert_called_once_with(None, None)
        self.assertTrue(self.siedle[-1].startswith("BYE "))


class DoorCallLoginTest(unittest.TestCase):
    """#29: the server asks for credentials, audio is offered like for a doorbell call."""

    KEY = "inline:" + "A" * 40
    SAVP = ("v=0\r\nc=IN IP4 4.184.239.221\r\nm=audio 16032 RTP/SAVP 8 101\r\n"
            f"a=crypto:1 AES_CM_128_HMAC_SHA1_80 {KEY}\r\n")
    PROXY = ('Proxy-Authenticate: Digest realm="siedle", nonce="N1"',)

    def setUp(self):
        self.mgr, self.siedle, self.phone = with_phone("11")
        self.mgr.rtp_bridge.stun_discover_external_port.return_value = ("84.1.2.3", 41000)
        self.mgr.call_door("1887")

    def feed(self, request, code, **kwargs):
        self.mgr._handle_siedle_message(response(request, code, "X", **kwargs))

    def methods(self, messages):
        return [m.split()[0] for m in messages]

    def test_407_is_answered_once_with_credentials(self):
        first = self.siedle[0]
        self.feed(first, 407, extra=self.PROXY)
        self.assertEqual(self.methods(self.siedle), ["INVITE", "ACK", "INVITE"])
        second = self.siedle[2]
        self.assertIn('nonce="N1"', hdr(second, "Proxy-Authorization"))
        self.assertEqual(hdr(second, "Call-ID"), hdr(first, "Call-ID"))
        self.assertEqual((hdr(first, "CSeq"), hdr(second, "CSeq")), ("1 INVITE", "2 INVITE"))
        self.assertEqual(self.mgr.state, sm.CallState.RINGING_OUT)
        # A repeated 407 to the first INVITE is only acknowledged
        self.feed(first, 407, extra=self.PROXY)
        self.assertEqual(self.methods(self.siedle)[3:], ["ACK"])
        # Rejected credentials end the call instead of looping
        self.feed(second, 407, extra=self.PROXY)
        self.assertEqual(self.methods(self.siedle)[4:], ["ACK"])
        self.assertEqual(self.mgr.state, sm.CallState.IDLE)

    def test_hangup_after_the_login_cancels_the_second_invite(self):
        self.feed(self.siedle[0], 407, extra=self.PROXY)
        self.mgr.hangup()
        self.assertTrue(self.siedle[-1].startswith("CANCEL "))
        self.assertEqual(hdr(self.siedle[-1], "Via").split("branch=")[1],
                         hdr(self.siedle[2], "Via").split("branch=")[1])

    def test_address_has_port_and_transport_like_the_app(self):
        uri = "sip:1887@sip.siedle:5061;transport=udp"
        self.assertTrue(self.siedle[0].startswith(f"INVITE {uri} SIP/2.0"))
        self.feed(self.siedle[0], 407, extra=self.PROXY)
        self.assertTrue(self.siedle[2].startswith(f"INVITE {uri} SIP/2.0"))
        self.assertIn(f'uri="{uri}"', hdr(self.siedle[2], "Proxy-Authorization"))

    def test_headers_match_what_the_app_sends(self):
        # No display name (ours had an umlaut), no port or transport in
        # From and To (RFC 3261 table 1), all requests of the call alike
        self.feed(self.siedle[0], 407, extra=self.PROXY)
        self.mgr.hangup()
        self.assertEqual(self.methods(self.siedle), ["INVITE", "ACK", "INVITE", "CANCEL"])
        for request in self.siedle:
            self.assertRegex(hdr(request, "From"), r"^<sip:s@sip\.siedle>;tag=\w+$")
            self.assertRegex(hdr(request, "To"), r"^<sip:1887@sip\.siedle>(;tag=srv1)?$")
            self.assertIn(" sip:1887@sip.siedle:5061;transport=udp SIP/2.0", request)
            request.encode("ascii")
        self.assertIn("INVITE", hdr(self.siedle[0], "Allow"))

    def test_answered_call_follows_the_route_of_the_server(self):
        route = ("Record-Route: <sip:edge.siedle:5061;transport=tls;lr>",
                 "Record-Route: <sip:10.1.1.1;lr>",
                 "Contact: <sip:asterisk@10.100.31.70:5060>")
        self.feed(self.siedle[0], 200, body=self.SAVP, extra=route)
        self.mgr._end_call()
        for request, method in zip(self.siedle[1:], ("ACK", "BYE")):
            self.assertTrue(request.startswith(f"{method} sip:asterisk@10.100.31.70:5060 SIP/2.0"))
            self.assertEqual([l for l in request.split("\r\n") if l.startswith("Route:")],
                             ["Route: <sip:10.1.1.1;lr>", "Route: <sip:edge.siedle:5061;transport=tls;lr>"])
            self.assertEqual(hdr(request, "To"), "<sip:1887@sip.siedle>;tag=srv1")

    def test_phone_still_sees_the_name_of_the_door(self):
        self.feed(self.siedle[0], 200, body=self.SAVP)
        self.assertTrue(hdr(self.phone[0], "From").startswith('"'))

    def test_an_unanswered_call_ends_by_itself(self):
        self.mgr._end_call()
        self.siedle.clear()
        with mock.patch.object(sm.threading, "Timer") as timer:
            self.mgr.call_door("1887")
        fire, args = timer.call_args.args[1], timer.call_args.kwargs["args"]
        self.feed(self.siedle[0], 407, extra=self.PROXY)  # the login keeps the timer valid
        fire(*args)
        self.assertTrue(self.siedle[-1].startswith("CANCEL "))
        self.assertEqual(self.mgr.state, sm.CallState.IDLE)
        self.mgr.call_door("1887")
        fire(*args)  # too late, belongs to the first call
        self.assertEqual(self.mgr.state, sm.CallState.RINGING_OUT)

    def test_an_answered_call_is_not_ended_by_the_timer(self):
        call_id = self.mgr._siedle_call.call_id
        self.feed(self.siedle[0], 200, body=self.SAVP)
        self.mgr._door_call_timeout(call_id)
        self.assertIsNotNone(self.mgr._siedle_call)

    def test_offer_is_encrypted_and_names_the_public_address(self):
        offer = self.siedle[0]
        self.assertIn("c=IN IP4 84.1.2.3", offer)
        self.assertIn("m=audio 41000 RTP/SAVP 8 101", offer)
        self.assertRegex(offer, r"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:\S+")
        self.mgr.rtp_bridge.set_srtp_encrypt.assert_called_once()
        self.feed(offer, 407, extra=self.PROXY)
        self.assertEqual(self.siedle[2].split("\r\n\r\n")[1], offer.split("\r\n\r\n")[1])
        self.mgr.rtp_bridge.setup.assert_called_once()

    def test_answer_starts_encrypted_audio(self):
        self.feed(self.siedle[0], 200, body=self.SAVP)
        self.mgr.rtp_bridge.set_remote_a.assert_called_with(("4.184.239.221", 16032))
        self.mgr.rtp_bridge.set_srtp_decrypt.assert_called_once()
        self.assertEqual(self.methods(self.phone), ["INVITE"])

    def test_unencrypted_answer_turns_encryption_off(self):
        self.feed(self.siedle[0], 200, body=SDP)
        self.mgr.rtp_bridge.set_srtp_encrypt.assert_called_with(None)

    def test_early_media_rings_the_phone_once(self):
        self.feed(self.siedle[0], 183, body=self.SAVP)
        self.assertEqual(self.methods(self.phone), ["INVITE"])
        self.feed(self.siedle[0], 200, body=self.SAVP)
        self.assertEqual(self.methods(self.phone), ["INVITE"])
        self.assertEqual(self.methods(self.siedle), ["INVITE", "ACK"])


class RegisterTest(unittest.TestCase):
    def test_provisional_response_is_skipped(self):
        conn = sm.SipConnection(sm.SipConfig(host="192.168.178.1", port=5060, username="t", password="p"))
        conn._socket, conn._connected, conn._local_ip = mock.MagicMock(), True, "192.168.178.26"
        replies = [b"SIP/2.0 100 Trying\r\n\r\n", b"SIP/2.0 200 OK\r\n\r\n"]
        with mock.patch.object(conn, "_recv_blocking", side_effect=replies):
            self.assertTrue(conn.register())


class TokenTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = os.path.join(tmp.name, "token.json")

    def test_the_refreshed_token_wins_after_a_restart(self):
        with open(self.file, "w") as handle:
            json.dump({"access_token": "new", "refresh_token": "r2"}, handle)
        with mock.patch.object(api, "OAuth2Session", mock.Mock()):
            client = api.Siedle(token={"access_token": "old", "refresh_token": "r1"},
                                token_cache_file=self.file)
        self.assertEqual(client._token["refresh_token"], "r2")

    def test_a_broken_file_falls_back_to_the_entry(self):
        with open(self.file, "w") as handle:
            handle.write("{")
        with mock.patch.object(api, "OAuth2Session", mock.Mock()):
            client = api.Siedle(token={"access_token": "old", "refresh_token": "r1"},
                                token_cache_file=self.file)
        self.assertEqual(client._token["refresh_token"], "r1")

    def client(self):
        client = api.Siedle.__new__(api.Siedle)
        client._token_lock, client._token_cache_file = threading.Lock(), None
        client._last_refresh, client.auth_invalid = 0.0, False
        client._token = {"refresh_token": "r1", "expires_at": time.time() - 10}
        client._client = mock.MagicMock()
        return client

    def test_parallel_requests_refresh_once(self):
        client = self.client()

        def refresh(url, **kwargs):
            time.sleep(0.05)
            return {"refresh_token": "r2", "expires_at": time.time() + 300}

        client._client.refresh_token.side_effect = refresh
        threads = [threading.Thread(target=client._get, args=("/x",)) for _ in range(4)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        client._client.refresh_token.assert_called_once()
        self.assertEqual(client._client.get.call_count, 4)
        self.assertEqual(client._token["refresh_token"], "r2")

    def test_a_rejected_refresh_token_asks_for_a_new_login(self):
        client = self.client()
        client._client.refresh_token.side_effect = RuntimeError("(invalid_grant) Token is not active")
        with self.assertRaises(RuntimeError):
            client._get("/x")
        self.assertTrue(client.auth_invalid)


class FritzBoxDigestTest(unittest.TestCase):
    def test_header_matches_the_rfc_2617_example(self):
        import sys
        sys.modules.setdefault("aiohttp", types.ModuleType("aiohttp"))
        with mock.patch.object(sys.modules["aiohttp"], "ClientSession", object, create=True):
            fritz = importlib.import_module("siedle_ut.fritzbox")
        header = fritz.digest_authorization(
            'Digest realm="testrealm@host.com", qop="auth,auth-int", '
            'nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41"',
            "GET", "/dir/index.html", "Mufasa", "Circle Of Life", cnonce="0a4f113b")
        self.assertIn('response="6629fae49393a05397450978507c4ef1"', header)
        self.assertIn('opaque="5ccc069c403ebaf9f0171e9517f40e41"', header)
        self.assertIsNone(fritz.digest_authorization('Basic realm="x"', "GET", "/", "u", "p"))


if __name__ == "__main__":
    unittest.main()
