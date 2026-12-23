"""Regression tests for the 3.2.6 review fixes."""
import ast
import importlib
import json
import logging
import os
import re
import tempfile
import threading
import unittest
from unittest import mock

from test_sip_forwarding import REPO, sm, rh, FakeSocket
from test_api_errors import api, RequestException
from test_qr_scanner_page import scanner_html

rec = importlib.import_module("siedle_ut.recordings")

INIT = os.path.join(REPO, "custom_components", "siedle", "__init__.py")
FLOW = os.path.join(REPO, "custom_components", "siedle", "config_flow.py")

KEY = "c2VjcmV0LW1hc3Rlci1rZXktYW5kLXNhbHQtMTIzNDU2"
SAVP_SDP = (
    "v=0\r\nc=IN IP4 10.0.0.1\r\nm=audio 7078 RTP/SAVP 8 101\r\n"
    f"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{KEY}\r\n"
)


def invite(call_id: str, body: str = "") -> object:
    return sm.SipConnection.parse_message("\r\n".join([
        "INVITE sip:ha@10.10.10.3 SIP/2.0",
        f"Via: SIP/2.0/TLS 10.0.0.1:5061;branch=z9hG4bK-{call_id}",
        "From: <sip:1887@10.0.0.1>;tag=door",
        "To: <sip:ha@sip.siedle>",
        "Contact: <sip:door@10.0.0.1:5061>",
        f"Call-ID: {call_id}",
        "CSeq: 1 INVITE",
        f"Content-Length: {len(body)}", "", body,
    ]).encode())


def in_dialog(method: str, call_id: str) -> object:
    return sm.SipConnection.parse_message("\r\n".join([
        f"{method} sip:ha@10.10.10.3 SIP/2.0",
        f"Via: SIP/2.0/TLS 10.0.0.1:5061;branch=z9hG4bK-{call_id}",
        "From: <sip:1887@10.0.0.1>;tag=door",
        "To: <sip:ha@sip.siedle>;tag=us",
        f"Call-ID: {call_id}",
        f"CSeq: {1 if method in ('CANCEL', 'ACK') else 2} {method}",
        "Content-Length: 0", "", "",
    ]).encode())


def manager(**kwargs):
    mgr = sm.SipCallManager(
        siedle_config=sm.SipConfig(host="sip.siedle", port=5061, username="s", password="p"),
        **kwargs,
    )
    conn = sm.SipConnection(mgr.siedle_config, "Siedle-SIP")
    conn._socket = FakeSocket()
    conn._local_ip, conn._local_port = "10.10.10.3", 40000
    mgr._siedle_conn = conn
    return mgr


class ScannerPageInjectionTest(unittest.TestCase):
    """The page is served without a login; request data must stay inside its string."""

    def render(self, *args):
        with open(INIT) as handle:
            tree = ast.parse(handle.read())
        names = ("_js_literal", "_render_scanner_page")
        body = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in names]
        self.assertEqual(len(body), 2, "helper missing")
        space = {"json": json, "re": re, "QR_SCANNER_HTML": scanner_html()}
        exec(compile(ast.Module(body, []), INIT, "exec"), space)
        return space["_render_scanner_page"](*args)

    def values(self, page):
        found = []
        for name in ("configFlowId", "callbackUrl", "flowNonce"):
            literal = re.search(rf"var {name} = (.*);$", page, re.M).group(1)
            found.append(json.loads(literal))
        return found

    def test_a_value_naming_a_placeholder_is_not_expanded(self):
        args = ("%%NONCE%%", "https://ha.local/%%NONCE%%", ";alert(1)//")
        self.assertEqual(self.values(self.render(*args)), list(args))

    def test_normal_values_arrive_unchanged(self):
        args = ("abc123", "https://ha.local/api/siedle/qr_callback", 'x"\\</script>&')
        page = self.render(*args)
        self.assertEqual(self.values(page), list(args))
        self.assertNotIn('x"\\</script>', page)


class FirstSetupTest(unittest.TestCase):
    def test_config_flow_serves_the_scanner_library(self):
        # async_setup has not run while the first entry is being created (#38)
        with open(FLOW) as handle:
            source = handle.read()
        self.assertTrue("register_view(SiedleQRScannerScriptView())" in source)


class SecretsTest(unittest.TestCase):
    def test_srtp_key_stays_out_of_the_call_data_and_the_log(self):
        mgr = manager()
        seen = []
        mgr.set_on_doorbell(seen.append)
        mgr.set_on_call_state_change(lambda state, data: seen.append(data))
        with self.assertLogs("siedle_ut", logging.DEBUG) as logs:
            mgr._handle_siedle_message(invite("a", SAVP_SDP))
            with mock.patch.object(sm.threading, "Timer"):
                mgr.hangup()
        self.assertTrue(seen)
        self.assertNotIn(KEY, repr(seen))
        self.assertNotIn(KEY, "\n".join(logs.output))

    def test_own_srtp_key_is_masked(self):
        self.assertEqual(sm._redact(f"a=crypto:1 X inline:{KEY}|2^31\r\nm=audio"),
                         "a=crypto:1 X inline:<redacted>\r\nm=audio")
        self.assertEqual(sm._redact('nonce="n", response="abc", uri="u"'),
                         'nonce="n", response="<redacted>", uri="u"')

    def test_dtmf_codes_stay_out_of_the_log(self):
        mgr = manager(dtmf_enabled=True, dtmf_door_code="7391", dtmf_light_code="*")
        mgr.rtp_bridge = rh.RtpBridge()
        mgr.siedle_api = mock.Mock()
        mgr.siedle_api.get_contacts.return_value = [{"id": "d1", "type": "DOOR"}]
        opened = threading.Event()
        mgr.siedle_api.openDoor.side_effect = lambda contact: opened.set()
        with self.assertLogs("siedle_ut", logging.DEBUG) as logs:
            mgr._setup_dtmf_detection()
            for digit in "7391":
                mgr.rtp_bridge.inject_dtmf_digit(digit)
            self.assertTrue(opened.wait(2))
        mgr.siedle_api.openDoor.assert_called_once()
        self.assertNotRegex("\n".join(logs.output), r"7391|'[7391*]'")

    def test_dtmf_digits_via_sip_info_stay_out_of_the_log(self):
        # The FRITZ!Box sends key presses this way
        ext = sm.SipConnection(sm.SipConfig(host="192.168.178.1", port=5060, username="t", password="p"))
        ext._socket, ext._local_ip = FakeSocket(), "192.168.178.26"
        mgr = manager()
        mgr._external_conn = ext
        mgr._external_call = sm.SipCall(call_id="phone", from_uri="", to_uri="", from_tag="t")
        mgr.rtp_bridge = mock.Mock()
        body = "Signal=7\r\nDuration=160\r\n"
        info = sm.SipConnection.parse_message("\r\n".join([
            "INFO sip:t@192.168.178.26 SIP/2.0", "Via: SIP/2.0/UDP 192.168.178.1;branch=z9hG4bK-i",
            "From: <sip:11@x>;tag=a", "To: <sip:t@x>;tag=t", "Call-ID: phone", "CSeq: 5 INFO",
            "Content-Type: application/dtmf-relay", f"Content-Length: {len(body)}", "", body,
        ]).encode())
        with self.assertLogs("siedle_ut", logging.DEBUG) as logs:
            mgr._handle_external_message(info)
        mgr.rtp_bridge.inject_dtmf_digit.assert_called_once_with("7")
        self.assertNotIn("Signal=7", "\n".join(logs.output))

    def test_signed_response_stays_out_of_the_log(self):
        client = api.Siedle.__new__(api.Siedle)
        client._generate_signature = mock.Mock(return_value={})
        client._post = mock.Mock(return_value={"signature": "topsecret"})
        with self.assertLogs("siedle_ut", logging.DEBUG) as logs:
            client.openDoor("c1")
            client.turnOnLight("c1")
        self.assertNotIn("topsecret", "\n".join(logs.output))

    def test_request_data_stays_out_of_the_error_log(self):
        client = api.Siedle.__new__(api.Siedle)
        client._client, client._token = mock.Mock(), None
        client._client.post.side_effect = RequestException("no route")
        with self.assertLogs("siedle_ut", logging.DEBUG) as logs:
            with self.assertRaises(RequestException):
                client._post("/x", {"signature": "topsecret"})
        self.assertNotIn("topsecret", "\n".join(logs.output))


class RecordingLocationTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = tmp.name
        self.dir = os.path.join(self.base, "doorbell")
        os.makedirs(self.dir)

    def test_recording_is_stored_where_media_library_and_view_look(self):
        mgr = manager(recording_enabled=True, recording_path=self.dir)
        mgr.rtp_bridge = rh.RtpBridge()
        path = mgr._start_recording()
        self.addCleanup(mgr.rtp_bridge.stop_recording)
        self.assertEqual(os.path.dirname(path), self.dir)
        self.assertRegex(os.path.basename(path), r"^doorbell_\d{8}_\d{6}\.wav$")

    def test_recordings_next_to_the_folder_are_moved_into_it(self):
        def touch(*parts, content="x"):
            with open(os.path.join(self.base, *parts), "w") as handle:
                handle.write(content)
        touch("doorbell_20261222_164525.wav")
        touch("doorbell_20261222_181129.wav", content="new")
        touch("doorbell", "doorbell_20261222_181129.wav", content="old")
        touch("other.wav")
        self.assertEqual(rec.collect_recordings(self.base), 1)
        self.assertEqual(sorted(os.listdir(self.dir)),
                         ["doorbell_20261222_164525.wav", "doorbell_20261222_181129.wav"])
        with open(os.path.join(self.dir, "doorbell_20261222_181129.wav")) as handle:
            self.assertEqual(handle.read(), "old")
        self.assertTrue(os.path.exists(os.path.join(self.base, "other.wav")))

    def test_missing_folder_is_fine(self):
        self.assertEqual(rec.collect_recordings(os.path.join(self.base, "nope")), 0)


class StartWithoutServerTest(unittest.TestCase):
    def test_siedle_is_retried_when_the_first_registration_fails(self):
        mgr = manager()
        with mock.patch.object(sm.SipConnection, "register", return_value=False), \
                mock.patch.object(sm.threading, "Thread") as thread:
            self.assertFalse(mgr.start())
        self.assertTrue(mgr._siedle_conn.connection_lost)
        self.assertTrue(mgr._running)
        thread.assert_called_once_with(target=mgr._health_monitor_loop, daemon=True)


class DialogMatchTest(unittest.TestCase):
    """A late message of an earlier call must not end the current one."""

    def setUp(self):
        self.mgr = manager()
        self.mgr._handle_siedle_message(invite("call-a"))
        self.mgr._handle_siedle_message(invite("call-b"))
        self.sent = self.mgr._siedle_conn._socket.sent
        self.sent.clear()

    def test_late_cancel_and_bye_of_the_first_call(self):
        for method in ("CANCEL", "BYE"):
            self.sent.clear()
            self.mgr._handle_siedle_message(in_dialog(method, "call-a"))
            self.assertEqual(self.mgr._siedle_call.call_id, "call-b", method)
            self.assertEqual(self.mgr.state, sm.CallState.RINGING_IN)
            self.assertEqual([m.split("\r\n")[0] for m in self.sent], ["SIP/2.0 200 OK"])

    def test_unknown_call_gets_481(self):
        self.mgr._handle_siedle_message(in_dialog("BYE", "never-seen"))
        self.assertEqual(self.mgr._siedle_call.call_id, "call-b")
        self.assertTrue(self.sent[0].startswith("SIP/2.0 481 "))

    def test_messages_of_the_current_call_still_end_it(self):
        self.mgr._handle_siedle_message(in_dialog("CANCEL", "call-b"))
        self.assertIsNone(self.mgr._siedle_call)
        self.assertEqual([m.split("\r\n")[0] for m in self.sent],
                         ["SIP/2.0 200 OK", "SIP/2.0 487 Request Terminated"])

    def test_late_bye_from_the_phone_side(self):
        ext = sm.SipConnection(sm.SipConfig(host="192.168.178.1", port=5060, username="t", password="p"))
        ext._socket, ext._local_ip = FakeSocket(), "192.168.178.26"
        self.mgr._external_conn = ext
        self.mgr._external_call = sm.SipCall(call_id="phone-b", from_uri="", to_uri="sip:11@x", from_tag="t")
        self.mgr._handle_external_message(in_dialog("BYE", "phone-a"))
        self.assertIsNotNone(self.mgr._siedle_call)
        self.assertTrue(ext._socket.sent[0].startswith("SIP/2.0 481 "))
        self.mgr._handle_external_message(in_dialog("BYE", "phone-b"))
        self.assertIsNone(self.mgr._siedle_call)

    def test_hangup_timer_does_not_end_the_next_call(self):
        with mock.patch.object(sm.threading, "Timer"):
            self.mgr.hangup()
        self.mgr._handle_siedle_message(in_dialog("BYE", "call-b"))
        self.mgr._handle_siedle_message(invite("call-c"))
        self.mgr._finish_answer_hangup("call-b")  # the timer of call-b fires now
        self.assertEqual(self.mgr._siedle_call.call_id, "call-c")
        with mock.patch.object(sm.threading, "Timer") as timer:
            self.mgr.hangup()
        self.mgr._finish_answer_hangup("call-b")  # ... or after hanging up call-c, too
        self.assertEqual(self.mgr._siedle_call.call_id, "call-c")
        self.mgr._finish_answer_hangup(*timer.call_args.kwargs["args"])
        self.assertIsNone(self.mgr._siedle_call)

    def test_door_call_ignores_responses_to_other_requests(self):
        call = sm.SipCall(call_id="out-2", from_uri="", to_uri="", from_tag="t",
                          state=sm.CallState.RINGING_OUT)
        self.mgr._siedle_call, self.mgr._door_call_outgoing = call, True

        def answer(code, call_id, method):
            return sm.SipConnection.parse_message("\r\n".join([
                f"SIP/2.0 {code} X", "Via: SIP/2.0/TLS 10.10.10.3;branch=z9hG4bK-1",
                "From: <sip:s@x>;tag=t", "To: <sip:1887@x>;tag=d", f"Call-ID: {call_id}",
                f"CSeq: 1 {method}", "Content-Length: 0", "", "",
            ]).encode())

        with mock.patch.object(self.mgr, "_handle_door_call_answered") as answered:
            self.mgr._handle_siedle_message(answer(480, "out-1", "INVITE"))
            self.mgr._handle_siedle_message(answer(200, "out-1", "BYE"))
            self.mgr._handle_siedle_message(answer(200, "out-2", "BYE"))
            self.assertIs(self.mgr._siedle_call, call)
            answered.assert_not_called()
            self.mgr._handle_siedle_message(answer(200, "out-2", "INVITE"))
            answered.assert_called_once()
        self.mgr._handle_siedle_message(answer(480, "out-2", "INVITE"))
        self.assertIsNone(self.mgr._siedle_call)


class UnloadDuringReconnectTest(unittest.TestCase):
    def test_connection_made_during_stop_is_closed_again(self):
        for reconnect, attr in (("_reconnect_siedle", "_siedle_conn"),
                                ("_reconnect_external", "_external_conn")):
            mgr = manager(external_config=sm.SipConfig(host="192.168.178.1", port=5060,
                                                       username="t", password="p"))
            mgr._running = True

            def register(conn):
                mgr._running = False  # unload while the server is answering
                conn._registered = True
                return True

            with mock.patch.object(sm.SipConnection, "register", register), \
                    mock.patch.object(sm.SipConnection, "_listen_loop"), \
                    mock.patch.object(sm.SipConnection, "_keepalive_loop"):
                self.assertFalse(getattr(mgr, reconnect)())
            self.assertFalse(getattr(mgr, attr)._running, reconnect)
            self.assertFalse(getattr(mgr, attr).registered, reconnect)

    def test_a_stopped_connection_does_not_come_back(self):
        conn = sm.SipConnection(sm.SipConfig(host="192.168.178.1", port=5060, username="t", password="p"))
        conn.stop()
        with mock.patch.object(sm.socket, "socket") as sock:
            self.assertFalse(conn.connect())
        sock.return_value.close.assert_called()
        conn.start_listen_loop()
        self.assertFalse(conn._running)

    def test_stop_wakes_the_health_monitor(self):
        mgr = manager()
        mgr._siedle_conn._socket = None
        mgr._running = True
        mgr._health_thread = sm.threading.Thread(target=mgr._health_monitor_loop, daemon=True)
        mgr._health_thread.start()
        started = sm.time.monotonic()
        mgr.stop()
        self.assertLess(sm.time.monotonic() - started, 2)
        self.assertFalse(mgr._health_thread.is_alive())


if __name__ == "__main__":
    unittest.main()
