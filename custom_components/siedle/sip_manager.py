"""SIP Call Manager for Siedle integration.

Handles SIP signaling between Siedle door station and external SIP servers.
Supports call forwarding, answering, and audio bridging.
"""
import asyncio
import logging
import os
import socket
import ssl
import hashlib
import uuid
import re
import functools
import select
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Callable, Dict, Any, List, Tuple
import ipaddress

_LOGGER = logging.getLogger(__name__)

# A SIP status line is exactly "SIP/2.0 <3-digit code> [reason]". Anything else
# starting with "SIP/2.0" is a header (Via) from a mis-framed read.
_SIP_STATUS_LINE = re.compile(r"^SIP/2\.0\s+(\d{3})(?:\s+(.*))?$")
# RFC 3261: Request-Line = Method SP Request-URI SP SIP-Version
_SIP_REQUEST_LINE = re.compile(r"^([A-Z]+) (\S+) SIP/2\.0$")


def _redact(text: str) -> str:
    """Mask SRTP keys and digest responses before a message goes into the log."""
    text = re.sub(r"inline:\S+", "inline:<redacted>", text)
    return re.sub(r'response="[^"]*"', 'response="<redacted>"', text)


def _header_uri(uri: str) -> str:
    """URI for From and To, where RFC 3261 (table 1) allows no port or parameters."""
    return re.sub(r"(@[^:;]+).*$", r"\1", uri)


def _is_private_ip(host: str) -> bool:
    """Check if a host/IP is on a private (RFC 1918) network."""
    try:
        # Resolve hostname to IP if needed
        ip_str = socket.gethostbyname(host)
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private
    except (socket.gaierror, ValueError):
        _LOGGER.warning(f"Cannot determine if {host} is private, assuming public")
        return False


class CallState(Enum):
    """Call state enumeration."""
    IDLE = "idle"
    RINGING_IN = "ringing_in"  # Incoming call ringing
    RINGING_OUT = "ringing_out"  # Outgoing call ringing
    CONNECTED = "connected"
    RECORDING = "recording"
    ENDING = "ending"


class SipTransport(Enum):
    """SIP transport protocol."""
    UDP = "udp"
    TCP = "tcp"
    TLS = "tls"


@dataclass
class SipConfig:
    """SIP server configuration."""
    host: str
    port: int
    username: str
    password: str
    transport: SipTransport = SipTransport.UDP
    realm: Optional[str] = None
    display_name: Optional[str] = None
    
    @classmethod
    def from_dict(cls, data: dict) -> "SipConfig":
        """Create from dictionary.
        
        Siedle SIP config format (from /api/endpoint/v1/endpoint/config):
        {
            "host": "sus2-sip.siedle.com",
            "port": 5061,
            "username": "...",
            "password": "...",
            "protocol": "ssl"  # or "tls"
        }
        """
        # Get transport - Siedle uses "ssl" or "protocol" field
        transport = data.get("transport", data.get("protocol", "")).lower()
        
        # Default to TLS for Siedle SIP server (sus2-sip.siedle.com uses TLS on port 5061)
        if not transport:
            host = data.get("host", "")
            port = data.get("port", 5060)
            # Siedle server always uses TLS
            if "siedle" in host.lower() or port == 5061:
                transport = "tls"
            else:
                transport = "udp"
        
        # Normalize transport
        if transport in ("ssl", "tls"):
            transport = "tls"
        elif transport == "tcp":
            transport = "tcp"
        else:
            transport = "udp"
        
        _LOGGER.debug(f"SipConfig.from_dict: host={data.get('host')}, port={data.get('port')}, transport={transport}")
        
        return cls(
            host=data["host"],
            port=data.get("port", 5060),
            username=data["username"],
            password=data["password"],
            transport=SipTransport(transport),
            display_name=data.get("display_name"),
        )

    @property
    def transport_str(self) -> str:
        """SIP transport string for Via/Contact headers (TLS, TCP, or UDP)."""
        if self.transport == SipTransport.TLS:
            return "TLS"
        if self.transport == SipTransport.TCP:
            return "TCP"
        return "UDP"


@dataclass
class SipCall:
    """Represents an active SIP call."""
    call_id: str
    from_uri: str
    to_uri: str
    from_tag: str
    to_tag: Optional[str] = None
    state: CallState = CallState.IDLE
    local_rtp_port: int = 0
    remote_rtp_host: Optional[str] = None
    remote_rtp_port: int = 0
    cseq: int = 1
    via_branch: str = field(default_factory=lambda: f"z9hG4bK-{uuid.uuid4().hex[:12]}")
    sdp_session_id: str = field(default_factory=lambda: str(int(time.time())))
    invite_data: Optional[bytes] = None  # Store original INVITE for response
    # Outgoing calls: CSeq number of the pending INVITE (ACK and CANCEL reuse it),
    # the exact From header we sent, and whether credentials were already tried.
    invite_cseq: int = 1
    local_from: Optional[str] = None
    auth_attempted: bool = False
    # SDP of our 200 OK, sent again when the peer re-INVITEs within the call.
    local_sdp: Optional[str] = None
    # Outgoing call answered behind a proxy: where ACK and BYE go
    remote_target: Optional[str] = None
    route_set: List[str] = field(default_factory=list)
    
    def next_cseq(self) -> int:
        """Get and increment CSeq."""
        current = self.cseq
        self.cseq += 1
        return current


@dataclass
class SipMessage:
    """Parsed SIP message."""
    raw: str
    is_request: bool
    method: Optional[str] = None
    status_code: Optional[int] = None
    status_text: Optional[str] = None
    uri: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict)
    header_list: List[Tuple[str, str]] = field(default_factory=list)  # Preserve ALL headers in order
    body: str = ""
    
    @property
    def call_id(self) -> Optional[str]:
        return self.headers.get("Call-ID") or self.headers.get("i")
    
    @property
    def from_header(self) -> Optional[str]:
        return self.headers.get("From") or self.headers.get("f")
    
    @property
    def to_header(self) -> Optional[str]:
        return self.headers.get("To") or self.headers.get("t")
    
    @property
    def via(self) -> Optional[str]:
        """First (topmost) Via header."""
        vias = self.via_list
        return vias[0] if vias else (self.headers.get("Via") or self.headers.get("v"))
    
    @property
    def via_list(self) -> List[str]:
        """All Via headers in order (topmost first). Critical for SIP responses."""
        return [v for k, v in self.header_list if k == "Via" or k == "v"]
    
    @property
    def record_route_list(self) -> List[str]:
        """All Record-Route headers in order."""
        return [v for k, v in self.header_list if k == "Record-Route"]
    
    @property
    def cseq(self) -> Optional[str]:
        return self.headers.get("CSeq")
    
    @property
    def contact(self) -> Optional[str]:
        return self.headers.get("Contact") or self.headers.get("m")
    
    def get_sdp_media_port(self) -> Optional[int]:
        """Extract RTP port from SDP body."""
        if not self.body:
            return None
        match = re.search(r'm=audio\s+(\d+)', self.body)
        return int(match.group(1)) if match else None
    
    def get_sdp_connection_ip(self) -> Optional[str]:
        """Extract connection IP from SDP body."""
        if not self.body:
            return None
        match = re.search(r'c=IN\s+IP4\s+([\d.]+)', self.body)
        return match.group(1) if match else None


class SipConnection:
    """Manages a single SIP connection to a server."""
    
    def __init__(self, config: SipConfig, name: str = "SIP"):
        self.config = config
        self.name = name
        self._socket: Optional[socket.socket] = None
        self._rx_buffer = b""  # unframed bytes of a TCP/TLS stream
        self._ssl_socket: Optional[ssl.SSLSocket] = None
        self._connected = False
        self._registered = False
        self._local_ip: Optional[str] = None
        self._local_port = 5060
        self._call_id = str(uuid.uuid4())
        self._from_tag = uuid.uuid4().hex[:8]  # Keep same tag for all REGISTERs
        self._cseq = 0
        self._realm: Optional[str] = None
        self._nonce: Optional[str] = None
        self._callbacks: List[Callable[[SipMessage], None]] = []
        self._running = False
        self._stopped = False  # stop() is final, a connection is never reused
        self._listen_thread: Optional[threading.Thread] = None
        self._keepalive_thread: Optional[threading.Thread] = None
        
        # NAT traversal: external IP learned from Via received= or STUN
        self._external_ip: Optional[str] = None
        self._external_port: Optional[int] = None
        
        # RFC 3261: to_tag must be consistent across all responses to the same INVITE dialog
        self._dialog_to_tags: dict[str, str] = {}

        # Keepalive / re-registration
        self._last_recv_time: float = 0.0
        self._last_register_time: float = 0.0
        self._re_register_auth_sent = False
        # Time the current re-REGISTER went out; 0 while none is pending.
        self._register_pending_since: float = 0.0
        # Serialises socket I/O: listen loop, keepalive loop, timers and Home
        # Assistant jobs share this socket, and a TLS socket must not be read
        # and written at the same time.
        self._io_lock = threading.Lock()
        self._connection_lost = False
        # Re-register interval: 300s (well before 3600s Expires)
        self.re_register_interval: int = 300
        # Keepalive: send OPTIONS every 30s to detect dead TLS connections
        self.keepalive_interval: int = 30
        # If no data received for 120s (including keepalive responses), connection is likely dead
        self.recv_timeout: int = 120
        
    @property
    def registered(self) -> bool:
        return self._registered
    
    @property
    def connected(self) -> bool:
        return self._connected
    
    @property
    def external_ip(self) -> Optional[str]:
        """Public IP as seen by SIP server (from Via received= or STUN)."""
        return self._external_ip
    
    @property
    def external_port(self) -> Optional[int]:
        """Public port as seen by SIP server."""
        return self._external_port
    
    def _extract_via_received(self, msg: SipMessage):
        """Extract received= and rport= from Via header to learn our public IP.
        
        The SIP server adds these parameters to tell us what IP:port it sees.
        PJSIP uses this with contactRewriteUse(1) and viaRewriteUse(1).
        """
        via = msg.via
        if not via:
            return
        
        # Extract received= (our public IP as seen by server)
        received_match = re.search(r'received=([^;,\s]+)', via)
        if received_match:
            old_ip = self._external_ip
            self._external_ip = received_match.group(1)
            if old_ip != self._external_ip:
                _LOGGER.info(f"{self.name}: NAT detected! Public IP: {self._external_ip} (local: {self._get_local_ip()})")
        
        # Extract rport= (our public port as seen by server)
        rport_match = re.search(r'rport=(\d+)', via)
        if rport_match:
            self._external_port = int(rport_match.group(1))
            _LOGGER.debug(f"{self.name}: Public port: {self._external_port}")
    
    def get_sdp_ip(self) -> str:
        """Get the IP to use in SDP - external IP if behind NAT, else local."""
        if self._external_ip:
            return self._external_ip
        return self._get_local_ip()
    
    def _get_local_ip(self) -> str:
        """Get local IP address."""
        if self._local_ip:
            return self._local_ip
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((self.config.host, 80))
            self._local_ip = s.getsockname()[0]
            s.close()
        except Exception:
            self._local_ip = "192.168.1.100"
        return self._local_ip
    
    def _next_cseq(self) -> int:
        """Get next CSeq number."""
        self._cseq += 1
        return self._cseq
    
    def _compute_digest(self, method: str, uri: str) -> str:
        """Compute Digest authentication response."""
        if not self._realm or not self._nonce:
            return ""
        ha1 = hashlib.md5(
            f"{self.config.username}:{self._realm}:{self.config.password}".encode()
        ).hexdigest()
        ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
        response = hashlib.md5(f"{ha1}:{self._nonce}:{ha2}".encode()).hexdigest()
        return response
    
    def add_callback(self, callback: Callable[[SipMessage], None]):
        """Add message callback."""
        if callback not in self._callbacks:
            self._callbacks.append(callback)
    
    def remove_callback(self, callback: Callable[[SipMessage], None]):
        """Remove message callback."""
        if callback in self._callbacks:
            self._callbacks.remove(callback)
    
    def _notify_callbacks(self, message: SipMessage):
        """Notify all callbacks of received message."""
        for callback in self._callbacks:
            try:
                callback(message)
            except Exception as e:
                _LOGGER.error(f"{self.name}: Callback error: {e}")
    
    @staticmethod
    def parse_message(data: bytes) -> SipMessage:
        """Parse a SIP message."""
        try:
            text = data.decode('utf-8', errors='replace')
            lines = text.split('\r\n')
            
            msg = SipMessage(raw=text, is_request=False)
            
            if not lines:
                return msg
            
            # Parse first line.
            #
            # Only a real status line counts as a response. Testing for the
            # "SIP/2.0" prefix alone also matched Via headers, which begin
            # "SIP/2.0/UDP host:port;..." — int() on that raised, and the
            # message was dropped with an ERROR. That happens because recv()
            # on a TCP connection does not preserve message boundaries, so a
            # read can start in the middle of a message.
            first_line = lines[0]
            status = _SIP_STATUS_LINE.match(first_line)
            if status:
                msg.status_code = int(status.group(1))
                msg.status_text = status.group(2) or ""
            elif first_line.startswith("SIP/2.0"):
                _LOGGER.debug(
                    "Ignoring SIP fragment, no valid status line: %s",
                    first_line[:120],
                )
                return msg
            else:
                # Request. Only fill in method/uri once the line is known to be
                # a complete request line — callers drop a message that carries
                # neither method nor status_code, and that is how a fragment is
                # discarded. A half-filled message would pass that guard and
                # then be treated as a response with status_code None.
                request = _SIP_REQUEST_LINE.match(first_line)
                if not request:
                    _LOGGER.debug(
                        "Ignoring SIP fragment, no valid request line: %s",
                        first_line[:120],
                    )
                    return msg
                method, uri = request.group(1), request.group(2)
                msg.is_request = True
                msg.method = method
                msg.uri = uri
            
            # Parse headers - preserve ALL headers in order (critical for multi-value headers like Via)
            body_start = -1
            for i, line in enumerate(lines[1:], 1):
                if line == "":
                    body_start = i + 1
                    break
                if ":" in line:
                    name, value = line.split(":", 1)
                    name_s = name.strip()
                    value_s = value.strip()
                    msg.headers[name_s] = value_s  # Last-wins for single-value access
                    msg.header_list.append((name_s, value_s))  # Preserve all in order
            
            # Parse body (SDP)
            if body_start > 0 and body_start < len(lines):
                msg.body = "\r\n".join(lines[body_start:])
            
            return msg
            
        except Exception as e:
            _LOGGER.error(f"Error parsing SIP message: {e}")
            return SipMessage(raw=data.decode('utf-8', errors='replace'), is_request=False)
    
    def _create_register(self, with_auth: bool = False) -> bytes:
        """Create SIP REGISTER message."""
        local_ip = self._get_local_ip()
        cseq = self._next_cseq()
        branch = uuid.uuid4().hex[:12]
        uri = f"sip:{self.config.host}"
        
        transport_str = self.config.transport_str
        
        lines = [
            f"REGISTER {uri} SIP/2.0",
            f"Via: SIP/2.0/{transport_str} {local_ip}:{self._local_port};rport;branch=z9hG4bK-{branch}",
            "Max-Forwards: 70",
            f"From: <sip:{self.config.username}@{self.config.host}>;tag={self._from_tag}",
            f"To: <sip:{self.config.username}@{self.config.host}>",
            f"Call-ID: {self._call_id}@{local_ip}",
            f"CSeq: {cseq} REGISTER",
            f"Contact: <sip:{self.config.username}@{local_ip}:{self._local_port};transport={transport_str.lower()}>",
            f"User-Agent: Siedle-HA/1.0",
            "Expires: 3600",
            "Allow: INVITE, ACK, CANCEL, BYE, NOTIFY, REFER, MESSAGE, OPTIONS, INFO, SUBSCRIBE",
        ]
        
        if with_auth and self._realm and self._nonce:
            response = self._compute_digest("REGISTER", uri)
            lines.append(
                f'Authorization: Digest username="{self.config.username}", '
                f'realm="{self._realm}", '
                f'nonce="{self._nonce}", '
                f'uri="{uri}", '
                f'response="{response}", '
                f'algorithm=MD5'
            )
        
        lines.extend(["Content-Length: 0", "", ""])
        return "\r\n".join(lines).encode('utf-8')
    
    def create_invite(self, to_uri: str, local_rtp_port: int, call_id: Optional[str] = None,
                      sdp_override: Optional[str] = None, from_tag: Optional[str] = None,
                      cseq: int = 1, auth_header: Optional[str] = None) -> Tuple[bytes, SipCall]:
        """Create SIP INVITE message with SDP.
        
        Args:
            to_uri: Target SIP URI
            local_rtp_port: RTP port for default SDP
            call_id: Optional Call-ID
            sdp_override: Optional custom SDP body (replaces default SDP)
            from_tag, cseq: set when re-sending an INVITE with credentials —
                RFC 3261 §8.1.3.5 keeps Call-ID and From tag and increments CSeq
            auth_header: complete (Proxy-)Authorization header line
        """
        local_ip = self._get_local_ip()
        # Behind NAT the peer reaches us only under the address it sees itself;
        # in-dialog requests (the BYE when the phone hangs up) go to the Contact.
        if self._external_ip and self._external_port:
            contact_host, contact_port = self._external_ip, self._external_port
        else:
            contact_host, contact_port = local_ip, self._local_port
        call_id = call_id or str(uuid.uuid4())
        from_tag = from_tag or uuid.uuid4().hex[:8]
        branch = uuid.uuid4().hex[:12]
        
        transport_str = self.config.transport_str
        # The phone shows the name; the Siedle app sends none
        display_name = f'"{self.config.display_name}" ' if self.config.display_name else ""
        
        # Use custom SDP or generate default
        if sdp_override:
            sdp = sdp_override
        else:
            # Create default SDP body
            session_id = str(int(time.time()))
            sdp = (
                f"v=0\r\n"
                f"o=- {session_id} {session_id} IN IP4 {local_ip}\r\n"
                f"s=Siedle Call\r\n"
                f"c=IN IP4 {local_ip}\r\n"
                f"t=0 0\r\n"
                f"m=audio {local_rtp_port} RTP/AVP 0 8 101\r\n"
                f"a=rtpmap:0 PCMU/8000\r\n"
                f"a=rtpmap:8 PCMA/8000\r\n"
                f"a=rtpmap:101 telephone-event/8000\r\n"
                f"a=fmtp:101 0-16\r\n"
                f"a=sendrecv\r\n"
            )
        
        local_from = f'{display_name}<sip:{self.config.username}@{self.config.host}>;tag={from_tag}'
        lines = [
            f"INVITE {to_uri} SIP/2.0",
            f"Via: SIP/2.0/{transport_str} {local_ip}:{self._local_port};rport;branch=z9hG4bK-{branch}",
            "Max-Forwards: 70",
            f"From: {local_from}",
            f"To: <{_header_uri(to_uri)}>",
            f"Call-ID: {call_id}",
            f"CSeq: {cseq} INVITE",
            f"Contact: <sip:{self.config.username}@{contact_host}:{contact_port};transport={transport_str.lower()}>",
            "Allow: INVITE, ACK, BYE, CANCEL, UPDATE, INFO, NOTIFY, MESSAGE, OPTIONS",
            "User-Agent: Siedle-HA/1.0",
            *([auth_header] if auth_header else []),
            "Content-Type: application/sdp",
            f"Content-Length: {len(sdp)}",
            "",
            sdp,
        ]
        
        call = SipCall(
            call_id=call_id,
            from_uri=f"sip:{self.config.username}@{self.config.host}",
            to_uri=to_uri,
            from_tag=from_tag,
            local_rtp_port=local_rtp_port,
            state=CallState.RINGING_OUT,
            cseq=cseq + 1,  # next in-dialog request (BYE)
            via_branch=f"z9hG4bK-{branch}",
            invite_cseq=cseq,
            local_from=local_from,
            auth_attempted=auth_header is not None,
        )
        
        return "\r\n".join(lines).encode('utf-8'), call
    
    def create_response(self, request: SipMessage, status_code: int, status_text: str, 
                       sdp: Optional[str] = None, local_rtp_port: int = 0) -> bytes:
        """Create SIP response to a request.
        
        RFC 3261 §8.2.6.2: Response MUST contain all Via headers from the request.
        Record-Route headers must also be copied for dialog-establishing responses.
        """
        local_ip = self._get_local_ip()
        transport_str = self.config.transport_str

        # RFC 3261 §8.2.6.2: To tag must be consistent across all responses for the same dialog.
        # Reuse the same tag for 1xx and 2xx responses to the same Call-ID.
        call_id = request.call_id
        if call_id in self._dialog_to_tags:
            to_tag = self._dialog_to_tags[call_id]
        else:
            to_tag = uuid.uuid4().hex[:8]
            if request.method == "INVITE":
                # Only calls are remembered: OPTIONS pings and the like would
                # fill the table and push out the tag of a running call.
                if len(self._dialog_to_tags) > 200:
                    self._dialog_to_tags.clear()
                self._dialog_to_tags[call_id] = to_tag

        # RFC 3261 §8.2.6.2: every response except 100 Trying carries a To tag
        to_header = request.to_header
        if status_code > 100 and ";tag=" not in to_header:
            to_header = f"{to_header};tag={to_tag}"
        
        lines = [f"SIP/2.0 {status_code} {status_text}"]
        
        # RFC 3261 §8.2.6.2: Copy ALL Via headers from request (order preserved)
        via_list = request.via_list
        if via_list:
            for via in via_list:
                lines.append(f"Via: {via}")
            if len(via_list) > 1:
                _LOGGER.info(f"Response includes {len(via_list)} Via headers (multi-hop)")
        else:
            # Fallback: single via from dict
            lines.append(f"Via: {request.via}")
        
        # Copy Record-Route headers for dialog-establishing responses (200 OK to INVITE)
        if status_code in (180, 200) and request.method == "INVITE":
            for rr in request.record_route_list:
                lines.append(f"Record-Route: {rr}")
        
        lines.extend([
            f"From: {request.from_header}",
            f"To: {to_header}",
            f"Call-ID: {request.call_id}",
            f"CSeq: {request.cseq}",
        ])
        
        if status_code in (180, 200) and request.method == "INVITE":
            lines.append(f"Contact: <sip:{self.config.username}@{local_ip}:{self._local_port};transport={transport_str.lower()}>")
            lines.append("Allow: INVITE, ACK, CANCEL, BYE, NOTIFY, REFER, MESSAGE, OPTIONS, INFO, SUBSCRIBE")
            lines.append("User-Agent: Siedle-HA/1.0")
        
        if sdp:
            lines.extend([
                "Content-Type: application/sdp",
                f"Content-Length: {len(sdp)}",
                "",
                sdp,
            ])
        else:
            lines.extend(["Content-Length: 0", "", ""])
        
        return "\r\n".join(lines).encode('utf-8')
    
    def create_bye(self, call: SipCall) -> bytes:
        """Create SIP BYE message."""
        local_ip = self._get_local_ip()
        cseq = call.next_cseq()
        branch = uuid.uuid4().hex[:12]
        transport_str = self.config.transport_str
        
        to_header = f"<{_header_uri(call.to_uri)}>"
        if call.to_tag:
            to_header = f"<{_header_uri(call.to_uri)}>;tag={call.to_tag}"
        
        lines = [
            f"BYE {call.remote_target or call.to_uri} SIP/2.0",
            *(f"Route: {route}" for route in call.route_set),
            f"Via: SIP/2.0/{transport_str} {local_ip}:{self._local_port};rport;branch=z9hG4bK-{branch}",
            "Max-Forwards: 70",
            f"From: {call.local_from or f'<{call.from_uri}>;tag={call.from_tag}'}",
            f"To: {to_header}",
            f"Call-ID: {call.call_id}",
            f"CSeq: {cseq} BYE",
            "Content-Length: 0",
            "",
            "",
        ]
        
        return "\r\n".join(lines).encode('utf-8')
    
    def create_bye_for_incoming(self, invite: SipMessage) -> bytes:
        """Create the BYE for a call we answered (the peer sent the INVITE).

        RFC 3261 §12.2.1.1: in a request of our own the dialog parties swap —
        From is the To of the INVITE with the tag we answered with, To is the
        caller's From. The request goes to the caller's Contact along the
        recorded route.
        """
        local_ip = self._get_local_ip()
        local_party = invite.to_header or ""
        if ";tag=" not in local_party:
            local_party = f"{local_party};tag={self._dialog_to_tags.get(invite.call_id, '')}"
        contact = re.search(r"<([^>]+)>", invite.contact or "")
        target = contact.group(1) if contact else (invite.contact or "").strip()

        lines = [
            f"BYE {target} SIP/2.0",
            f"Via: SIP/2.0/{self.config.transport_str} {local_ip}:{self._local_port};rport;branch=z9hG4bK-{uuid.uuid4().hex[:12]}",
        ]
        lines.extend(f"Route: {route}" for route in invite.record_route_list)
        lines.extend([
            "Max-Forwards: 70",
            f"From: {local_party}",
            f"To: {invite.from_header}",
            f"Call-ID: {invite.call_id}",
            "CSeq: 1 BYE",
            "Content-Length: 0",
            "",
            "",
        ])
        return "\r\n".join(lines).encode('utf-8')

    def create_ack(self, call: SipCall, for_response: SipMessage) -> bytes:
        """Create SIP ACK message.

        RFC 3261 §17.1.1.3: the ACK for a non-2xx final response belongs to the
        INVITE transaction and must carry the INVITE's Via branch — with a new
        branch the server cannot match it (a FRITZ!Box answers 481). Only the
        ACK for a 2xx is a transaction of its own and gets a fresh branch.
        """
        local_ip = self._get_local_ip()
        if (for_response.status_code or 0) >= 300:
            branch = call.via_branch
        else:
            branch = f"z9hG4bK-{uuid.uuid4().hex[:12]}"
        transport_str = self.config.transport_str
        
        lines = [
            f"ACK {call.remote_target or call.to_uri} SIP/2.0",
            *(f"Route: {route}" for route in call.route_set),
            f"Via: SIP/2.0/{transport_str} {local_ip}:{self._local_port};rport;branch={branch}",
            "Max-Forwards: 70",
            f"From: {call.local_from or f'<{call.from_uri}>;tag={call.from_tag}'}",
            f"To: {for_response.to_header}",  # carries the to-tag of the response
            f"Call-ID: {call.call_id}",
            f"CSeq: {call.invite_cseq} ACK",  # Same CSeq number as the INVITE
            "Content-Length: 0",
            "",
            "",
        ]
        
        return "\r\n".join(lines).encode('utf-8')

    def create_cancel(self, call: SipCall) -> bytes:
        """Create a CANCEL for the pending INVITE of an outgoing call.

        RFC 3261 §9.1: Request-URI, Call-ID, To, From, the CSeq number and the
        top Via (including the branch) must equal those of the INVITE,
        otherwise the server cannot find the transaction to cancel.
        """
        local_ip = self._get_local_ip()
        transport_str = self.config.transport_str
        lines = [
            f"CANCEL {call.to_uri} SIP/2.0",
            f"Via: SIP/2.0/{transport_str} {local_ip}:{self._local_port};rport;branch={call.via_branch}",
            "Max-Forwards: 70",
            f"From: {call.local_from or f'<{call.from_uri}>;tag={call.from_tag}'}",
            f"To: <{_header_uri(call.to_uri)}>",
            f"Call-ID: {call.call_id}",
            f"CSeq: {call.invite_cseq} CANCEL",
            "Content-Length: 0",
            "",
            "",
        ]
        return "\r\n".join(lines).encode('utf-8')

    def connect(self) -> bool:
        """Connect to SIP server."""
        try:
            _LOGGER.debug("%s: Connecting to %s:%s (%s)...", self.name, self.config.host, self.config.port, self.config.transport.value)

            if self.config.transport == SipTransport.TLS:
                context = ssl.create_default_context()
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(30)
                self._ssl_socket = context.wrap_socket(sock, server_hostname=self.config.host)
                self._ssl_socket.connect((self.config.host, self.config.port))
                self._socket = self._ssl_socket
                self._local_ip = self._socket.getsockname()[0]
                self._local_port = self._socket.getsockname()[1]
                _LOGGER.debug("%s: TLS connected (local %s:%s)", self.name, self._local_ip, self._local_port)
            elif self.config.transport == SipTransport.TCP:
                self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self._socket.settimeout(30)
                self._socket.connect((self.config.host, self.config.port))
                self._local_ip = self._socket.getsockname()[0]
                self._local_port = self._socket.getsockname()[1]
                _LOGGER.debug("%s: TCP connected (local %s:%s)", self.name, self._local_ip, self._local_port)
            else:
                self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                self._socket.settimeout(5)
                self._socket.connect((self.config.host, self.config.port))
                actual_addr = self._socket.getsockname()
                self._local_ip = actual_addr[0]
                self._local_port = actual_addr[1]
                _LOGGER.debug("%s: UDP socket ready (local %s:%s)", self.name, self._local_ip, self._local_port)

            if self._stopped:
                # stop() ran while the server was answering and found no socket
                self._socket.close()
                self._socket = None
                return False

            self._connected = True
            return True

        except Exception as e:
            _LOGGER.error("%s: Connection failed: %s", self.name, e)
            self._connected = False
            return False
    
    def register(self) -> bool:
        """Register with SIP server."""
        if not self._connected:
            if not self.connect():
                return False

        # Cap recv timeout at 10s so executor threads don't block longer than needed
        try:
            self._socket.settimeout(10)
        except Exception:
            pass

        try:
            _LOGGER.debug("%s: Sending REGISTER to %s:%s (user=%s)", self.name, self.config.host, self.config.port, self.config.username)
            register_msg = self._create_register(with_auth=False)
            _LOGGER.debug("%s: REGISTER (%d bytes):\n%s", self.name, len(register_msg), register_msg.decode()[:800])
            self.send(register_msg)

            msg = self._recv_final_response()
            _LOGGER.debug("%s: Response: %s %s", self.name, msg.status_code, msg.status_text)

            self._extract_via_received(msg)

            if msg.status_code == 401 or msg.status_code == 407:
                www_auth = msg.headers.get("WWW-Authenticate") or msg.headers.get("Proxy-Authenticate", "")
                _LOGGER.debug("%s: Auth required (WWW-Authenticate present: %s)", self.name, bool(www_auth))

                if not www_auth:
                    _LOGGER.error("%s: No WWW-Authenticate header in 401. Headers: %s", self.name, list(msg.headers.keys()))
                    return False

                realm_match = re.search(r'realm="([^"]+)"', www_auth)
                nonce_match = re.search(r'nonce="([^"]+)"', www_auth)

                if realm_match and nonce_match:
                    self._realm = realm_match.group(1)
                    self._nonce = nonce_match.group(1)
                    _LOGGER.debug("%s: Auth challenge: realm=%s", self.name, self._realm)

                    auth_register = self._create_register(with_auth=True)
                    _LOGGER.debug("%s: Auth REGISTER:\n%s", self.name, _redact(auth_register.decode())[:800])
                    self.send(auth_register)

                    msg = self._recv_final_response()
                    _LOGGER.debug("%s: Auth response: %s %s", self.name, msg.status_code, msg.status_text)

                    self._extract_via_received(msg)

                    if msg.status_code == 200:
                        self._registered = True
                        self._apply_granted_expires(msg)
                        _LOGGER.info("%s: SIP registration successful", self.name)
                        if not self._external_ip:
                            self._discover_external_ip_via_stun()
                        self._log_sdp_address()
                        return True
                    else:
                        _LOGGER.error("%s: Registration failed: %s %s\n%s", self.name, msg.status_code, msg.status_text, msg.raw[:500])
                        return False
                else:
                    _LOGGER.error("%s: Could not extract realm/nonce from WWW-Authenticate", self.name)
            elif msg.status_code == 200:
                self._registered = True
                self._apply_granted_expires(msg)
                _LOGGER.info("%s: SIP registration successful (no auth)", self.name)
                if not self._external_ip:
                    self._discover_external_ip_via_stun()
                return True
            else:
                _LOGGER.error("%s: Unexpected REGISTER response: %s", self.name, msg.status_code)
                return False

        except Exception as e:
            _LOGGER.error("%s: Registration error: %s", self.name, e)
            return False
    
    def send(self, data: bytes):
        """Send data to server (thread-safe, whole message on streams)."""
        sock = self._socket
        if not sock:
            return
        with self._io_lock:
            if self.config.transport == SipTransport.UDP:
                sock.send(data)
            else:
                # send() may write only part of a message on a stream
                sock.sendall(data)

    def _wait_readable(self, sock, timeout: float) -> bool:
        """Wait for stream data without holding the I/O lock."""
        if hasattr(sock, "pending") and sock.pending():
            return True
        # poll(), not select(): select() fails for descriptors above 1023
        poller = select.poll()
        poller.register(sock, select.POLLIN)
        return bool(poller.poll(timeout * 1000))
    
    def _log_sdp_address(self):
        """Report which address goes into the SDP after registering."""
        if self._external_ip:
            _LOGGER.debug("%s: External IP for SDP: %s", self.name, self._external_ip)
        elif not _is_private_ip(self.config.host):
            # A server in our own network is reached with the local address.
            _LOGGER.warning("%s: Could not determine external IP — RTP may fail behind NAT", self.name)

    def _discover_external_ip_via_stun(self):
        """Use STUN to discover our public IP address."""
        if _is_private_ip(self.config.host):
            # A server in our own network sees our real address. Without a
            # Via received= there is no NAT on the way, and the public address
            # from STUN would send its RTP and BYE out to the internet.
            _LOGGER.info(f"{self.name}: SIP server {self.config.host} is on LAN, skipping STUN")
            return
        try:
            from .stun_client import discover_external_address
            _LOGGER.info(f"{self.name}: Attempting STUN discovery for external IP...")
            ip, port = discover_external_address()
            if ip:
                self._external_ip = ip
                self._external_port = port
                _LOGGER.info(f"{self.name}: STUN discovered external address: {ip}:{port}")
            else:
                _LOGGER.warning(f"{self.name}: STUN discovery failed - no external IP found")
        except ImportError:
            _LOGGER.warning(f"{self.name}: STUN client not available")
        except Exception as e:
            _LOGGER.error(f"{self.name}: STUN discovery error: {e}")
    
    # A buffer this full without one complete message is not SIP anymore.
    MAX_RX_BUFFER = 65536

    def _pop_message(self) -> Optional[bytes]:
        """Take one complete SIP message off the stream buffer.

        TCP and TLS deliver a byte stream: one recv() may hold half a message
        or several. The end of a message is the blank line after the headers
        plus Content-Length bytes of body (RFC 3261 §18.3).

        Raises ConnectionAbortedError if the stream cannot be framed.
        """
        buf = self._rx_buffer.lstrip(b"\r\n")  # keepalive CRLFs between messages
        self._rx_buffer = buf
        end = buf.find(b"\r\n\r\n")
        if end < 0:
            if len(buf) > self.MAX_RX_BUFFER:
                self._rx_buffer = b""
                raise ConnectionAbortedError(f"{len(buf)} bytes without SIP message boundary")
            return None
        length = re.search(rb"(?im)^(?:Content-Length|l)[ \t]*:[ \t]*(\d+)", buf[:end])
        total = end + 4 + (int(length.group(1)) if length else 0)
        if total > self.MAX_RX_BUFFER:
            # Never buffer towards a size the peer merely announced. The
            # stream cannot be resynchronised either: the body bytes that
            # follow would be parsed as messages. Give up the connection;
            # the health monitor reconnects.
            self._rx_buffer = b""
            raise ConnectionAbortedError(f"SIP message announces {total} bytes")
        if len(buf) < total:
            return None
        self._rx_buffer = buf[total:]
        return buf[:total]

    def _recv_blocking(self) -> bytes:
        """Receive one whole message, waiting up to the socket timeout."""
        if self.config.transport == SipTransport.UDP:
            return self._socket.recv(4096)
        while True:
            data = self._pop_message()
            if data:
                return data
            chunk = self._socket.recv(4096)
            if not chunk:
                return b""
            self._rx_buffer += chunk

    def _recv_final_response(self) -> SipMessage:
        """Receive the answer to a REGISTER, skipping provisional responses."""
        while True:
            msg = self.parse_message(self._recv_blocking())
            if not msg.status_code or msg.status_code >= 200:
                return msg

    def recv(self, timeout: float = 0.1) -> Optional[SipMessage]:
        """Receive and parse message with timeout."""
        try:
            stream = self.config.transport != SipTransport.UDP
            if stream:
                buffered = self._pop_message()
                if buffered:
                    return self.parse_message(buffered)
            sock = self._socket
            sock.settimeout(timeout)
            if stream:
                # Senders must never wait behind an idle read
                if not self._wait_readable(sock, timeout):
                    return None
                with self._io_lock:
                    data = sock.recv(4096)
            else:
                data = sock.recv(4096)
            if data:
                self._last_recv_time = time.time()
                if stream:
                    self._rx_buffer += data
                    data = self._pop_message()
                    if not data:
                        return None
                return self.parse_message(data)
            else:
                # Empty data = connection closed by peer
                if self._running:
                    _LOGGER.warning(f"{self.name}: Connection closed by remote (empty recv)")
                    self._connection_lost = True
                return None
        except socket.timeout:
            pass
        except ssl.SSLWantReadError:
            pass
        except BlockingIOError:
            pass
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as e:
            if self._running:
                _LOGGER.warning(f"{self.name}: Connection lost: {e}")
                self._connection_lost = True
        except ssl.SSLError as e:
            if self._running:
                _LOGGER.warning(f"{self.name}: TLS error (connection may be dead): {e}")
                self._connection_lost = True
        except OSError as e:
            if self._running:
                _LOGGER.warning(f"{self.name}: Socket error: {e}")
                self._connection_lost = True
        except Exception as e:
            if self._running:
                _LOGGER.debug(f"{self.name}: Receive error: {e}")
        return None
    
    def start_listen_loop(self):
        """Start background listen loop."""
        if self._listen_thread and self._listen_thread.is_alive():
            return
        
        self._running = True
        self._connection_lost = False
        if self._stopped:
            self._running = False
            self._connection_lost = True
            return
        self._last_recv_time = time.time()
        self._last_register_time = time.time()
        self._listen_thread = threading.Thread(target=self._listen_loop, daemon=True)
        self._listen_thread.start()
        
        # Start keepalive thread
        self._keepalive_thread = threading.Thread(target=self._keepalive_loop, daemon=True)
        self._keepalive_thread.start()
    
    def _listen_loop(self):
        """Background listen loop."""
        _LOGGER.info(f"{self.name}: Listen loop started - waiting for incoming SIP messages...")
        while self._running and not self._connection_lost:
            msg = self.recv(timeout=0.5)
            if msg and (msg.method or msg.status_code):
                _LOGGER.debug(f"{self.name}: Received: method={msg.method}, status={msg.status_code}")
                
                # Filter responses to keepalive/re-register (OPTIONS, REGISTER)
                # Only forward INVITE/BYE/ACK/CANCEL related responses to callbacks
                if not msg.is_request and msg.status_code:
                    self._extract_via_received(msg)
                    cseq_header = msg.cseq or ""
                    cseq_method = cseq_header.split()[-1] if cseq_header.strip() else ""
                    if cseq_method == "OPTIONS":
                        # Keepalive response — silently ignore
                        continue
                    elif cseq_method == "REGISTER":
                        if msg.status_code == 200:
                            _LOGGER.debug(f"{self.name}: Re-REGISTER successful")
                            self._register_pending_since = 0.0
                            self._registered = True
                            self._apply_granted_expires(msg)
                        elif msg.status_code in (401, 407):
                            # Nonce expired — extract new nonce and retry
                            self._handle_register_auth_challenge(msg)
                        elif msg.status_code >= 300:
                            # A refresh the server refuses means we are no
                            # longer reachable for INVITEs. Let the health
                            # monitor do a full reconnect instead of carrying
                            # on as "registered".
                            _LOGGER.warning(
                                "%s: Re-REGISTER rejected: %s %s - reconnecting",
                                self.name, msg.status_code, msg.status_text,
                            )
                            self._registered = False
                            self._connection_lost = True
                        else:
                            _LOGGER.debug(f"{self.name}: REGISTER response {msg.status_code}")
                        continue
                
                self._notify_callbacks(msg)
        if self._connection_lost:
            _LOGGER.warning("%s: Listen loop ended — connection lost, notifying for reconnect", self.name)
        else:
            _LOGGER.debug("%s: Listen loop ended", self.name)
    
    def _handle_register_auth_challenge(self, msg: SipMessage):
        """Handle 401/407 from REGISTER by extracting new nonce and retrying."""
        is_proxy = (msg.status_code == 407)
        auth_header_name = "Proxy-Authenticate" if is_proxy else "WWW-Authenticate"
        auth_value = msg.headers.get(auth_header_name, "")
        if not auth_value:
            auth_value = msg.headers.get("WWW-Authenticate") or msg.headers.get("Proxy-Authenticate", "")
        
        realm_match = re.search(r'realm="([^"]+)"', auth_value)
        nonce_match = re.search(r'nonce="([^"]+)"', auth_value)
        
        if realm_match and nonce_match:
            self._realm = realm_match.group(1)
            self._nonce = nonce_match.group(1)
            # Answer the challenge once per refresh. A second 401 means the
            # credentials themselves are rejected; retrying would loop.
            if self._re_register_auth_sent:
                _LOGGER.warning(
                    f"{self.name}: REGISTER rejected again after authentication "
                    f"({msg.status_code}) - reconnecting"
                )
                self._registered = False
                self._connection_lost = True
                return
            self._re_register_auth_sent = True
            _LOGGER.debug(f"{self.name}: Got new nonce from REGISTER {msg.status_code}, retrying re-REGISTER...")
            try:
                if self._socket and self._connected:
                    self.send(self._create_register(with_auth=True))
            except Exception as e:
                _LOGGER.warning(f"{self.name}: Re-REGISTER retry failed: {e}")
        else:
            _LOGGER.debug(f"{self.name}: REGISTER {msg.status_code} without parseable auth header")
    
    def _apply_granted_expires(self, msg: SipMessage):
        """Refresh at half the registration time the server granted.

        We ask for 3600 s, but a registrar may grant less (Contact ;expires=
        or an Expires header). With the fixed 300 s refresh a grant below
        300 s let the registration lapse between refreshes.
        """
        granted = None
        contact = msg.headers.get("Contact") or msg.headers.get("m") or ""
        # Other devices of the account may be listed too; the shortest wins.
        listed = re.findall(r";\s*expires\s*=\s*(\d+)", contact, re.IGNORECASE)
        if listed:
            granted = min(int(v) for v in listed)
        elif (msg.headers.get("Expires") or "").strip().isdigit():
            granted = int(msg.headers["Expires"].strip())
        if granted:
            interval = max(30, min(300, granted // 2))
            if interval != self.re_register_interval:
                _LOGGER.debug(
                    "%s: Server granted %ss - re-REGISTER every %ss",
                    self.name, granted, interval,
                )
                self.re_register_interval = interval

    def _keepalive_loop(self):
        """Periodic keepalive and re-registration loop."""
        _LOGGER.debug("%s: Keepalive loop started (OPTIONS every %ss, re-REGISTER every %ss)", self.name, self.keepalive_interval, self.re_register_interval)
        while self._running and not self._connection_lost:
            time.sleep(1)
            now = time.time()
            
            # Check for receive timeout (possible dead connection)
            if self._last_recv_time > 0 and (now - self._last_recv_time) > self.recv_timeout:
                _LOGGER.warning(f"{self.name}: No data received for {int(now - self._last_recv_time)}s — connection likely dead")
                self._connection_lost = True
                break
            
            # Send OPTIONS keepalive
            if (now - self._last_recv_time) > self.keepalive_interval:
                try:
                    self._send_options_keepalive()
                except Exception as e:
                    _LOGGER.warning(f"{self.name}: Failed to send keepalive OPTIONS: {e}")
                    self._connection_lost = True
                    break
            
            # A re-REGISTER that got no final answer means the registration
            # is about to lapse unnoticed (RFC 3261 Timer F: 32 s).
            if self._register_pending_since and (now - self._register_pending_since) > 32:
                _LOGGER.warning(f"{self.name}: No answer to re-REGISTER after 32s - reconnecting")
                self._registered = False
                self._connection_lost = True
                break

            # Re-register periodically
            if (now - self._last_register_time) > self.re_register_interval:
                try:
                    _LOGGER.debug("%s: Sending re-REGISTER (periodic refresh)", self.name)
                    self._send_re_register()
                    self._last_register_time = now
                except Exception as e:
                    _LOGGER.warning(f"{self.name}: Re-REGISTER failed: {e}")
                    self._connection_lost = True
                    break
        
        _LOGGER.debug("%s: Keepalive loop ended (connection_lost=%s)", self.name, self._connection_lost)
    
    def _send_options_keepalive(self):
        """Send SIP OPTIONS as keepalive to detect dead connections."""
        if not self._socket or not self._connected:
            return
        local_ip = self._get_local_ip()
        cseq = self._next_cseq()
        branch = uuid.uuid4().hex[:12]
        transport_str = self.config.transport_str
        
        options_msg = (
            f"OPTIONS sip:{self.config.host} SIP/2.0\r\n"
            f"Via: SIP/2.0/{transport_str} {local_ip}:{self._local_port};rport;branch=z9hG4bK-{branch}\r\n"
            f"Max-Forwards: 70\r\n"
            f"From: <sip:{self.config.username}@{self.config.host}>;tag={self._from_tag}\r\n"
            f"To: <sip:{self.config.host}>\r\n"
            f"Call-ID: {self._call_id}@{local_ip}\r\n"
            f"CSeq: {cseq} OPTIONS\r\n"
            f"User-Agent: Siedle-HA/1.0\r\n"
            f"Content-Length: 0\r\n"
            f"\r\n"
        )
        self.send(options_msg.encode('utf-8'))
    
    def _send_re_register(self):
        """Send a re-REGISTER to refresh registration."""
        if not self._socket or not self._connected:
            return
        # Start every refresh without credentials and answer the server's 401
        # challenge with a fresh nonce (_handle_register_auth_challenge).
        # Re-using the nonce of the previous registration makes the FRITZ!Box
        # reject it and log "Anmeldung ... nicht erfolgreich" every time.
        self._re_register_auth_sent = False
        register_msg = self._create_register(with_auth=False)
        self._register_pending_since = time.time()
        self.send(register_msg)
        _LOGGER.debug(f"{self.name}: Re-REGISTER sent")
    
    def stop(self):
        """Stop connection and listen loop."""
        self._stopped = True
        self._running = False
        self._registered = False
        self._connected = False
        self._connection_lost = True
        
        if self._socket:
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None
        
        # Wait for threads to end
        if self._listen_thread and self._listen_thread.is_alive():
            self._listen_thread.join(timeout=3.0)
        if self._keepalive_thread and self._keepalive_thread.is_alive():
            self._keepalive_thread.join(timeout=3.0)
        
        _LOGGER.info(f"{self.name}: Connection closed")
    
    @property
    def connection_lost(self) -> bool:
        """True if the connection was detected as dead."""
        return self._connection_lost


def _call_locked(method):
    """Run a SipCallManager method under the call-state lock.

    The calls, the state and the RTP bridge are changed from both listen
    threads, the forward and hangup timers, the health monitor and Home
    Assistant jobs. Unserialised, a CANCEL racing the phone's 200 OK or the
    forward timeout racing a late answer ended the call while the other path
    was still bridging it. The lock is re-entrant: handlers call _end_call().
    """
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._call_lock:
            return method(self, *args, **kwargs)
    return wrapper


class SipCallManager:
    """
    Manages SIP calls between Siedle door station and external SIP servers.
    
    Features:
    - Doorbell detection via SIP INVITE
    - Call forwarding to external SIP server
    - Incoming calls from external server to door station
    - Call recording
    """
    
    def __init__(
        self,
        siedle_config: SipConfig,
        external_config: Optional[SipConfig] = None,
        forward_to_number: Optional[str] = None,
        forward_enabled: bool = True,
        forward_from_number: Optional[str] = None,
        auto_answer: bool = False,
        recording_enabled: bool = False,
        recording_path: Optional[str] = None,
        recording_duration: Optional[int] = None,
        # F1: Call Timeout
        forward_timeout: int = 30,
        # F6: Time-Based Forwarding
        forward_schedule_enabled: bool = False,
        forward_schedule_start: str = "00:00",
        forward_schedule_end: str = "23:59",
        forward_schedule_days: Optional[List[int]] = None,
        # F7: Announcement
        # F8: DTMF Door Opener
        dtmf_enabled: bool = False,
        dtmf_door_code: str = "#",
        dtmf_light_code: str = "*",
        # F12: Doorbell Buttons
        doorbell_buttons: Optional[List[Dict[str, str]]] = None,
    ):
        self.siedle_config = siedle_config
        self.external_config = external_config
        # forward_to_number is what a doorbell ring looks at; the forwarding
        # switch clears and restores it from the configured value.
        self.configured_forward_to_number = forward_to_number or None
        self.forward_to_number = self.configured_forward_to_number if forward_enabled else None
        self.forward_from_number = forward_from_number
        self.auto_answer = auto_answer
        self.recording_enabled = recording_enabled
        self.recording_path = recording_path
        self.recording_duration = recording_duration
        
        # F1: Call Timeout
        self.forward_timeout = forward_timeout
        self._forward_timeout_timer: Optional[threading.Timer] = None
        
        # F6: Time-Based Forwarding
        self.forward_schedule_enabled = forward_schedule_enabled
        self.forward_schedule_start = forward_schedule_start
        self.forward_schedule_end = forward_schedule_end
        self.forward_schedule_days = forward_schedule_days or [0, 1, 2, 3, 4, 5, 6]
        
        # F7: Announcement
        
        # F8: DTMF Door Opener
        self.dtmf_enabled = dtmf_enabled
        self.dtmf_door_code = dtmf_door_code
        self.dtmf_light_code = dtmf_light_code
        
        # F12: Doorbell Buttons
        self.doorbell_buttons = doorbell_buttons or []
        
        # Connections
        self._siedle_conn: Optional[SipConnection] = None
        self._external_conn: Optional[SipConnection] = None
        
        # Active calls
        self._siedle_call: Optional[SipCall] = None
        # Call-IDs of doorbell INVITEs already handled, with the time they were
        # seen. SIP retransmits INVITEs and proxies fork them, so without this
        # a single doorbell press produced one forwarded call per copy.
        self._handled_call_ids: Dict[str, float] = {}
        # True while a call we placed ourselves (call_door) is in progress.
        self._door_call_outgoing = False
        # hangup() on a ringing doorbell call answers it and sends BYE once
        # the ACK is in.
        self._hangup_after_ack = False
        self._hangup_lock = threading.Lock()
        self._call_lock = threading.RLock()  # see _call_locked
        self._external_call: Optional[SipCall] = None
        
        # State
        self._state = CallState.IDLE
        self._running = False
        self._stop_event = threading.Event()  # wakes the health monitor on stop()
        
        # Callbacks (support multiple callbacks per event)
        self._on_doorbell_callbacks: List[Callable[[dict], None]] = []
        self._on_call_state_change_callbacks: List[Callable[[CallState, dict], None]] = []
        self._on_incoming_external_callbacks: List[Callable[[dict], None]] = []
        self._on_dtmf_action_callbacks: List[Callable[[str, str], None]] = []  # (action, code)
        
        # RTP Bridge (will be set externally)
        self.rtp_bridge: Optional[Any] = None
        
        # Siedle API reference (for DTMF door opener)
        self.siedle_api: Optional[Any] = None
        
        # Recording
        self._dtmf_door_opened = False  # during the current call
        self._door_offer = ""  # SDP of the current call_door call
        self._door_media_ready = False
        self._recording_task: Optional[asyncio.Task] = None
        self._current_recording_file: Optional[str] = None
        
        # F2: Current forwarding target index (for sequential forwarding)
        self._forward_target_index: int = 0
        # (Call-ID, CSeq) of the last SIP INFO handled, to drop retransmissions
        self._last_info: Optional[Tuple[Optional[str], Optional[str]]] = None
    
    @property
    def state(self) -> CallState:
        return self._state
    
    @property
    def is_call_active(self) -> bool:
        return self._state in (CallState.CONNECTED, CallState.RECORDING, CallState.RINGING_IN, CallState.RINGING_OUT)
    
    def set_on_doorbell(self, callback: Callable[[dict], None]):
        """Add doorbell callback."""
        if callback not in self._on_doorbell_callbacks:
            self._on_doorbell_callbacks.append(callback)
    
    def set_on_call_state_change(self, callback: Callable[[CallState, dict], None]):
        """Add call state change callback."""
        if callback not in self._on_call_state_change_callbacks:
            self._on_call_state_change_callbacks.append(callback)
    
    def set_on_incoming_external(self, callback: Callable[[dict], None]):
        """Add incoming external call callback."""
        if callback not in self._on_incoming_external_callbacks:
            self._on_incoming_external_callbacks.append(callback)
    
    def set_on_dtmf_action(self, callback: Callable[[str, str], None]):
        """Register callback for DTMF actions (action_type, code)."""
        if callback not in self._on_dtmf_action_callbacks:
            self._on_dtmf_action_callbacks.append(callback)
    
    def _is_in_forward_window(self) -> bool:
        """Check if current time is within the forwarding schedule (F6).
        
        Returns True if forwarding should be active right now.
        Always returns True if schedule is disabled.
        """
        if not self.forward_schedule_enabled:
            return True
        
        from datetime import datetime as dt
        now = dt.now()
        
        # Check day of week (0=Monday, 6=Sunday)
        if now.weekday() not in self.forward_schedule_days:
            _LOGGER.info(f"Forward schedule: day {now.weekday()} not in {self.forward_schedule_days}")
            return False
        
        # Parse start/end times
        try:
            start_h, start_m = map(int, self.forward_schedule_start.split(":"))
            end_h, end_m = map(int, self.forward_schedule_end.split(":"))
        except ValueError:
            _LOGGER.warning(f"Invalid schedule times: {self.forward_schedule_start} - {self.forward_schedule_end}")
            return True
        
        now_minutes = now.hour * 60 + now.minute
        start_minutes = start_h * 60 + start_m
        end_minutes = end_h * 60 + end_m
        
        # Handle midnight crossing (e.g. 23:00 - 02:00)
        if start_minutes <= end_minutes:
            in_window = start_minutes <= now_minutes <= end_minutes
        else:
            # Midnight wrap: in window if AFTER start OR BEFORE end
            in_window = now_minutes >= start_minutes or now_minutes <= end_minutes
        
        if not in_window:
            _LOGGER.info(f"Forward schedule: {now.strftime('%H:%M')} outside {self.forward_schedule_start}-{self.forward_schedule_end}")
        
        return in_window
    
    @_call_locked
    def set_forwarding_enabled(self, enabled: bool):
        """Turn doorbell forwarding on or off at runtime (forwarding switch)."""
        self.forward_to_number = self.configured_forward_to_number if enabled else None
        _LOGGER.info("Call forwarding %s", "enabled" if self.forward_to_number else "disabled")

    def _get_forward_targets(self) -> List[str]:
        """Get list of forwarding targets (F2).
        
        Supports comma-separated numbers in forward_to_number.
        Returns list of SIP numbers to try sequentially.
        """
        if not self.forward_to_number:
            return []
        return [n.strip() for n in self.forward_to_number.split(",") if n.strip()]
    
    def _start_forward_timeout(self):
        """Start forward timeout timer (F1).
        
        If external phone doesn't answer within timeout seconds,
        cancel the call and try next target or fall back.
        """
        if self.forward_timeout <= 0:
            return
        
        self._cancel_forward_timeout()
        
        def _on_timeout():
            _LOGGER.warning(f"Forward timeout ({self.forward_timeout}s) — external phone didn't answer")
            
            self._cancel_external_invite()
            if not self._forward_to_next_target():
                # No more targets — fall back to recording or end call
                _LOGGER.info("All forward targets exhausted")
                if self._can_answer_locally():
                    _LOGGER.info("Falling back to recording-only mode")
                    self._answer_siedle_call()
                else:
                    self._end_call()
        
        def _locked_timeout():
            with self._call_lock:
                # cancel() no longer stops a timer that already fired and
                # was waiting for the lock: it must not act on a later state
                if self._forward_timeout_timer is not timer:
                    return
                _on_timeout()

        timer = threading.Timer(self.forward_timeout, _locked_timeout)
        timer.daemon = True
        self._forward_timeout_timer = timer
        timer.start()
        _LOGGER.info(f"Forward timeout started: {self.forward_timeout}s")
    
    def _cancel_forward_timeout(self):
        """Cancel any active forward timeout timer."""
        if self._forward_timeout_timer:
            self._forward_timeout_timer.cancel()
            self._forward_timeout_timer = None
    
    def _forward_to_next_target(self) -> bool:
        """Ring the next forwarding target (F2). Returns False if none is left."""
        targets = self._get_forward_targets()
        next_index = self._forward_target_index + 1
        if next_index >= len(targets) or not self._siedle_call:
            return False
        _LOGGER.info("Trying next target [%d/%d]", next_index + 1, len(targets))
        self._forward_target_index = next_index
        self._forward_to_external_target(targets[next_index])
        return True

    def _can_answer_locally(self) -> bool:
        """True if a doorbell call can be answered without a phone.

        A call we placed ourselves (call_door) is connected already.
        """
        return bool(self.auto_answer and self._siedle_call and self._siedle_call.invite_data)

    def _cancel_external_invite(self):
        """Give up the ringing external call: forget it, then send CANCEL.

        Forgetting it first makes the 487 that follows a stale response, which
        is only ACKed instead of being taken for a rejection of the call.
        """
        call, self._external_call = self._external_call, None
        if not call or not self._external_conn:
            return
        try:
            self._external_conn.send(self._external_conn.create_cancel(call))
            _LOGGER.info("CANCEL sent to current external target")
        except Exception as e:
            _LOGGER.warning(f"Failed to CANCEL external: {e}")
    
    def _build_cancel_for_invite(self) -> Optional[bytes]:
        """Build a CANCEL request for the current external INVITE."""
        if not self._external_call or not self._external_conn:
            return None
        
        return self._external_conn.create_cancel(self._external_call)
    
    def _setup_dtmf_detection(self):
        """Set up DTMF detection on the RTP bridge (F8)."""
        if not self.dtmf_enabled or not self.rtp_bridge:
            return
        
        def on_dtmf_digit(digit: str):
            """Handle individual DTMF digit."""
            _LOGGER.debug("DTMF digit from phone")
            
            # Check for single-character door opener code
            if len(self.dtmf_door_code) == 1 and digit == self.dtmf_door_code:
                _LOGGER.info("DTMF door opener triggered!")
                self._execute_dtmf_action("open_door", digit)
            
            # Check for single-character light code
            if len(self.dtmf_light_code) == 1 and digit == self.dtmf_light_code:
                _LOGGER.info("DTMF light toggle triggered!")
                self._execute_dtmf_action("toggle_light", digit)

            # Act on a multi-digit code with its last digit; hanging up right
            # after typing used to discard it. A code that is part of the
            # other one has to wait for the pause (on_dtmf_code).
            detector = self.rtp_bridge._dtmf_detector if self.rtp_bridge else None
            for action, own, other in (
                ("open_door", self.dtmf_door_code, self.dtmf_light_code),
                ("toggle_light", self.dtmf_light_code, self.dtmf_door_code),
            ):
                if detector and len(own) > 1 and own not in other and detector.check_immediate(own):
                    _LOGGER.info("DTMF %s (multi-digit) triggered!", action)
                    self._execute_dtmf_action(action, own)
                    break
        
        def on_dtmf_code(code: str):
            """Handle completed DTMF code sequence."""
            _LOGGER.info("DTMF code sequence received (%d digits)", len(code))
            
            # Check multi-digit codes
            if len(self.dtmf_door_code) > 1 and code.endswith(self.dtmf_door_code):
                _LOGGER.info("DTMF door opener (multi-digit) triggered!")
                self._execute_dtmf_action("open_door", code)
            elif len(self.dtmf_light_code) > 1 and code.endswith(self.dtmf_light_code):
                _LOGGER.info("DTMF light toggle (multi-digit) triggered!")
                self._execute_dtmf_action("toggle_light", code)
        
        self.rtp_bridge.set_dtmf_callbacks(
            on_digit=on_dtmf_digit,
            on_code=on_dtmf_code,
            code_timeout=3.0,
        )
        _LOGGER.info("DTMF detection configured")
    
    def _execute_dtmf_action(self, action: str, code: str):
        """Execute a DTMF-triggered action (F8).

        Runs in its own thread: the request to Siedle can take seconds, and
        the caller is the audio thread or holds the call lock.
        """
        threading.Thread(
            target=self._run_dtmf_action, args=(action, code, self._siedle_call), daemon=True
        ).start()

    def _run_dtmf_action(self, action: str, code: str, call: Optional[SipCall]):
        if self.siedle_api:
            try:
                contact_id = self._door_contact_id(call)
                if action == "open_door":
                    self.siedle_api.openDoor(contact_id)
                    if call is self._siedle_call:
                        self._dtmf_door_opened = True
                    _LOGGER.info("Door opened via DTMF!")
                elif action == "toggle_light":
                    self.siedle_api.turnOnLight(contact_id)
                    _LOGGER.info("Light toggled via DTMF!")
            except Exception as e:
                _LOGGER.error("DTMF action %s failed: %s", action, e)
                return
        
        # Notify callbacks
        for callback in self._on_dtmf_action_callbacks:
            try:
                callback(action, code)
            except Exception as e:
                _LOGGER.error(f"DTMF action callback error: {e}")

    def _door_contact_id(self, call: Optional[SipCall]) -> str:
        """Return the contact ID of the door station in this call.

        With several doors and no match nothing may be opened: it could be
        the wrong door.
        """
        number = None
        if call:
            peer = self._extract_uri(call.from_uri if call.invite_data else call.to_uri)
            number = peer.split("@")[0].split(":")[-1]

        def match(doors):
            return next((door["id"] for door in doors
                         if number and str((door.get("phone") or {}).get("callNumber")) == number), None)

        contact_id = match(self.siedle_api.get_contacts(contact_type="DOOR"))
        if contact_id:
            return contact_id
        # The list dates from the start; a door may have been added since
        if not self.siedle_api.refresh_contacts():
            raise ValueError("the list of door stations could not be loaded")
        doors = self.siedle_api.get_contacts(contact_type="DOOR")
        contact_id = match(doors)
        if contact_id:
            return contact_id
        if len(doors) == 1:
            return doors[0]["id"]
        raise ValueError(f"cannot tell which of {len(doors)} door stations is calling")

    def _identify_doorbell_button(self, caller_id: str, from_header: str) -> Optional[str]:
        """Identify which doorbell button was pressed (F12).
        
        Matches caller_id against configured doorbell button patterns.
        Returns the button name or None.
        """
        if not self.doorbell_buttons:
            return None
        
        for button in self.doorbell_buttons:
            pattern = button.get("pattern", "")
            name = button.get("name", "")
            if pattern and pattern in caller_id:
                _LOGGER.info(f"Doorbell button identified: '{name}' (pattern '{pattern}' matched '{caller_id}')")
                return name
            if pattern and pattern in (from_header or ""):
                _LOGGER.info(f"Doorbell button identified: '{name}' (pattern '{pattern}' in From header)")
                return name
        
        return None
    
    def _set_state(self, new_state: CallState, data: Optional[dict] = None):
        """Update call state and notify."""
        old_state = self._state
        self._state = new_state
        _LOGGER.info(f"SIP Call State: {old_state.value} -> {new_state.value}")
        
        # Notify all registered callbacks
        for callback in self._on_call_state_change_callbacks:
            try:
                callback(new_state, data or {})
            except Exception as e:
                _LOGGER.error(f"Call state callback error: {e}")
    
    # A doorbell press keeps producing INVITE copies for a while: UDP
    # retransmissions run for ~32s, and proxies may fork the call.
    DUPLICATE_INVITE_WINDOW = 60.0

    def _is_duplicate_invite(self, call_id: str) -> bool:
        """Return True if this INVITE belongs to a doorbell we already handled."""
        now = time.time()
        # Drop entries that are older than any retransmission could be
        for old_id, seen in list(self._handled_call_ids.items()):
            if now - seen > self.DUPLICATE_INVITE_WINDOW:
                del self._handled_call_ids[old_id]

        if call_id in self._handled_call_ids:
            self._handled_call_ids[call_id] = now
            return True

        self._handled_call_ids[call_id] = now
        return False

    def _belongs_to_call(self, conn: SipConnection, msg: SipMessage, call: Optional[SipCall]) -> bool:
        """Check a BYE or CANCEL against the current call; answer it if it is for another one.

        A new doorbell INVITE replaces the previous call, whose CANCEL or BYE
        may still arrive afterwards. It must not end the new call.
        """
        if call and msg.call_id == call.call_id:
            return True
        _LOGGER.info("%s: %s for a call that is not active - ignored", conn.name, msg.method)
        if msg.call_id in self._handled_call_ids:
            self._send_ok_response(conn, msg)
        else:
            conn.send(conn.create_response(msg, 481, "Call/Transaction Does Not Exist"))
        return False

    @_call_locked
    def _handle_siedle_message(self, msg: SipMessage):
        """Handle message from Siedle SIP server."""
        _LOGGER.debug(f"Siedle message: method={msg.method}, status={msg.status_code}, from={msg.from_header}")
        
        if msg.is_request and msg.method == "INVITE" and ";tag=" in (msg.to_header or ""):
            # A To tag marks a re-INVITE within a call, not a doorbell press
            self._handle_siedle_reinvite(msg)

        elif msg.is_request and msg.method == "INVITE":
            _LOGGER.warning("SIEDLE INVITE - DOORBELL! From: %s", msg.from_header)

            # A repeat of an INVITE we already handled is a retransmission or a
            # forked copy, not a second doorbell press. Acknowledge it so the
            # sender stops repeating, but do not ring anyone a second time.
            if msg.call_id and self._is_duplicate_invite(msg.call_id):
                _LOGGER.info(
                    "Duplicate INVITE for call-id %s — answering without re-processing",
                    msg.call_id,
                )
                try:
                    self._siedle_conn.send(
                        self._siedle_conn.create_response(msg, 100, "Trying")
                    )
                except Exception as e:
                    _LOGGER.debug("Could not answer duplicate INVITE: %s", e)
                return

            # Guard: If there's already an active call, clean it up first
            if self._siedle_call or self._state != CallState.IDLE:
                _LOGGER.warning("New INVITE while previous call active! state=%s, siedle_call=%s, external_call=%s",
                              self._state.value,
                              'yes (call_id=' + self._siedle_call.call_id + ')' if self._siedle_call else 'no',
                              'yes' if self._external_call else 'no')
                _LOGGER.warning("Cleaning up previous call before processing new INVITE...")
                self._end_call()
            
            # Log ALL headers for diagnostics (especially Via, Record-Route)
            _LOGGER.info(f"INVITE has {len(msg.via_list)} Via header(s):")
            for i, via in enumerate(msg.via_list):
                _LOGGER.info(f"  Via[{i}]: {via}")
            if msg.record_route_list:
                _LOGGER.info(f"INVITE has {len(msg.record_route_list)} Record-Route header(s):")
                for i, rr in enumerate(msg.record_route_list):
                    _LOGGER.info(f"  Record-Route[{i}]: {rr}")
            _LOGGER.debug(f"INVITE all headers: {msg.header_list}")
            
            # Send 100 Trying IMMEDIATELY to prevent retransmissions/timeout
            try:
                trying = self._siedle_conn.create_response(msg, 100, "Trying")
                self._siedle_conn.send(trying)
                _LOGGER.info("Sent 100 Trying to Siedle")
            except Exception as e:
                _LOGGER.error(f"Failed to send 100 Trying: {e}")

            # The Siedle app answers every incoming call with 180 right away.
            # Without it the server connects the call but sends silence
            # instead of the door audio.
            try:
                self._siedle_conn.send(self._siedle_conn.create_response(msg, 180, "Ringing"))
                _LOGGER.info("Sent 180 Ringing to Siedle")
            except Exception as e:
                _LOGGER.error(f"Failed to send 180 Ringing: {e}")
            
            # Extract caller info
            from_match = re.search(r'<sip:([^@>]+)@([^>]+)>', msg.from_header or "")
            caller_id = from_match.group(1) if from_match else "unknown"
            caller_host = from_match.group(2) if from_match else "unknown"
            
            data = {
                "source": "siedle",
                "from": msg.from_header,
                "call_id": msg.call_id,
                "caller_id": caller_id,
                "caller_host": caller_host,
            }
            
            _LOGGER.debug("Siedle INVITE SDP:\n%s", _redact(msg.body or ""))

            # F12: Identify doorbell button
            button_name = self._identify_doorbell_button(caller_id, msg.from_header)
            if button_name:
                data["button_name"] = button_name
            
            _LOGGER.info(f"Doorbell data: caller_id={caller_id}, call_id={msg.call_id}, button={button_name or 'default'}")
            
            # Notify all doorbell callbacks
            if self._on_doorbell_callbacks:
                for callback in self._on_doorbell_callbacks:
                    try:
                        _LOGGER.debug("Calling doorbell callback...")
                        callback(data)
                        _LOGGER.debug("Doorbell callback completed")
                    except Exception as e:
                        _LOGGER.error(f"Doorbell callback error: {e}")
                        _LOGGER.exception(e)
            else:
                _LOGGER.warning("No doorbell callbacks registered!")
            
            # Store call info for forwarding
            self._siedle_call = SipCall(
                call_id=msg.call_id,
                from_uri=msg.from_header,
                to_uri=msg.to_header,
                from_tag=self._extract_tag(msg.from_header),
                state=CallState.RINGING_IN,
                remote_rtp_host=msg.get_sdp_connection_ip(),
                remote_rtp_port=msg.get_sdp_media_port() or 0,
                invite_data=msg.raw.encode('utf-8'),
            )
            
            self._set_state(CallState.RINGING_IN, data)
            
            # Reset sequential forwarding index
            self._forward_target_index = 0
            
            # If forwarding enabled and external server connected
            # F6: Check schedule before forwarding
            if (self.forward_to_number and self._external_conn and 
                self._external_conn.registered and self._is_in_forward_window()):
                self._forward_to_external()
            elif self.auto_answer:
                if not self._is_in_forward_window():
                    _LOGGER.info("Forward schedule inactive — answering locally")
                self._answer_siedle_call()
        
        elif msg.is_request and msg.method == "BYE":
            if not self._belongs_to_call(self._siedle_conn, msg, self._siedle_call):
                return
            _LOGGER.info("Siedle: BYE received - call ended")
            self._send_ok_response(self._siedle_conn, msg)
            self._end_call()
        
        elif msg.is_request and msg.method == "CANCEL":
            if not self._belongs_to_call(self._siedle_conn, msg, self._siedle_call):
                return
            _LOGGER.info("Siedle: CANCEL received — caller hung up before answer")
            self._send_ok_response(self._siedle_conn, msg)
            
            # Also send 487 Request Terminated for the original INVITE,
            # unless it already got its final answer
            if (self._siedle_call and self._siedle_call.invite_data
                    and self._siedle_call.state == CallState.RINGING_IN):
                try:
                    original = SipConnection.parse_message(self._siedle_call.invite_data)
                    response = self._siedle_conn.create_response(original, 487, "Request Terminated")
                    self._siedle_conn.send(response)
                    _LOGGER.info("487 Request Terminated sent to Siedle")
                except Exception as e:
                    _LOGGER.warning(f"Failed to send 487: {e}")
            
            # Full cleanup — cancel external call too if in progress
            if self._siedle_call:
                self._siedle_call.state = CallState.IDLE  # answered with 487
            self._end_call()
        
        elif msg.is_request and msg.method == "ACK":
            _LOGGER.info("Siedle: ACK received - call fully established, RTP should now flow")
            # ACK doesn't require a response
            if self._hangup_after_ack and self._siedle_call and msg.call_id == self._siedle_call.call_id:
                self._finish_answer_hangup()

        elif msg.is_request:
            self._answer_other_request(self._siedle_conn, msg)

        elif not msg.is_request:
            # Log all SIP responses (100, 180, 183, etc.)
            _LOGGER.debug(f"Siedle: SIP response {msg.status_code} {msg.status_text}")

            # Responses to a door call we placed ourselves (call_door service).
            # Late answers to an earlier call or to a BYE do not concern it.
            cseq = (msg.cseq or "").split()
            if len(cseq) != 2 or cseq[1].upper() != "INVITE" or not cseq[0].isdecimal():
                return
            status = msg.status_code or 0
            # Who answers, and why, tells how far a door call gets
            _LOGGER.debug("Siedle: %s details: %s", status, [
                (k, v) for k, v in msg.header_list if k.lower() in ("server", "reason", "warning")
            ])
            call = self._siedle_call
            if not (self._door_call_outgoing and call and msg.call_id == call.call_id
                    and int(cseq[0]) == call.invite_cseq):
                self._handle_stale_invite_response(msg, int(cseq[0]), self._siedle_conn)
            elif status in (180, 183):
                _LOGGER.info("Door call: %s %s", status, msg.status_text)
                if msg.body:
                    self._start_door_media(msg)
            elif status == 200:
                self._handle_door_call_answered(msg)
            elif status >= 300:
                self._siedle_conn.send(self._siedle_conn.create_ack(call, msg))
                if (status in (401, 407) and not call.auth_attempted
                        and self._take_challenge(self._siedle_conn, msg)):
                    _LOGGER.info("Door call: %s, INVITE sent again with credentials", status)
                    self._send_door_invite(call.to_uri, retry_of=call, proxy_auth=(status == 407))
                    return
                _LOGGER.warning("Door call rejected: %s %s", status, msg.status_text)
                call.state = CallState.IDLE  # finished, nothing left to CANCEL
                self._end_call()
    
    @_call_locked
    def _handle_external_message(self, msg: SipMessage):
        """Handle message from external SIP server."""
        if msg.is_request and msg.method == "INVITE":
            _LOGGER.info(f"External INVITE from: {msg.from_header}")
            
            # Check if from allowed number
            if self.forward_from_number:
                if self.forward_from_number not in (msg.from_header or ""):
                    _LOGGER.warning(f"Rejecting call from unauthorized number: {msg.from_header}")
                    response = self._external_conn.create_response(msg, 403, "Forbidden")
                    self._external_conn.send(response)
                    return
            
            # Notify all incoming external callbacks
            if self._on_incoming_external_callbacks:
                for callback in self._on_incoming_external_callbacks:
                    try:
                        callback({
                            "from": msg.from_header,
                            "call_id": msg.call_id,
                        })
                    except Exception as e:
                        _LOGGER.error(f"Incoming external callback error: {e}")
            
            # Calling the door station from the phone side is not implemented.
            # Decline instead of leaving the INVITE unanswered: it used to
            # replace the forwarded call in progress and leave the state stuck
            # in "ringing", while the server kept retransmitting the INVITE.
            call = self._external_call
            if call and msg.call_id == call.call_id:
                # re-INVITE within the forwarded call: refuse the change, the call goes on
                response = self._external_conn.create_response(msg, 488, "Not Acceptable Here")
            else:
                response = self._external_conn.create_response(msg, 603, "Decline")
            self._external_conn.send(response)
        
        elif not msg.is_request:
            self._handle_external_response(msg)
        
        elif msg.is_request and msg.method == "INFO":
            self._send_ok_response(self._external_conn, msg)
            self._handle_external_info(msg)
        
        elif msg.is_request and msg.method == "BYE":
            if not self._belongs_to_call(self._external_conn, msg, self._external_call):
                return
            _LOGGER.info("External: BYE received — phone hung up")
            self._send_ok_response(self._external_conn, msg)
            # Propagate: also hang up Siedle side
            _LOGGER.info("Propagating hangup to Siedle side...")
            self._end_call()

        elif msg.is_request and msg.method != "ACK":
            self._answer_other_request(self._external_conn, msg)
    
    def _handle_external_response(self, msg: SipMessage):
        """Handle a response from the external SIP server.

        Only responses to the pending INVITE (same Call-ID and CSeq number) may
        change the call. Everything else — responses to CANCEL/BYE, to an
        INVITE we already replaced or gave up, retransmissions — must not: a
        FRITZ!Box answers the superseded first INVITE of a digest handshake
        with a 481, and treating that as a rejection tore down the call that
        was just being set up.
        """
        status = msg.status_code or 0
        cseq_parts = (msg.cseq or "").split()
        cseq_num = int(cseq_parts[0]) if cseq_parts and cseq_parts[0].isdecimal() else None
        cseq_method = cseq_parts[-1] if cseq_parts else ""
        
        if cseq_method != "INVITE":
            _LOGGER.debug("External: %s response to %s — ignored", status, cseq_method or "unknown request")
            return
        
        call = self._external_call
        if not call or msg.call_id != call.call_id or cseq_num != call.invite_cseq:
            self._handle_stale_invite_response(msg, cseq_num)
            return
        
        if status == 100:
            _LOGGER.info("External: 100 Trying")
        
        elif status < 200:
            _LOGGER.info("External: Ringing...")
            # TODO: Optionally send 180 Ringing upstream to Siedle
        
        elif status < 300:
            # The server repeats the 200 OK until it sees our ACK
            self._external_conn.send(self._external_conn.create_ack(call, msg))
            if call.state == CallState.CONNECTED:
                _LOGGER.debug("External: retransmitted 200 OK — ACK sent again")
                return
            _LOGGER.info("External: 200 OK — Phone picked up! ACK sent")
            _LOGGER.debug("External 200 OK SDP:\n%s", _redact(msg.body or ""))
            
            # F1: Cancel forward timeout — phone answered
            self._cancel_forward_timeout()
            
            call.to_tag = self._extract_tag(msg.to_header)
            call.state = CallState.CONNECTED
            call.remote_rtp_port = msg.get_sdp_media_port() or 0
            call.remote_rtp_host = msg.get_sdp_connection_ip()
            _LOGGER.info(f"External RTP endpoint: {call.remote_rtp_host}:{call.remote_rtp_port}")
            
            # Now answer Siedle with bridging
            self._answer_siedle_and_bridge()
            state_data = {
                "external_host": call.remote_rtp_host,
                "external_port": call.remote_rtp_port,
            }
            if self._current_recording_file:
                state_data["recording_file"] = self._current_recording_file
            self._set_state(CallState.CONNECTED, state_data)
        
        else:
            # Final non-2xx response: always ACK it (RFC 3261 §17.1.1.3),
            # otherwise the server keeps retransmitting it over UDP.
            self._external_conn.send(self._external_conn.create_ack(call, msg))
            
            if status in (401, 407) and not call.auth_attempted:
                if self._take_challenge(self._external_conn, msg):
                    target = call.to_uri[len("sip:"):].split("@")[0]
                    self._send_external_invite(target, retry_of=call, proxy_auth=(status == 407))
                    _LOGGER.info("External: %s, INVITE sent again with credentials", status)
                    return
            
            _LOGGER.warning(f"External: Call rejected: {status} {msg.status_text}")
            # The INVITE transaction is finished — nothing left to CANCEL
            self._external_call = None
            self._cancel_forward_timeout()
            if self._forward_to_next_target():
                return
            # Forwarding failed — fall back to recording-only if auto_answer
            if self._can_answer_locally():
                _LOGGER.info("Forwarding failed, falling back to recording-only mode")
                self._answer_siedle_call()
            else:
                # Full cleanup — not just state reset
                _LOGGER.info("Forwarding failed, no fallback — cleaning up")
                self._end_call()
    
    @staticmethod
    def _take_challenge(conn: SipConnection, msg: SipMessage) -> bool:
        """Store realm and nonce of a 401/407 on the connection."""
        challenge = (
            msg.headers.get("Proxy-Authenticate" if msg.status_code == 407 else "WWW-Authenticate")
            or msg.headers.get("WWW-Authenticate")
            or msg.headers.get("Proxy-Authenticate", "")
        )
        realm = re.search(r'realm="([^"]+)"', challenge)
        nonce = re.search(r'nonce="([^"]+)"', challenge)
        if not realm or not nonce:
            _LOGGER.error("%s: Cannot handle %s without realm/nonce", conn.name, msg.status_code)
            return False
        conn._realm, conn._nonce = realm.group(1), nonce.group(1)
        return True

    @staticmethod
    def _retry_args(conn: SipConnection, retry_of: Optional[SipCall], to_uri: str,
                    proxy_auth: bool) -> dict:
        """create_invite() arguments that repeat retry_of with credentials."""
        if not retry_of:
            return {}
        return {
            "call_id": retry_of.call_id,
            "from_tag": retry_of.from_tag,
            "cseq": retry_of.invite_cseq + 1,
            "auth_header": (
                f'{"Proxy-Authorization" if proxy_auth else "Authorization"}: '
                f'Digest username="{conn.config.username}", '
                f'realm="{conn._realm}", '
                f'nonce="{conn._nonce}", '
                f'uri="{to_uri}", '
                f'response="{conn._compute_digest("INVITE", to_uri)}", '
                f'algorithm=MD5'
            ),
        }

    def _handle_stale_invite_response(self, msg: SipMessage, cseq_num: Optional[int],
                                      conn: Optional[SipConnection] = None):
        """Finish an INVITE transaction that no longer belongs to the active call.

        A final response still has to be ACKed, and a call that was answered
        after we gave up on it has to be hung up — otherwise the phone stays
        "connected" to nothing while the server repeats its 200 OK.
        """
        conn = conn or self._external_conn
        status = msg.status_code or 0
        if status < 200 or cseq_num is None or not msg.call_id:
            _LOGGER.debug("%s: %s for an INVITE that is no longer pending — ignored", conn.name, status)
            return
        
        branch = re.search(r'branch=([^;,\s]+)', msg.via or "")
        stale = SipCall(
            call_id=msg.call_id,
            from_uri=self._extract_uri(msg.from_header),
            to_uri=self._extract_uri(msg.to_header),
            from_tag=self._extract_tag(msg.from_header) or "",
            to_tag=self._extract_tag(msg.to_header),
            cseq=cseq_num + 1,
            via_branch=branch.group(1) if branch else "",
            invite_cseq=cseq_num,
            local_from=msg.from_header,
        )
        conn.send(conn.create_ack(stale, msg))
        if status < 300:
            conn.send(conn.create_bye(stale))
            _LOGGER.info("%s: 200 OK for a call we already gave up — ACK and BYE sent", conn.name)
        else:
            _LOGGER.debug("%s: %s %s for an INVITE that is no longer pending — ACK sent", conn.name, status, msg.status_text)
    
    def _handle_external_info(self, msg: SipMessage):
        """Evaluate a SIP INFO from the phone side as a DTMF key press.

        Some servers (FRITZ!Box) deliver key presses as SIP INFO instead of, or
        in addition to, RFC 4733 telephone-events in the RTP stream.
        """
        call = self._external_call
        if not call or msg.call_id != call.call_id:
            return
        if self._last_info == (msg.call_id, msg.cseq):
            return  # retransmission
        self._last_info = (msg.call_id, msg.cseq)
        
        content_type = next(
            (v for k, v in msg.header_list if k.lower() in ("content-type", "c")), ""
        ).lower()
        body = msg.body.strip()
        _LOGGER.debug("External: INFO (%s)", content_type)
        
        digit = None
        if "dtmf-relay" in content_type:
            signal = re.search(r'Signal\s*=\s*(\S+)', body, re.IGNORECASE)
            digit = signal.group(1) if signal else None
        elif "application/dtmf" in content_type:
            digit = body
        digit = {"10": "*", "11": "#"}.get(digit, digit)
        
        if digit and len(digit) == 1 and digit.upper() in "0123456789*#ABCD":
            if self.rtp_bridge:
                self.rtp_bridge.inject_dtmf_digit(digit.upper())
        else:
            _LOGGER.debug("External: INFO carries no DTMF digit — ignored")
    
    @staticmethod
    def _extract_uri(header: Optional[str]) -> str:
        """Extract the URI from a From/To header value."""
        match = re.search(r'<([^>]+)>', header or "")
        return match.group(1) if match else (header or "").split(";")[0].strip()
    
    def _extract_tag(self, header: Optional[str]) -> Optional[str]:
        """Extract tag from SIP header."""
        if not header:
            return None
        match = re.search(r'tag=([^;>\s]+)', header)
        return match.group(1) if match else None
    
    # Requests accepted without acting on them; anything else gets 501.
    _ACCEPTED_REQUESTS = ("OPTIONS", "UPDATE", "INFO", "NOTIFY", "PRACK", "MESSAGE", "CANCEL")

    def _answer_other_request(self, conn: SipConnection, msg: SipMessage):
        """Answer requests the call logic does not handle.

        Left unanswered, an OPTIONS ping can get the contact marked as
        unreachable, and an UPDATE (session refresh) ends the call after 32 s.
        """
        try:
            if msg.method in self._ACCEPTED_REQUESTS:
                response = conn.create_response(msg, 200, "OK")
            else:
                response = conn.create_response(msg, 501, "Not Implemented")
            conn.send(response)
            _LOGGER.debug("%s: answered %s", conn.name, msg.method)
        except Exception as e:
            _LOGGER.debug("%s: could not answer %s: %s", conn.name, msg.method, e)

    def _handle_siedle_reinvite(self, msg: SipMessage):
        """Answer a re-INVITE within the call with the SDP of our 200 OK."""
        call = self._siedle_call
        try:
            if call and call.call_id == msg.call_id and call.local_sdp:
                _LOGGER.info("Siedle: re-INVITE for the active call - answering with our SDP")
                response = self._siedle_conn.create_response(
                    msg, 200, "OK", call.local_sdp, call.local_rtp_port
                )
            elif call and call.call_id == msg.call_id:
                response = self._siedle_conn.create_response(msg, 491, "Request Pending")
            else:
                response = self._siedle_conn.create_response(
                    msg, 481, "Call/Transaction Does Not Exist"
                )
            self._siedle_conn.send(response)
        except Exception as e:
            _LOGGER.warning("Could not answer Siedle re-INVITE: %s", e)

    def _send_ok_response(self, conn: SipConnection, request: SipMessage):
        """Send 200 OK response."""
        response = conn.create_response(request, 200, "OK")
        conn.send(response)
    
    def _forward_to_external(self):
        """Forward incoming Siedle call to external SIP server (B2BUA late-answer).
        
        Flow:
        1. Siedle INVITE already received and stored in self._siedle_call
        2. We set up the RTP bridge (allocate sockets, STUN for Siedle side)
        3. We send INVITE to external SIP with socket_b's port in SDP
        4. We wait for external to answer (200 OK)
        5. Only then do we answer Siedle (in _handle_external_message)
        
        F2: Supports comma-separated targets — starts with first target.
        F1: Starts timeout timer for each target.
        """
        if not self._external_conn or not self._external_conn.registered:
            _LOGGER.warning("Cannot forward: External SIP not connected — falling back to recording only")
            if self.auto_answer:
                self._answer_siedle_call()
            return
        
        # F2: Get target list
        targets = self._get_forward_targets()
        if not targets:
            _LOGGER.warning("Cannot forward: No forward_to_number configured")
            return
        
        if not self.rtp_bridge:
            _LOGGER.error("Cannot forward: No RTP bridge available")
            return
        
        target = targets[self._forward_target_index]
        _LOGGER.info(f"Forwarding doorbell to {target} [{self._forward_target_index+1}/{len(targets)}] via {self.external_config.host}...")
        _LOGGER.info(f"  State: {self._state.value}, RTP bridge running: {self.rtp_bridge._running if self.rtp_bridge else 'N/A'}")
        
        if self._siedle_call.invite_data:
            # Step 1: Set up RTP bridge — allocate both sockets
            remote_siedle = (
                self._siedle_call.remote_rtp_host,
                self._siedle_call.remote_rtp_port
            )
            local_rtp_port_a, local_rtp_port_b = self.rtp_bridge.setup(
                remote_a=remote_siedle,
                remote_b=None  # Not known until external 200 OK
            )
            
            # Step 2: STUN on socket_a to discover Siedle-facing external port
            stun_ip_a, stun_port_a = self.rtp_bridge.stun_discover_external_port()
            if stun_port_a:
                _LOGGER.info(f"STUN (Siedle): external {stun_ip_a}:{stun_port_a} for local port {local_rtp_port_a}")
            
            # Store STUN results for later use when answering Siedle
            self._stun_siedle_ip = stun_ip_a
            self._stun_siedle_port = stun_port_a
        else:
            # call_door: the door already sends to the port of our INVITE, a
            # new setup() would close it.
            local_rtp_port_b = self.rtp_bridge.local_port_b
        
        # Step 3: Determine external-facing IP for socket_b
        ext_host = self.external_config.host
        # The address the server sees us under: with NAT between Home Assistant
        # and a LAN SIP server (two subnets) our own address is unreachable for it.
        sdp_ip_b = self._external_conn.get_sdp_ip()
        sdp_port_b = local_rtp_port_b
        
        if not _is_private_ip(ext_host):
            stun_ip_b, stun_port_b = self.rtp_bridge.stun_discover_external_port_b()
            if stun_ip_b and stun_port_b:
                sdp_ip_b = stun_ip_b
                sdp_port_b = stun_port_b
                _LOGGER.info(f"STUN (External): external {sdp_ip_b}:{sdp_port_b} for local port {local_rtp_port_b}")
        else:
            _LOGGER.info(f"External SIP is on LAN ({ext_host}) — using IP {sdp_ip_b} in SDP")
        
        # Store for reuse on sequential targets
        self._cached_sdp_ip_b = sdp_ip_b
        self._cached_sdp_port_b = sdp_port_b
        self._cached_local_rtp_port_b = local_rtp_port_b
        
        # Send INVITE to first target
        self._forward_to_external_target(target)
    
    @_call_locked
    def call_door(self, target_number: str) -> bool:
        """Call the door station without waiting for a doorbell press.

        The official app can open a live connection to the door at any time;
        this places the same outgoing INVITE over the Siedle connection. Once
        the door answers, the audio is bridged to the configured forwarding
        target, so the flow from there on is the same as for a doorbell call.

        EXPERIMENTAL: audio only — this integration has no video path yet.
        """
        if not self._siedle_conn or not self._siedle_conn.registered:
            raise RuntimeError("Not registered with the Siedle SIP server")
        if self._state != CallState.IDLE or self._siedle_call:
            raise RuntimeError(f"A call is already in progress (state {self._state.value})")
        if not target_number:
            raise RuntimeError("No door call number known")

        local_port_a, local_port_b = self.rtp_bridge.setup(None, None)
        self._cached_local_rtp_port_b = local_port_b

        # Offer audio like in the answer to a doorbell call: SRTP, and the
        # address under which the server can reach the RTP socket.
        from .srtp_handler import SRTPCrypto
        stun_ip, stun_port = self.rtp_bridge.stun_discover_external_port()
        sdp_ip = stun_ip or self._siedle_conn.get_sdp_ip()
        crypto_line, encrypt = SRTPCrypto.generate_sdp_crypto_line("1")
        self.rtp_bridge.set_srtp_encrypt(encrypt)
        session_id = str(int(time.time()))
        self._door_offer = (
            f"v=0\r\n"
            f"o=- {session_id} {session_id} IN IP4 {sdp_ip}\r\n"
            f"s=Siedle Door Call\r\n"
            f"c=IN IP4 {sdp_ip}\r\n"
            f"t=0 0\r\n"
            f"m=audio {stun_port or local_port_a} RTP/SAVP 8 101\r\n"
            f"a=rtpmap:8 PCMA/8000\r\n"
            f"a=rtpmap:101 telephone-event/8000\r\n"
            f"a=fmtp:101 0-16\r\n"
            f"a=ptime:20\r\n"
            f"a=crypto:{crypto_line}\r\n"
            f"a=sendrecv\r\n"
        )
        self._door_media_ready = False
        self._door_call_outgoing = True
        # Same address as in the official app. Without port and transport the
        # server answered 100 Trying and nothing else.
        config = self._siedle_conn.config
        self._send_door_invite(
            f"sip:{target_number}@{config.host}:{config.port};transport={config.transport_str.lower()}"
        )
        timer = threading.Timer(
            self.DOOR_CALL_TIMEOUT, self._door_call_timeout, args=(self._siedle_call.call_id,)
        )
        timer.daemon = True
        timer.start()

        self._set_state(CallState.RINGING_OUT, {"target": target_number, "door_call": True})
        return True

    # Give up a door call that nobody answers
    DOOR_CALL_TIMEOUT = 60.0

    @_call_locked
    def _door_call_timeout(self, call_id: str) -> None:
        call = self._siedle_call
        if (call and call.call_id == call_id and call.state == CallState.RINGING_OUT
                and not self._door_media_ready):
            _LOGGER.warning("Door call: no answer after %d s", self.DOOR_CALL_TIMEOUT)
            self._end_call()

    def _send_door_invite(self, to_uri: str, retry_of: Optional[SipCall] = None,
                          proxy_auth: bool = False) -> None:
        """Send the INVITE of a door call; with retry_of it answers a 401/407."""
        invite_msg, call = self._siedle_conn.create_invite(
            to_uri, self.rtp_bridge.local_port_a, sdp_override=self._door_offer,
            **self._retry_args(self._siedle_conn, retry_of, to_uri, proxy_auth),
        )
        self._siedle_call = call
        self._siedle_conn.send(invite_msg)
        _LOGGER.info("Door call INVITE sent to %s", to_uri)

    def _handle_door_call_answered(self, msg: SipMessage) -> None:
        """The door station accepted our outgoing call."""
        call = self._siedle_call
        if not call:
            return
        contact = next((v for k, v in msg.header_list if k.lower() in ("contact", "m")), None)
        if contact:
            call.remote_target = self._extract_uri(contact)
        call.route_set = list(reversed(msg.record_route_list))
        try:
            self._siedle_conn.send(self._siedle_conn.create_ack(call, msg))
        except Exception as e:
            _LOGGER.error("Door call: failed to ACK 200 OK: %s", e)
            return
        if call.state == CallState.CONNECTED:
            return  # repeated until our ACK arrives
        _LOGGER.info("Door call: 200 OK — door station answered")
        call.to_tag = self._extract_tag(msg.to_header)
        call.state = CallState.CONNECTED
        self._set_state(CallState.CONNECTED, {"door_call": True})
        self._start_door_media(msg)

    def _start_door_media(self, msg: SipMessage) -> None:
        """Start the audio described by a 183 (early media) or 200, then ring the phone."""
        call = self._siedle_call
        host, port = msg.get_sdp_connection_ip(), msg.get_sdp_media_port()
        if self._door_media_ready or not host or not port:
            return
        self._door_media_ready = True
        call.remote_rtp_host, call.remote_rtp_port = host, port
        self.rtp_bridge.set_remote_a((host, port))

        from .srtp_handler import SRTPCrypto
        answer = SRTPCrypto.select_offer_crypto(msg.body)
        if answer:
            self.rtp_bridge.set_srtp_decrypt(SRTPCrypto.from_base64(answer[1]))
        elif "RTP/SAVP" not in msg.body:
            self.rtp_bridge.set_srtp_encrypt(None)
        if not self.rtp_bridge._running:
            self.rtp_bridge.start()
        _LOGGER.info("Door call audio: %s:%s (%s)", host, port, "SRTP" if answer else "RTP")

        # Ring the configured phone so someone can actually talk to the door.
        if (self.forward_to_number and self._external_conn
                and self._external_conn.registered):
            self._forward_to_external()

    def _forward_to_external_target(self, target_number: str):
        """Send INVITE to a specific external target (supports F2 sequential forwarding)."""
        self._send_external_invite(target_number)
        
        self._set_state(CallState.RINGING_OUT, {"target": target_number})
        
        # F1: Start forward timeout
        self._start_forward_timeout()
    
    def _send_external_invite(self, target_number: str, retry_of: Optional[SipCall] = None,
                              proxy_auth: bool = False):
        """Build and send the INVITE for a forwarding target.

        With retry_of the INVITE answers a 401/407 challenge: same Call-ID and
        From tag, next CSeq, and a digest computed from the realm/nonce stored
        on the connection.
        """
        sdp_ip_b = getattr(self, '_cached_sdp_ip_b', self._external_conn._get_local_ip())
        sdp_port_b = getattr(self, '_cached_sdp_port_b', 20000)
        local_rtp_port_b = getattr(self, '_cached_local_rtp_port_b', 20000)
        
        # Build SDP for external INVITE
        session_id = str(int(time.time()))
        ext_sdp = (
            f"v=0\r\n"
            f"o=- {session_id} {session_id} IN IP4 {sdp_ip_b}\r\n"
            f"s=Siedle Doorbell\r\n"
            f"c=IN IP4 {sdp_ip_b}\r\n"
            f"t=0 0\r\n"
            f"m=audio {sdp_port_b} RTP/AVP 8 0 101\r\n"
            f"a=rtpmap:8 PCMA/8000\r\n"
            f"a=rtpmap:0 PCMU/8000\r\n"
            f"a=rtpmap:101 telephone-event/8000\r\n"
            f"a=fmtp:101 0-16\r\n"
            f"a=ptime:20\r\n"
            f"a=sendrecv\r\n"
        )
        
        to_uri = f"sip:{target_number}@{self.external_config.host}"
        retry_args = self._retry_args(self._external_conn, retry_of, to_uri, proxy_auth)
        invite_msg, call = self._external_conn.create_invite(
            to_uri, local_rtp_port_b, sdp_override=ext_sdp, **retry_args
        )
        self._external_call = call
        self._external_conn.send(invite_msg)
        _LOGGER.info(f"INVITE sent to external: {to_uri} (RTP {sdp_ip_b}:{sdp_port_b})")
    
    def _answer_siedle_call(self):
        """Send 200 OK to Siedle INVITE."""
        if not self._siedle_call or not self._siedle_conn:
            return
        
        local_ip = self._siedle_conn._get_local_ip()
        
        # Use external IP for SDP if behind NAT (like PJSIP's contactRewriteUse)
        sdp_ip = self._siedle_conn.get_sdp_ip()
        if sdp_ip != local_ip:
            _LOGGER.info(f"NAT traversal: Using external IP {sdp_ip} in SDP instead of local {local_ip}")
        
        # Parse original INVITE to extract SRTP info
        srtp_crypto = None
        uses_srtp = False
        crypto_line = None
        
        if self._siedle_call.invite_data:
            invite_msg = SipConnection.parse_message(self._siedle_call.invite_data)
            if invite_msg.body:
                # Check for SRTP
                if "RTP/SAVP" in invite_msg.body:
                    uses_srtp = True
                    _LOGGER.info("Siedle uses SRTP - extracting crypto parameters")
                    
                    # Crypto line of the audio stream with a suite we implement
                    from .srtp_handler import SRTPCrypto
                    offer = SRTPCrypto.select_offer_crypto(invite_msg.body)
                    if offer:
                        crypto_tag, crypto_line = offer
                        _LOGGER.info("Found crypto line: %s", crypto_line.split("inline:")[0].strip())
                    
                    if crypto_line:
                        try:
                            from .srtp_handler import SRTPCrypto
                            srtp_crypto = SRTPCrypto.from_base64(crypto_line)
                            if srtp_crypto:
                                _LOGGER.info("SRTP crypto initialized successfully")
                            else:
                                _LOGGER.error("Failed to initialize SRTP crypto")
                        except ImportError as e:
                            _LOGGER.error(f"SRTP not available - install 'cryptography' package: {e}")
                        except Exception as e:
                            _LOGGER.error(f"Failed to parse SRTP crypto: {e}")
        
        # Setup RTP Bridge if available
        if self.rtp_bridge:
            _LOGGER.info(f"Setting up RTP Bridge for recording/forwarding...")
            remote_siedle = (
                self._siedle_call.remote_rtp_host,
                self._siedle_call.remote_rtp_port
            )
            
            # Setup RTP bridge (returns local ports)
            local_rtp_port, _ = self.rtp_bridge.setup(
                remote_a=remote_siedle,
                remote_b=None  # No forwarding to external for now
            )
            
            # Discover actual NAT-mapped external port using STUN from the RTP socket
            # This sends a STUN Binding Request from the same socket that will receive RTP,
            # so we get the exact external port the NAT assigned to this socket.
            stun_ip, stun_port = self.rtp_bridge.stun_discover_external_port()
            if stun_port:
                rtp_external_port = stun_port
                _LOGGER.info(f"NAT: STUN discovered external RTP port {stun_port} for local port {local_rtp_port}")
                # Also update sdp_ip if STUN gave us a different IP
                if stun_ip and stun_ip != sdp_ip:
                    _LOGGER.info(f"NAT: STUN IP {stun_ip} differs from Via IP {sdp_ip}, using STUN IP")
                    sdp_ip = stun_ip
            else:
                rtp_external_port = local_rtp_port
                _LOGGER.warning(f"NAT: STUN failed, falling back to 1:1 port mapping assumption: {local_rtp_port}")
            
            # Set SRTP crypto if available
            if srtp_crypto:
                self.rtp_bridge.set_srtp_crypto(srtp_crypto)
            
            # Register callback to auto-hangup when recording stops
            def on_recording_stopped():
                _LOGGER.info("Recording finished - auto-hanging up call")
                # Schedule hangup in a separate thread to avoid deadlocks
                threading.Thread(target=self._end_call, daemon=True).start()
            self.rtp_bridge.set_on_recording_stopped(on_recording_stopped)
            
            # Start RTP bridge BEFORE sending 200 OK
            self.rtp_bridge.start()
            
            # Send NAT punch-through packets to open NAT for incoming RTP
            # Must be sent BEFORE 200 OK so the firewall pinhole is ready
            if remote_siedle[0] and remote_siedle[1]:
                self.rtp_bridge.send_nat_punch(remote_siedle, count=5)
            
            _LOGGER.info(f"RTP Bridge started on local port {local_rtp_port}, external port {rtp_external_port}, remote Siedle: {remote_siedle}")
            
            # Use external port in SDP
            sdp_rtp_port = rtp_external_port
        else:
            # Fallback to hardcoded port if no RTP bridge
            local_rtp_port = 20002
            sdp_rtp_port = local_rtp_port
            _LOGGER.warning("No RTP Bridge available - using hardcoded port")
        
        # Build SDP response with external IP for NAT traversal
        # Like PJSIP, we advertise our public (external) IP so Siedle server can reach us
        
        if uses_srtp and crypto_line:
            media_proto = "RTP/SAVP"
            # RFC 4568: Answer MUST contain its own crypto key, NOT echo the offerer's key
            try:
                from .srtp_handler import SRTPCrypto
                our_crypto_line, srtp_encrypt = SRTPCrypto.generate_sdp_crypto_line(crypto_tag)
                crypto_attr = f"a=crypto:{our_crypto_line}\r\n"
                if self.rtp_bridge:
                    # What we send to the door (keepalive, announcement) must
                    # be encrypted with the key we announce here
                    self.rtp_bridge.set_srtp_encrypt(srtp_encrypt)
                _LOGGER.info(f"Responding with RTP/SAVP, own SRTP key generated")
            except Exception as e:
                _LOGGER.error(f"Failed to generate SRTP key, using offerer's: {e}")
                crypto_attr = f"a=crypto:{crypto_line}\r\n"
        else:
            media_proto = "RTP/AVP"
            crypto_attr = ""
        
        sdp = (
            f"v=0\r\n"
            f"o=- {int(time.time())} {int(time.time())} IN IP4 {sdp_ip}\r\n"
            f"s=Siedle HA\r\n"
            f"c=IN IP4 {sdp_ip}\r\n"
            f"t=0 0\r\n"
            f"m=audio {sdp_rtp_port} {media_proto} 8 101\r\n"
            f"a=rtpmap:8 PCMA/8000\r\n"
            f"a=rtpmap:101 telephone-event/8000\r\n"
            f"a=fmtp:101 0-16\r\n"
            f"a=ptime:20\r\n"
            f"{crypto_attr}"
            f"a=sendrecv\r\n"
        )
        
        _LOGGER.info(f"SDP for 200 OK: sdp_ip={sdp_ip}, rtp_port={sdp_rtp_port}, proto={media_proto}, srtp={'enabled' if srtp_crypto else 'disabled'}")
        if sdp_ip != local_ip:
            _LOGGER.info(f"NAT: SDP uses external IP {sdp_ip} (local={local_ip}), external RTP port {sdp_rtp_port} (local={local_rtp_port})")
        _LOGGER.debug("SDP body:\n%s", _redact(sdp))
        
        # Parse original INVITE to create proper response
        if self._siedle_call.invite_data:
            original = SipConnection.parse_message(self._siedle_call.invite_data)
            response = self._siedle_conn.create_response(original, 200, "OK", sdp, local_rtp_port)
            self._siedle_call.local_sdp = sdp
            
            # Log the full raw 200 OK for diagnostics
            _LOGGER.debug("Raw 200 OK:\n%s", _redact(response.decode('utf-8', errors='replace')))
            
            # Log our own Via and Contact to debug NAT issues
            response_msg = SipConnection.parse_message(response)
            _LOGGER.info(f"200 OK Via count: {len(response_msg.via_list)}")
            for i, via in enumerate(response_msg.via_list):
                _LOGGER.info(f"  200 OK Via[{i}]: {via}")
            _LOGGER.info(f"Our Contact: {response_msg.contact}")
            
            self._siedle_conn.send(response)
            _LOGGER.info("200 OK sent to Siedle")
            
            # Send additional NAT punch-through AFTER 200 OK
            # Siedle starts sending RTP after processing our 200 OK
            if self.rtp_bridge and self._siedle_call.remote_rtp_host and self._siedle_call.remote_rtp_port:
                post_remote = (self._siedle_call.remote_rtp_host, self._siedle_call.remote_rtp_port)
                self.rtp_bridge.send_nat_punch(post_remote, count=3)
            
            self._siedle_call.state = CallState.CONNECTED
            self._siedle_call.local_rtp_port = local_rtp_port
            
            # Start recording if enabled
            if self.recording_enabled and self.rtp_bridge and self.recording_path:
                try:
                    _LOGGER.info(f"Starting automatic recording: {self.recording_path}")
                    self._start_recording()
                    _LOGGER.info(f"Recording started: {self._current_recording_file}")
                except Exception as e:
                    _LOGGER.error(f"Failed to start recording: {e}")
            
            # Notify state change with recording info
            state_data = {
                "rtp_port": local_rtp_port,
            }
            if self._current_recording_file:
                state_data["recording_file"] = self._current_recording_file
            
            self._set_state(CallState.CONNECTED, state_data)
            _LOGGER.info(f"Siedle call answered - RTP port {local_rtp_port}")
    
    def _answer_siedle_and_bridge(self):
        """Answer Siedle INVITE and set up bidirectional audio bridge to external phone.
        
        Called when external phone picks up (200 OK). This:
        1. Parses Siedle's SRTP offer and creates decrypt context
        2. Generates our SRTP answer key and creates encrypt context
        3. Configures rtp_bridge with both SRTP contexts
        4. Sets external phone as remote_b
        5. Sends 200 OK to Siedle
        6. Starts bidirectional bridge (A↔B)
        """
        if not self._siedle_call or not self._siedle_conn:
            _LOGGER.error("Cannot answer Siedle: no pending call")
            return
        if not self._external_call:
            _LOGGER.error("Cannot bridge: no external call")
            return
        if not self.rtp_bridge:
            _LOGGER.error("Cannot bridge: no RTP bridge")
            return
        
        _LOGGER.info("=== Answering Siedle + Setting up Bridge ===")
        
        local_ip = self._siedle_conn._get_local_ip()
        
        # --- SRTP setup ---
        srtp_decrypt = None  # For Siedle→us decryption
        srtp_encrypt = None  # For us→Siedle encryption
        uses_srtp = False
        crypto_line = None
        our_crypto_line = None
        
        if self._siedle_call.invite_data:
            invite_msg = SipConnection.parse_message(self._siedle_call.invite_data)
            if invite_msg.body and "RTP/SAVP" in invite_msg.body:
                uses_srtp = True
                _LOGGER.info("Siedle uses SRTP — setting up dual crypto contexts")
                
                # Siedle's key for decryption: audio stream, supported suite
                from .srtp_handler import SRTPCrypto
                offer = SRTPCrypto.select_offer_crypto(invite_msg.body)
                if offer:
                    crypto_tag, crypto_line = offer
                
                if crypto_line:
                    try:
                        from .srtp_handler import SRTPCrypto
                        srtp_decrypt = SRTPCrypto.from_base64(crypto_line)
                        if srtp_decrypt:
                            _LOGGER.info("SRTP decrypt context created (Siedle's key)")

                        # Generate our own key for encryption
                        our_crypto_line, srtp_encrypt = SRTPCrypto.generate_sdp_crypto_line(crypto_tag)
                        if srtp_encrypt:
                            _LOGGER.info("SRTP encrypt context created (our key)")
                    except Exception as e:
                        _LOGGER.error(f"Failed to setup SRTP crypto: {e}")
        
        # --- Configure RTP bridge ---
        # Set dual SRTP contexts
        if srtp_decrypt:
            self.rtp_bridge.set_srtp_decrypt(srtp_decrypt)
        if srtp_encrypt:
            self.rtp_bridge.set_srtp_encrypt(srtp_encrypt)
        
        # Set remote_b to external phone's RTP endpoint
        ext_rtp = (self._external_call.remote_rtp_host, self._external_call.remote_rtp_port)
        self.rtp_bridge.set_remote_b(ext_rtp)
        _LOGGER.info(f"RTP bridge remote_b set to external: {ext_rtp}")
        
        # Somebody is talking: the end of the recording must not end the call
        self.rtp_bridge.set_on_recording_stopped(None)
        
        # Start the A→B thread + keepalive (if not already running)
        if not self.rtp_bridge._running:
            self.rtp_bridge.start()
        
        # Start the B→A bridge thread now that remote_b is known
        self.rtp_bridge.start_bridge_b_to_a()
        
        # F8: Set up DTMF detection on the RTP bridge
        self._setup_dtmf_detection()
        
        # --- NAT setup ---
        # Use STUN results from _forward_to_external (cached)
        stun_ip = getattr(self, '_stun_siedle_ip', None)
        stun_port = getattr(self, '_stun_siedle_port', None)
        
        sdp_ip = stun_ip or self._siedle_conn.get_sdp_ip()
        rtp_external_port = stun_port or self.rtp_bridge.local_port_a
        
        _LOGGER.info(f"SDP for Siedle: IP={sdp_ip}, port={rtp_external_port}")
        
        # NAT punch-through BEFORE sending 200 OK
        remote_siedle = (self._siedle_call.remote_rtp_host, self._siedle_call.remote_rtp_port)
        if remote_siedle[0] and remote_siedle[1]:
            self.rtp_bridge.send_nat_punch(remote_siedle, count=5)
        
        # --- Build SDP ---
        if uses_srtp and our_crypto_line:
            media_proto = "RTP/SAVP"
            crypto_attr = f"a=crypto:{our_crypto_line}\r\n"
        else:
            media_proto = "RTP/AVP"
            crypto_attr = ""
        
        sdp = (
            f"v=0\r\n"
            f"o=- {int(time.time())} {int(time.time())} IN IP4 {sdp_ip}\r\n"
            f"s=Siedle HA\r\n"
            f"c=IN IP4 {sdp_ip}\r\n"
            f"t=0 0\r\n"
            f"m=audio {rtp_external_port} {media_proto} 8 101\r\n"
            f"a=rtpmap:8 PCMA/8000\r\n"
            f"a=rtpmap:101 telephone-event/8000\r\n"
            f"a=fmtp:101 0-16\r\n"
            f"a=ptime:20\r\n"
            f"{crypto_attr}"
            f"a=sendrecv\r\n"
        )
        
        # --- Send 200 OK to Siedle ---
        if self._siedle_call.invite_data:
            original = SipConnection.parse_message(self._siedle_call.invite_data)
            response = self._siedle_conn.create_response(original, 200, "OK", sdp,
                                                          self.rtp_bridge.local_port_a)
            self._siedle_call.local_sdp = sdp
            self._siedle_conn.send(response)
            _LOGGER.info("200 OK sent to Siedle (bridging mode)")
            
            # Post-answer NAT punch
            if remote_siedle[0] and remote_siedle[1]:
                self.rtp_bridge.send_nat_punch(remote_siedle, count=3)
            
            self._siedle_call.state = CallState.CONNECTED
            self._siedle_call.local_rtp_port = self.rtp_bridge.local_port_a
            
            # Start recording if enabled
            if self.recording_enabled and self.recording_path:
                try:
                    _LOGGER.info(f"Starting recording (bridge mode): {self.recording_path}")
                    self._start_recording()
                    _LOGGER.info(f"Recording started: {self._current_recording_file}")
                except Exception as e:
                    _LOGGER.error(f"Failed to start recording: {e}")
            
            _LOGGER.info(f"=== Bridge active: Siedle ↔ {ext_rtp[0]}:{ext_rtp[1]} ===")
    
    def _start_recording(self) -> str:
        """Record into the folder the media library and the recording view read."""
        self._current_recording_file = self.rtp_bridge.start_recording(
            os.path.join(self.recording_path, "doorbell"),
            duration=self.recording_duration,
        )
        return self._current_recording_file

    @_call_locked
    def _end_call(self):
        """End active call on both sides and fully clean up for next call."""
        _LOGGER.info(f"Ending call... (state={self._state}, siedle_call={'yes' if self._siedle_call else 'no'}, external_call={'yes' if self._external_call else 'no'})")
        self._door_call_outgoing = False
        with self._hangup_lock:
            # The pending hangup belongs to this call, not to the next one
            self._hangup_after_ack = False
        
        # F1: Cancel forward timeout timer
        self._cancel_forward_timeout()
        
        # Send BYE to Siedle (any active state, not just CONNECTED)
        if self._siedle_call and self._siedle_conn:
            if self._siedle_call.state in (CallState.CONNECTED, CallState.RECORDING):
                try:
                    if self._siedle_call.invite_data:
                        # The door station called us
                        invite = SipConnection.parse_message(self._siedle_call.invite_data)
                        bye = self._siedle_conn.create_bye_for_incoming(invite)
                    else:
                        bye = self._siedle_conn.create_bye(self._siedle_call)
                    self._siedle_conn.send(bye)
                    _LOGGER.info("BYE sent to Siedle")
                except Exception as e:
                    _LOGGER.warning(f"Failed to send BYE to Siedle: {e}")
            elif self._siedle_call.state in (CallState.RINGING_IN, CallState.RINGING_OUT):
                # Not answered yet, so BYE is wrong: give the doorbell INVITE a
                # final answer, or CANCEL the call we placed ourselves.
                try:
                    if self._siedle_call.invite_data:
                        invite = SipConnection.parse_message(self._siedle_call.invite_data)
                        self._siedle_conn.send(
                            self._siedle_conn.create_response(invite, 480, "Temporarily Unavailable")
                        )
                        _LOGGER.info("480 sent to Siedle (call was not answered)")
                    else:
                        self._siedle_conn.send(self._siedle_conn.create_cancel(self._siedle_call))
                        _LOGGER.info("CANCEL sent to Siedle (door was still ringing)")
                except Exception as e:
                    _LOGGER.warning(f"Failed to finish the ringing Siedle call: {e}")
        
        # Send BYE to external (any active state)
        if self._external_call and self._external_conn:
            if self._external_call.state in (CallState.CONNECTED, CallState.RECORDING):
                try:
                    bye = self._external_conn.create_bye(self._external_call)
                    self._external_conn.send(bye)
                    _LOGGER.info("BYE sent to external")
                except Exception as e:
                    _LOGGER.warning(f"Failed to send BYE to external: {e}")
            elif self._external_call.state in (CallState.RINGING_IN, CallState.RINGING_OUT):
                # BYE is wrong before the call is answered — it has to be
                # CANCEL. Sending nothing at all left the target phone ringing,
                # so every repeated doorbell INVITE piled up another ringing
                # call instead of replacing the previous one.
                try:
                    cancel_msg = self._build_cancel_for_invite()
                    if cancel_msg:
                        self._external_conn.send(cancel_msg)
                        _LOGGER.info("CANCEL sent to external (call was still ringing)")
                    else:
                        _LOGGER.debug("No CANCEL built for ringing external call")
                except Exception as e:
                    _LOGGER.warning(f"Failed to CANCEL external call: {e}")
        
        # Stop RTP bridge and clean up for reuse
        if self.rtp_bridge:
            try:
                self.rtp_bridge.stop()
                _LOGGER.info("RTP bridge stopped")
            except Exception as e:
                _LOGGER.warning(f"RTP bridge stop error: {e}")
        
        # Clear call state
        self._siedle_call = None
        self._external_call = None
        
        # Clear cached STUN results
        self._stun_siedle_ip = None
        self._stun_siedle_port = None
        
        # Clear cached SDP data (F2)
        self._cached_sdp_ip_b = None
        self._cached_sdp_port_b = None
        self._cached_local_rtp_port_b = None
        self._forward_target_index = 0
        
        self._current_recording_file = None
        opened, self._dtmf_door_opened = self._dtmf_door_opened, False
        self._set_state(CallState.IDLE, {"dtmf_door_opened": True} if opened else None)
        _LOGGER.info("Call ended — state reset to IDLE, ready for next call")
    
    @_call_locked
    def hangup(self):
        """Hangup active call (callable from HA).

        A doorbell call that is still ringing is answered and ended with BYE
        once the ACK is in. Ending it only locally left the call open at the
        Siedle server for about 45 s, and further doorbell presses did not
        arrive during that time (#25).
        """
        if not self.is_call_active:
            return False
        call = self._siedle_call
        if (call and call.invite_data and self._siedle_conn
                and call.state == CallState.RINGING_IN):
            self._cancel_forward_timeout()
            self._cancel_external_invite()
            with self._hangup_lock:
                self._hangup_after_ack = True
            if self._answer_siedle_call_to_end():
                # RFC 3261 §15: BYE only after the ACK; do not wait forever
                threading.Timer(2.0, self._finish_answer_hangup, args=(call.call_id,)).start()
                return True
            with self._hangup_lock:
                self._hangup_after_ack = False
        self._end_call()
        return True

    def _answer_siedle_call_to_end(self) -> bool:
        """Send 200 OK without media for the ringing doorbell INVITE."""
        call = self._siedle_call
        try:
            invite = SipConnection.parse_message(call.invite_data)
            sdp_ip = self._siedle_conn.get_sdp_ip()
            media_proto = "RTP/AVP"
            crypto_attr = ""
            if "RTP/SAVP" in (invite.body or ""):
                from .srtp_handler import SRTPCrypto
                media_proto = "RTP/SAVP"
                offer = SRTPCrypto.select_offer_crypto(invite.body)
                tag = offer[0] if offer else "1"
                crypto_attr = f"a=crypto:{SRTPCrypto.generate_sdp_crypto_line(tag)[0]}\r\n"
            now = int(time.time())
            sdp = (
                f"v=0\r\n"
                f"o=- {now} {now} IN IP4 {sdp_ip}\r\n"
                f"s=Siedle HA\r\n"
                f"c=IN IP4 {sdp_ip}\r\n"
                f"t=0 0\r\n"
                f"m=audio 9 {media_proto} 8 101\r\n"
                f"a=rtpmap:8 PCMA/8000\r\n"
                f"a=rtpmap:101 telephone-event/8000\r\n"
                f"a=fmtp:101 0-16\r\n"
                f"{crypto_attr}"
                f"a=inactive\r\n"
            )
            response = self._siedle_conn.create_response(invite, 200, "OK", sdp)
            # Before sending: the ACK may arrive before send() returns
            call.state = CallState.CONNECTED
            self._siedle_conn.send(response)
            _LOGGER.info("200 OK sent to Siedle (answering only to end the call)")
            return True
        except Exception as e:
            call.state = CallState.RINGING_IN
            _LOGGER.warning(f"Could not answer doorbell call to end it: {e}")
            return False

    @_call_locked
    def _finish_answer_hangup(self, call_id: Optional[str] = None):
        """Send the BYE for a call that hangup() answered only to end it.

        The timer passes the call it was started for; by the time it fires
        another call may be active.
        """
        if call_id and (not self._siedle_call or self._siedle_call.call_id != call_id):
            return
        with self._hangup_lock:
            if not self._hangup_after_ack:
                return
            self._hangup_after_ack = False
        self._end_call()
    
    def start(self) -> bool:
        """Start SIP manager.

        Returns False if the Siedle server could not be reached yet; the
        health monitor then keeps trying in the background.
        """
        _LOGGER.info("Starting SIP Call Manager...")
        _LOGGER.info(f"Siedle SIP config: host={self.siedle_config.host}, port={self.siedle_config.port}, transport={self.siedle_config.transport.value}")
        
        # Connect to Siedle SIP
        self._siedle_conn = SipConnection(self.siedle_config, name="Siedle-SIP")
        registered = self._siedle_conn.register()
        if registered:
            _LOGGER.info("Registered with Siedle SIP - starting listen loop...")
            self._siedle_conn.add_callback(self._handle_siedle_message)
            self._siedle_conn.start_listen_loop()
        else:
            # Mark the connection as lost so the health monitor retries
            self._siedle_conn.stop()
        
        # Connect to external SIP if configured
        if self.external_config:
            self._external_conn = SipConnection(self.external_config, name="External-SIP")
            if self._external_conn.register():
                self._external_conn.add_callback(self._handle_external_message)
                self._external_conn.start_listen_loop()
            else:
                _LOGGER.warning("Failed to register with external SIP - forwarding disabled until it can be reached")
                # Mark the connection as lost so the health monitor retries
                self._external_conn.stop()
        
        self._running = True
        
        # Start health monitor thread for auto-reconnection
        self._health_thread = threading.Thread(target=self._health_monitor_loop, daemon=True)
        self._health_thread.start()
        
        _LOGGER.info("SIP Call Manager started")
        return registered
    
    def _reconnect_siedle(self):
        """Reconnect to Siedle SIP server."""
        _LOGGER.warning("Reconnecting to Siedle SIP server...")
        
        # Stop old connection
        if self._siedle_conn:
            try:
                self._siedle_conn.stop()
            except Exception as e:
                _LOGGER.debug("Error stopping old Siedle SIP connection: %s", e)

        # Create new connection
        self._siedle_conn = SipConnection(self.siedle_config, name="Siedle-SIP")
        registered = self._siedle_conn.register()
        if not self._running:
            self._siedle_conn.stop()  # unloaded in the meantime
            return False
        if registered:
            _LOGGER.info("Siedle SIP reconnected successfully!")
            self._siedle_conn.add_callback(self._handle_siedle_message)
            self._siedle_conn.start_listen_loop()
            
            # Notify HA that connection is restored
            for callback in self._on_call_state_change_callbacks:
                try:
                    callback(self._state, {"reconnected": True, "source": "siedle"})
                except Exception as e:
                    _LOGGER.debug(f"Reconnect callback error: {e}")
            return True
        else:
            _LOGGER.error("Failed to reconnect to Siedle SIP!")
            # A fresh connection does not count as lost. Without this the
            # health monitor saw nothing to repair after three failed attempts
            # and never tried again — no doorbell until Home Assistant restarted.
            self._siedle_conn.stop()
            return False
    
    def _reconnect_external(self):
        """Reconnect to external SIP server."""
        if not self.external_config:
            return False
        
        _LOGGER.warning("Reconnecting to external SIP server...")
        
        if self._external_conn:
            try:
                self._external_conn.stop()
            except Exception as e:
                _LOGGER.debug("Error stopping old external SIP connection: %s", e)

        self._external_conn = SipConnection(self.external_config, name="External-SIP")
        registered = self._external_conn.register()
        if not self._running:
            self._external_conn.stop()  # unloaded in the meantime
            return False
        if registered:
            _LOGGER.info("External SIP reconnected successfully!")
            self._external_conn.add_callback(self._handle_external_message)
            self._external_conn.start_listen_loop()
            return True
        else:
            _LOGGER.error("Failed to reconnect to external SIP!")
            self._external_conn.stop()  # keep it marked as lost, see _reconnect_siedle
            return False
    
    def _health_monitor_loop(self):
        """Monitor SIP connections and reconnect if needed."""
        _LOGGER.info("SIP health monitor started")
        reconnect_delay = 10  # seconds between reconnect attempts
        
        while self._running:
            if self._stop_event.wait(5):  # Check every 5 seconds
                break
            
            # Check Siedle connection
            if self._siedle_conn and self._siedle_conn.connection_lost:
                _LOGGER.warning("Siedle SIP connection lost — attempting reconnect...")
                # Clean up any active call so RTP bridge doesn't keep running
                if self._siedle_call is not None:
                    try:
                        self._end_call()
                    except Exception as e:
                        _LOGGER.warning(f"Error ending call on connection loss: {e}")
                for attempt in range(3):
                    if not self._running:
                        break
                    if self._reconnect_siedle():
                        break
                    _LOGGER.warning(f"Siedle reconnect attempt {attempt + 1}/3 failed, waiting {reconnect_delay}s...")
                    self._stop_event.wait(reconnect_delay)
                else:
                    if self._running:
                        _LOGGER.error("Failed to reconnect to Siedle SIP after 3 attempts — will keep trying")
                        self._stop_event.wait(60)  # Wait longer before next cycle
                        continue
            
            # Check external connection
            if self._external_conn and self._external_conn.connection_lost:
                _LOGGER.warning("External SIP connection lost — attempting reconnect...")
                for attempt in range(3):
                    if not self._running:
                        break
                    if self._reconnect_external():
                        break
                    _LOGGER.warning(f"External reconnect attempt {attempt + 1}/3 failed, waiting {reconnect_delay}s...")
                    self._stop_event.wait(reconnect_delay)
        
        _LOGGER.info("SIP health monitor stopped")
    
    def stop(self):
        """Stop SIP manager."""
        _LOGGER.info("Stopping SIP Call Manager...")
        self._running = False
        self._stop_event.set()
        
        if self._siedle_call:
            self._end_call()
        
        if self._siedle_conn:
            self._siedle_conn.stop()
        
        if self._external_conn:
            self._external_conn.stop()
        
        # Wait for health monitor
        if hasattr(self, '_health_thread') and self._health_thread and self._health_thread.is_alive():
            self._health_thread.join(timeout=10.0)
        
        _LOGGER.info("SIP Call Manager stopped")
