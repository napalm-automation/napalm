"""Unit tests for ncclient public API usage in JunOSDriver."""

from lxml import etree
from ncclient.devices.junos import JunosDeviceHandler
from ncclient.xml_ import NCElement

from napalm.junos.junos import JunOSDriver


class _RecordingTransport:
    def __init__(self, active=True):
        self.active = active
        self.keepalive = None

    def set_keepalive(self, keepalive):
        self.keepalive = keepalive

    def is_active(self):
        return self.active


class _FakeSession:
    def __init__(self, active=True):
        self.transport = _RecordingTransport(active=active)


class _PublicSessionConn:
    """Connection stub exposing only ncclient >= 0.8.0 Manager.session()."""

    def __init__(self, session):
        self._public_session = session

    def session(self):
        return self._public_session

    @property
    def _session(self):
        raise AssertionError("Private _session attribute should not be accessed")


class _LegacySessionConn:
    """Connection stub matching ncclient < 0.8.0 where Manager.session() raises."""

    def __init__(self, session):
        self._session = session

    def session(self):
        raise NotImplementedError


class _FakePyEZDevice:
    def __init__(self, conn, connected=True):
        self._conn = conn
        self.connected = connected
        self.timeout = None
        self.bound = {}

    def open(self, auto_probe=0):
        self.auto_probe = auto_probe

    def bind(self, **kwargs):
        self.bound.update(kwargs)


class _StrictRPCReply:
    """RPC reply stub exposing only public find() and forbidding _NCElement__doc."""

    def __init__(self, element):
        self._element = element

    def find(self, expression):
        return self._element.find(expression)

    @property
    def _NCElement__doc(self):
        raise AssertionError("Private _NCElement__doc attribute should not be accessed")


def _make_driver(device):
    driver = JunOSDriver(
        "127.0.0.1",
        "user",
        "pass",
        optional_args={"keepalive": 30, "config_lock": False},
    )
    driver.device = device
    return driver


def test_open_uses_public_session_api():
    session = _FakeSession()
    device = _FakePyEZDevice(_PublicSessionConn(session))
    driver = _make_driver(device)

    driver.open()

    assert session.transport.keepalive == 30


def test_open_falls_back_to_private_session_on_not_implemented():
    session = _FakeSession()
    device = _FakePyEZDevice(_LegacySessionConn(session))
    driver = _make_driver(device)

    driver.open()

    assert session.transport.keepalive == 30


def test_is_alive_uses_public_session_api():
    session = _FakeSession(active=True)
    device = _FakePyEZDevice(_PublicSessionConn(session), connected=True)
    driver = _make_driver(device)

    assert driver.is_alive() == {"is_alive": True}

    session.transport.active = False
    assert driver.is_alive() == {"is_alive": False}


def test_is_alive_falls_back_to_private_session_on_not_implemented():
    session = _FakeSession(active=True)
    device = _FakePyEZDevice(_LegacySessionConn(session), connected=True)
    driver = _make_driver(device)

    assert driver.is_alive() == {"is_alive": True}

    device.connected = False
    assert driver.is_alive() == {"is_alive": False}


def test_ping_uses_public_find_without_private_doc():
    xml_bytes = b"""
        <rpc-reply>
          <ping-results>
            <probe-result>
              <ip-address>8.8.8.8</ip-address>
              <rtt>1234</rtt>
            </probe-result>
            <probe-results-summary>
              <probes-sent>1</probes-sent>
              <packet-loss>0</packet-loss>
              <rtt-minimum>1234</rtt-minimum>
              <rtt-maximum>1234</rtt-maximum>
              <rtt-average>1234</rtt-average>
              <rtt-stddev>0</rtt-stddev>
            </probe-results-summary>
          </ping-results>
        </rpc-reply>
        """
        conn = _PublicSessionConn(_FakeSession())
        conn.rpc = lambda _rpc: _StrictRPCReply(etree.fromstring(xml_bytes))
    driver = _make_driver(_FakePyEZDevice(conn))

    result = driver.ping("8.8.8.8")

    assert result["success"]["probes_sent"] == 1
    assert result["success"]["packet_loss"] == 0
    assert result["success"]["results"] == [{"ip_address": "8.8.8.8", "rtt": 1.234}]


def test_ping_error_uses_public_find_with_nc_element():
    xml_str = """
        <rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
          <rpc-error>
            <error-message>Host unreachable</error-message>
          </rpc-error>
        </rpc-reply>
        """
        nc_reply = NCElement(xml_str, JunosDeviceHandler({}).transform_reply())
        conn = _PublicSessionConn(_FakeSession())
        conn.rpc = lambda _rpc: nc_reply
    driver = _make_driver(_FakePyEZDevice(conn))

    assert driver.ping("192.0.2.1") == {"error": "Host unreachable"}


def test_traceroute_uses_public_find_without_private_doc():
    xml_bytes = b"""
        <rpc-reply>
          <traceroute-results>
            <hop>
              <ttl-value>1</ttl-value>
              <probe-result>
                <probe-index>1</probe-index>
                <ip-address>192.0.2.1</ip-address>
                <host-name>gw.example.net</host-name>
                <rtt>2500</rtt>
              </probe-result>
            </hop>
          </traceroute-results>
        </rpc-reply>
        """
        conn = _PublicSessionConn(_FakeSession())
        conn.rpc = lambda _rpc: _StrictRPCReply(etree.fromstring(xml_bytes))
    driver = _make_driver(_FakePyEZDevice(conn))

    result = driver.traceroute("8.8.8.8")

    assert result == {
        "success": {
            1: {
                "probes": {
                    1: {
                        "rtt": 2.5,
                        "ip_address": "192.0.2.1",
                        "host_name": "gw.example.net",
                    }
                }
            }
        }
    }
