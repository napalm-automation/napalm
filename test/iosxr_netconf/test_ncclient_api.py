"""Unit tests for ncclient public API usage in IOSXRNETCONFDriver."""

from napalm.iosxr_netconf.iosxr_netconf import IOSXRNETCONFDriver


class _FakeTransport:
    def __init__(self, active=True):
        self.active = active

    def is_active(self):
        return self.active


class _FakeSession:
    def __init__(self, active=True):
        self.transport = _FakeTransport(active=active)


class _PublicSessionManager:
    """Manager stub exposing only ncclient >= 0.8.0 Manager.session()."""

    def __init__(self, session):
        self._public_session = session

    def session(self):
        return self._public_session

    @property
    def _session(self):
        raise AssertionError("Private _session attribute should not be accessed")


class _LegacySessionManager:
    """Manager stub matching ncclient < 0.8.0 where Manager.session() raises."""

    def __init__(self, session):
        self._session = session

    def session(self):
        raise NotImplementedError


def test_is_alive_returns_false_when_device_is_none():
    driver = IOSXRNETCONFDriver("127.0.0.1", "user", "pass")
    driver.device = None

    assert driver.is_alive() == {"is_alive": False}


def test_is_alive_uses_public_session_api():
    session = _FakeSession(active=True)
    driver = IOSXRNETCONFDriver("127.0.0.1", "user", "pass")
    driver.device = _PublicSessionManager(session)

    assert driver.is_alive() == {"is_alive": True}

    session.transport.active = False
    assert driver.is_alive() == {"is_alive": False}


def test_is_alive_falls_back_to_private_session_on_not_implemented():
    session = _FakeSession(active=True)
    driver = IOSXRNETCONFDriver("127.0.0.1", "user", "pass")
    driver.device = _LegacySessionManager(session)

    assert driver.is_alive() == {"is_alive": True}

    session.transport.active = False
    assert driver.is_alive() == {"is_alive": False}
