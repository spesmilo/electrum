from electrum.logging import get_logger

from .keepkeylib.keepkeylib.transport_webusb import WebUsbTransport


_logger = get_logger(__name__)


class KeepKeyWebUsbTransport(WebUsbTransport):
    """keepkeylib's webusb transport, holding the device only while talking to it.

    keepkeylib's transport opens the device and claims its interface when it is created, and holds it until
    it is closed. This one does that only during keepkeylib's sessions, which every exchange with the device
    runs in, like trezorlib's transports do: a KeepKey that Electrum doesn't talk to, e.g. one that was only
    listed, stays free for other applications.
    """

    def _open(self):
        # called when the transport is created: the device is opened when a session begins instead
        pass

    def _session_begin(self):
        WebUsbTransport._open(self)

    def _session_end(self):
        self._release()

    def _close(self):
        self._release()

    def _release(self):
        handle, self.handle = self.handle, None
        if handle is None:
            return
        try:
            handle.releaseInterface(self.interface)
        except Exception as e:  # e.g. unplugged
            _logger.info(f"failed to release the interface: {e!r}")
        try:
            handle.close()
        except Exception as e:
            _logger.info(f"failed to close the device: {e!r}")
