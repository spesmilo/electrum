"""USB transport for OneKey Pro 2 and Neo using python-libusb1.

Enumeration matches vendor 0x1209: OneKey's own 0x4F4x PIDs first, then legacy
0x53Cx PIDs shared with Trezor, requiring the vendor-class (0xFF) interface with
bulk endpoints. Before detaching any kernel driver or claiming an interface,
USB string descriptors (manufacturer, product, serial number) are checked so
Trezor devices sharing 1209:53C0 or 1209:53C1 are never touched.
"""

import atexit
import threading

from .frame import RX_BUFFER_SIZE
from .link import Link, LinkError


USB_VID = 0x1209
USB_PIDS_PREFERRED = (0x4F4C, 0x4F4B, 0x4F4A)
USB_PIDS_SHARED = (0x53C1, 0x53C0)
USB_PIDS_FALLBACK = USB_PIDS_SHARED
USB_PIDS = USB_PIDS_PREFERRED + USB_PIDS_SHARED
USB_CLASS_VENDOR = 0xFF

# Known Trezor / SatoshiLabs markers on devices that share 1209:53C0 / 1209:53C1.
_NON_ONEKEY_MARKERS = ("trezor", "satoshilabs")
# Positive OneKey USB string descriptor markers (manufacturer or product).
_ONEKEY_TEXT_MARKERS = ("onekey", "bixinkey")
# Non-hex factory serial prefixes used by OneKey hardware. Every prefix contains
# at least one non-hex character so it cannot collide with Trezor's 24-hex UID.
_ONEKEY_SERIAL_PREFIXES = ("P2", "NE", "OK", "PR", "TC", "MI", "CL", "CP", "BI")

_usb_context = None
_usb_context_lock = threading.Lock()
_claimed_paths = set()


def _close_context():
    global _usb_context
    with _usb_context_lock:
        ctx = _usb_context
        _usb_context = None
        _claimed_paths.clear()
    if ctx is not None:
        try:
            ctx.close()
        except Exception:
            pass


atexit.register(_close_context)


def _usb1():
    try:
        import usb1
    except Exception:
        raise LinkError("USB_UNAVAILABLE") from None
    return usb1


def check_available():
    try:
        usb1 = _usb1()
        context = usb1.USBContext()
        context.open()
        context.close()
    except Exception:
        raise ImportError("OneKey requires python-libusb1 and native libusb") from None
    version = getattr(usb1, "__version__", None)
    return version if isinstance(version, str) and version else "1.6.0"


def _context():
    global _usb_context
    with _usb_context_lock:
        if _usb_context is None:
            usb1 = _usb1()
            ctx = usb1.USBContext()
            ctx.open()
            _usb_context = ctx
        return _usb_context


def _endpoints(device, usb1):
    bulk = usb1.libusb1.LIBUSB_TRANSFER_TYPE_BULK
    incoming = usb1.libusb1.LIBUSB_ENDPOINT_IN
    try:
        config = device[0]
    except Exception:
        return None
    for interface_index in range(config.getNumInterfaces()):
        setting = config[interface_index][0]
        if setting.getClass() != USB_CLASS_VENDOR:
            continue
        ep_in = ep_out = None
        for endpoint in setting:
            if endpoint.getAttributes() & 0x03 != bulk:
                continue
            address = endpoint.getAddress()
            if address & incoming:
                ep_in = address
            else:
                ep_out = address
        if ep_in is not None and ep_out is not None:
            return setting.getNumber(), ep_in, ep_out
    return None


def _path(device):
    ports = ".".join(str(port) for port in device.getPortNumberList())
    return f"{device.getBusNumber():03d}:{ports}"


def _read_string(handle, method_name):
    getter = getattr(handle, method_name, None)
    if not callable(getter):
        return None
    try:
        value = getter()
    except Exception:
        return None
    if isinstance(value, bytes):
        value = value.decode("ascii", errors="ignore")
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value or None


def _read_usb_strings(handle):
    return (
        _read_string(handle, "getManufacturer"),
        _read_string(handle, "getProduct"),
        _read_string(handle, "getSerialNumber"),
    )


def _is_onekey_usb_identity(pid, manufacturer, product, serial):
    """Identify whether a candidate USB device belongs to OneKey.

    On shared Trezor PIDs (1209:53C0, 1209:53C1), fail closed: reject Trezor /
    SatoshiLabs strings and require a positive OneKey manufacturer, product, or
    non-hex factory serial prefix before ever claiming the USB interface.
    On OneKey's own 1209:4F4x PIDs, only reject explicit Trezor markers.
    """
    texts = tuple(text.lower() for text in (manufacturer, product) if text)
    if any(marker in text for text in texts for marker in _NON_ONEKEY_MARKERS):
        return False
    if pid in USB_PIDS_PREFERRED:
        return True
    if any(marker in text for text in texts for marker in _ONEKEY_TEXT_MARKERS):
        return True
    if serial:
        upper = serial.upper()
        if any(upper.startswith(prefix) for prefix in _ONEKEY_SERIAL_PREFIXES):
            return True
    return False


def _matches_onekey_for_scan(device, pid, path):
    with _usb_context_lock:
        if path in _claimed_paths:
            return True
    try:
        handle = device.open()
    except Exception:
        # On shared PIDs, fail closed so busy or unprivileged Trezor devices are
        # never surfaced as OneKey errors. On OneKey-only PIDs, keep the path so
        # open_path() can surface USB_UNAVAILABLE (e.g. missing Linux udev rule).
        return pid in USB_PIDS_PREFERRED
    try:
        strings = _read_usb_strings(handle)
    finally:
        try:
            handle.close()
        except Exception:
            pass
    return _is_onekey_usb_identity(pid, *strings)


def list_paths():
    usb1 = _usb1()
    preferred = []
    fallback = []
    for device in _context().getDeviceIterator(skip_on_error=True):
        pid = device.getProductID()
        if device.getVendorID() != USB_VID or pid not in USB_PIDS:
            continue
        if _endpoints(device, usb1) is None:
            continue
        path = _path(device)
        if not _matches_onekey_for_scan(device, pid, path):
            continue
        bucket = preferred if pid in USB_PIDS_PREFERRED else fallback
        bucket.append(path)
    return preferred + fallback


def open_path(path):
    usb1 = _usb1()
    for device in _context().getDeviceIterator(skip_on_error=True):
        pid = device.getProductID()
        if device.getVendorID() != USB_VID or pid not in USB_PIDS:
            continue
        if _path(device) != path:
            continue
        ends = _endpoints(device, usb1)
        if ends is None:
            break
        number, ep_in, ep_out = ends
        try:
            handle = device.open()
        except Exception:
            raise LinkError("USB_UNAVAILABLE") from None
        # Verify USB identity before detaching any kernel driver or claiming the
        # interface so a Trezor sharing 1209:53C0/53C1 is never disturbed.
        if not _is_onekey_usb_identity(pid, *_read_usb_strings(handle)):
            try:
                handle.close()
            except Exception:
                pass
            raise LinkError("SDK_FAILED")
        manually_detached = False
        try:
            handle.setAutoDetachKernelDriver(True)
        except Exception:
            try:
                if handle.kernelDriverActive(number):
                    handle.detachKernelDriver(number)
                    manually_detached = True
            except Exception:
                pass
        try:
            handle.claimInterface(number)
        except Exception:
            if manually_detached:
                try:
                    handle.attachKernelDriver(number)
                except Exception:
                    pass
            handle.close()
            raise LinkError("USB_UNAVAILABLE") from None

        with _usb_context_lock:
            _claimed_paths.add(path)

        def read(size, timeout_ms, handle=handle, ep_in=ep_in):
            try:
                return bytes(handle.bulkRead(ep_in, size, timeout_ms))
            except usb1.USBErrorTimeout as error:
                received = getattr(error, "received", None)
                return bytes(received) if received else b""
            except Exception:
                raise LinkError("SDK_FAILED") from None

        def write(data, handle=handle, ep_out=ep_out):
            try:
                written = handle.bulkWrite(ep_out, data, 1000)
            except Exception:
                raise LinkError("SDK_FAILED") from None
            if written != len(data):
                raise LinkError("SDK_FAILED")

        def close(handle=handle, number=number, manually_detached=manually_detached, path=path):
            with _usb_context_lock:
                _claimed_paths.discard(path)
            try:
                handle.releaseInterface(number)
            finally:
                if manually_detached:
                    try:
                        handle.attachKernelDriver(number)
                    except Exception:
                        pass
                handle.close()

        try:
            # Reclaim does not flush a device endpoint. Discard the old claim's
            # replies before issuing the new, response-validated V2 probe.
            for _ in range(20):
                if not read(RX_BUFFER_SIZE, 50):
                    break
            else:
                raise LinkError("PROTOCOL")
        except BaseException:
            close()
            raise
        return Link(read, write, close)
    raise LinkError("SDK_FAILED")
