import unittest
from types import SimpleNamespace
from unittest import mock

from electrum.plugins.onekey import usb
from electrum.plugins.onekey.link import LinkError


LIBUSB_TRANSFER_TYPE_BULK = 2
LIBUSB_TRANSFER_TYPE_INTERRUPT = 3
LIBUSB_ENDPOINT_IN = 0x80


class FakeEndpoint:
    def __init__(self, address, transfer_type=LIBUSB_TRANSFER_TYPE_BULK):
        self._address = address
        self._transfer_type = transfer_type

    def getAttributes(self):
        return self._transfer_type

    def getAddress(self):
        return self._address


class FakeSetting:
    def __init__(self, number=0, cls=usb.USB_CLASS_VENDOR, endpoints=None):
        self._number = number
        self._cls = cls
        self._endpoints = endpoints if endpoints is not None else [
            FakeEndpoint(0x81, LIBUSB_TRANSFER_TYPE_BULK),
            FakeEndpoint(0x01, LIBUSB_TRANSFER_TYPE_BULK),
        ]

    def getClass(self):
        return self._cls

    def getNumber(self):
        return self._number

    def __iter__(self):
        return iter(self._endpoints)


class FakeConfig:
    def __init__(self, settings):
        self._settings = [[s] for s in settings]

    def getNumInterfaces(self):
        return len(self._settings)

    def __getitem__(self, index):
        return self._settings[index]


class FakeHandle:
    def __init__(self, *, manufacturer=None, product=None, serial=None):
        self.manufacturer = manufacturer
        self.product = product
        self.serial = serial
        self.closed = False
        self.detached = False
        self.claimed = False
        self.released = False

    def getManufacturer(self):
        if isinstance(self.manufacturer, Exception):
            raise self.manufacturer
        return self.manufacturer

    def getProduct(self):
        if isinstance(self.product, Exception):
            raise self.product
        return self.product

    def getSerialNumber(self):
        if isinstance(self.serial, Exception):
            raise self.serial
        return self.serial

    def setAutoDetachKernelDriver(self, _enable):
        self.detached = True

    def claimInterface(self, _number):
        self.claimed = True

    def releaseInterface(self, _number):
        self.released = True

    def bulkRead(self, _ep, _size, _timeout_ms):
        return b""

    def bulkWrite(self, _ep, data, _timeout_ms):
        return len(data)

    def close(self):
        self.closed = True


class FakeUSBDevice:
    def __init__(
        self,
        *,
        vid=usb.USB_VID,
        pid=0x4F4C,
        bus=1,
        ports=(2,),
        transfer_type=LIBUSB_TRANSFER_TYPE_BULK,
        manufacturer="OneKey Limited",
        product="OneKey Pro 2",
        serial="P20000000001",
        open_error=None,
    ):
        self._vid = vid
        self._pid = pid
        self._bus = bus
        self._ports = ports
        self._config = FakeConfig([
            FakeSetting(
                number=0,
                cls=usb.USB_CLASS_VENDOR,
                endpoints=[
                    FakeEndpoint(0x81, transfer_type),
                    FakeEndpoint(0x01, transfer_type),
                ],
            )
        ])
        self._open_error = open_error
        self.manufacturer = manufacturer
        self.product = product
        self.serial = serial
        self.open_calls = 0
        self.handles = []

    def getVendorID(self):
        return self._vid

    def getProductID(self):
        return self._pid

    def getBusNumber(self):
        return self._bus

    def getPortNumberList(self):
        return self._ports

    def __getitem__(self, index):
        if index != 0:
            raise IndexError(index)
        return self._config

    def open(self):
        self.open_calls += 1
        if self._open_error is not None:
            raise self._open_error
        handle = FakeHandle(
            manufacturer=self.manufacturer,
            product=self.product,
            serial=self.serial,
        )
        self.handles.append(handle)
        return handle


def _fake_usb1():
    return SimpleNamespace(
        __version__="3.4.0",
        USBErrorTimeout=TimeoutError,
        libusb1=SimpleNamespace(
            LIBUSB_TRANSFER_TYPE_BULK=LIBUSB_TRANSFER_TYPE_BULK,
            LIBUSB_ENDPOINT_IN=LIBUSB_ENDPOINT_IN,
        ),
    )


class TestUSBIdentityFiltering(unittest.TestCase):
    def setUp(self):
        usb._claimed_paths.clear()

    def tearDown(self):
        usb._claimed_paths.clear()

    def _run_list(self, devices):
        ctx = mock.Mock()
        ctx.getDeviceIterator.return_value = iter(devices)
        with mock.patch.object(usb, "_usb1", return_value=_fake_usb1()), \
                mock.patch.object(usb, "_context", return_value=ctx):
            return usb.list_paths()

    def test_shared_pid_trezor_interrupt_endpoints_never_opened(self):
        trezor = FakeUSBDevice(
            pid=0x53C1,
            bus=1,
            ports=(1,),
            transfer_type=LIBUSB_TRANSFER_TYPE_INTERRUPT,
            manufacturer="SatoshiLabs",
            product="TREZOR",
            serial="0038003B3438511131363638",
        )
        self.assertEqual([], self._run_list([trezor]))
        self.assertEqual(0, trezor.open_calls)

    def test_shared_pid_trezor_with_bulk_endpoints_rejected_without_claiming(self):
        for manuf, prod in (
            ("SatoshiLabs", "TREZOR"),
            ("Trezor Company", "Trezor Safe 5"),
            ("Trezor", "Safe 3"),
        ):
            with self.subTest(manuf=manuf, prod=prod):
                trezor = FakeUSBDevice(
                    pid=0x53C1,
                    bus=1,
                    ports=(3,),
                    manufacturer=manuf,
                    product=prod,
                    serial="0038003B3438511131363638",
                )
                self.assertEqual([], self._run_list([trezor]))
                self.assertEqual(1, trezor.open_calls)
                handle = trezor.handles[0]
                self.assertTrue(handle.closed)
                self.assertFalse(handle.detached)
                self.assertFalse(handle.claimed)

    def test_shared_pid_unknown_hex_serial_fails_closed(self):
        unknown = FakeUSBDevice(
            pid=0x53C1,
            bus=1,
            ports=(4,),
            manufacturer=None,
            product=None,
            serial="0038003B3438511131363638",
        )
        self.assertEqual([], self._run_list([unknown]))

    def test_shared_pid_unopenable_device_fails_closed(self):
        busy = FakeUSBDevice(
            pid=0x53C1,
            bus=1,
            ports=(5,),
            open_error=OSError("busy"),
        )
        self.assertEqual([], self._run_list([busy]))

    def test_shared_pid_onekey_identified_by_manufacturer_product_or_serial(self):
        cases = (
            ("OneKey Limited", None, "000000000000"),
            (None, "OneKey Pro 2", "000000000000"),
            (None, None, "P22401000001"),
            (None, None, "NE2501000001"),
            (None, None, "OK2501000001"),
        )
        for index, (manuf, prod, serial) in enumerate(cases, start=1):
            with self.subTest(manuf=manuf, prod=prod, serial=serial):
                dev = FakeUSBDevice(
                    pid=0x53C1,
                    bus=2,
                    ports=(index,),
                    manufacturer=manuf,
                    product=prod,
                    serial=serial,
                )
                self.assertEqual([f"002:{index}"], self._run_list([dev]))

    def test_preferred_pid_ordered_before_shared_and_keeps_permission_errors(self):
        shared_ok = FakeUSBDevice(
            pid=0x53C1,
            bus=1,
            ports=(1,),
            manufacturer="OneKey Limited",
            product="OneKey Pro 2",
            serial="P20001",
        )
        preferred_unopenable = FakeUSBDevice(
            pid=0x4F4C,
            bus=1,
            ports=(2,),
            open_error=PermissionError("udev missing"),
        )
        self.assertEqual(["001:2", "001:1"], self._run_list([shared_ok, preferred_unopenable]))

    def test_preferred_pid_still_rejects_explicit_trezor_marker(self):
        spoofed = FakeUSBDevice(
            pid=0x4F4C,
            bus=1,
            ports=(9,),
            manufacturer="SatoshiLabs",
            product="TREZOR",
        )
        self.assertEqual([], self._run_list([spoofed]))

    def test_open_path_rechecks_identity_before_detaching_or_claiming(self):
        trezor = FakeUSBDevice(
            pid=0x53C1,
            bus=1,
            ports=(7,),
            manufacturer="Trezor Company",
            product="Trezor Safe 3",
            serial="ABCDEF0123456789ABCDEF01",
        )
        ctx = mock.Mock()
        ctx.getDeviceIterator.return_value = iter([trezor])
        with mock.patch.object(usb, "_usb1", return_value=_fake_usb1()), \
                mock.patch.object(usb, "_context", return_value=ctx):
            with self.assertRaises(LinkError) as raised:
                usb.open_path("001:7")
        self.assertEqual("SDK_FAILED", raised.exception.code)
        self.assertEqual(1, trezor.open_calls)
        handle = trezor.handles[0]
        self.assertTrue(handle.closed)
        self.assertFalse(handle.detached)
        self.assertFalse(handle.claimed)

    def test_open_path_tracks_claimed_shared_device_without_reopening_on_scan(self):
        onekey = FakeUSBDevice(
            pid=0x53C1,
            bus=3,
            ports=(2,),
            manufacturer="OneKey Limited",
            product="OneKey Neo",
            serial="NE0001",
        )
        ctx = mock.Mock()
        ctx.getDeviceIterator.side_effect = lambda skip_on_error=True: iter([onekey])
        with mock.patch.object(usb, "_usb1", return_value=_fake_usb1()), \
                mock.patch.object(usb, "_context", return_value=ctx):
            link = usb.open_path("003:2")
            self.assertEqual(1, onekey.open_calls)
            self.assertTrue(onekey.handles[0].claimed)
            # While claimed, list_paths() must not reopen the device handle.
            self.assertEqual(["003:2"], usb.list_paths())
            self.assertEqual(1, onekey.open_calls)
            link.close()
            self.assertNotIn("003:2", usb._claimed_paths)
            self.assertTrue(onekey.handles[0].released)
            self.assertTrue(onekey.handles[0].closed)

    def test_serial_prefixes_cannot_collide_with_hex_uids(self):
        hex_chars = set("0123456789ABCDEF")
        for prefix in usb._ONEKEY_SERIAL_PREFIXES:
            self.assertFalse(
                set(prefix).issubset(hex_chars),
                f"prefix {prefix!r} could match a 24-hex Trezor STM32 UID",
            )


if __name__ == "__main__":
    unittest.main()
