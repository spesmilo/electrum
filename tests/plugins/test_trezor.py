import importlib
import importlib.util
import sys
import types
from dataclasses import dataclass
from types import SimpleNamespace
from unittest import mock

from .. import ElectrumTestCase


@dataclass(frozen=True)
class _StubModel:
    name: str
    is_unknown: bool = False


def _build_trezorlib_stubs() -> dict[str, types.ModuleType]:
    """Minimal trezorlib stubs for environments without optional .[hardware] deps (e.g. CI)."""
    trezorlib_pkg = types.ModuleType("trezorlib")
    trezorlib_pkg.__path__ = []

    client_mod = types.ModuleType("trezorlib.client")

    class PassphraseSetting:
        STANDARD_WALLET = ""
        ON_DEVICE = object()
        AUTO = object()
        NONE = None

    class TrezorClient:
        pass

    class AppManifest:
        def __init__(self, *args, **kwargs):
            pass

    client_mod.TrezorClient = TrezorClient
    client_mod.PassphraseSetting = PassphraseSetting
    client_mod.AppManifest = AppManifest
    client_mod.get_client = lambda *args, **kwargs: None

    exceptions_mod = types.ModuleType("trezorlib.exceptions")
    exceptions_mod.TrezorFailure = type("TrezorFailure", (Exception,), {})
    exceptions_mod.Cancelled = type("Cancelled", (Exception,), {})
    exceptions_mod.OutdatedFirmwareError = type("OutdatedFirmwareError", (Exception,), {})

    messages_mod = types.ModuleType("trezorlib.messages")

    class ButtonRequestType:
        ConfirmOutput = 1
        ResetDevice = 2
        ConfirmWord = 3
        WipeDevice = 4
        ProtectCall = 5
        SignTx = 6
        Address = 7
        _Deprecated_ButtonRequest_PassphraseType = 8
        PassphraseEntry = 9

    class WordRequestType:
        Matrix9 = 9
        Matrix6 = 6

    class RecoveryDeviceInputMethod:
        Matrix = 1

    messages_mod.ButtonRequestType = ButtonRequestType
    messages_mod.WordRequestType = WordRequestType
    messages_mod.FailureType = SimpleNamespace()
    messages_mod.Capability = SimpleNamespace(PassphraseEntry=object())
    messages_mod.Features = object
    messages_mod.RecoveryDeviceInputMethod = RecoveryDeviceInputMethod

    models_mod = types.ModuleType("trezorlib.models")
    models_mod.T1B1 = _StubModel(name="1")
    models_mod.T2T1 = _StubModel(name="T")
    models_mod.T2B1 = _StubModel(name="Safe 3")
    models_mod.T3T1 = _StubModel(name="Safe 5")
    models_mod.T3B1 = _StubModel(name="Safe 3")

    thp_pkg = types.ModuleType("trezorlib.thp")
    thp_pkg.__path__ = []
    thp_pairing_mod = types.ModuleType("trezorlib.thp.pairing")
    thp_pairing_mod.CodeEntry = object
    thp_pairing_mod.ControllerLifecycle = SimpleNamespace(PAIRING_COMPLETED=1)

    btc_mod = types.ModuleType("trezorlib.btc")
    device_mod = types.ModuleType("trezorlib.device")

    trezorlib_pkg.client = client_mod
    trezorlib_pkg.exceptions = exceptions_mod
    trezorlib_pkg.messages = messages_mod
    trezorlib_pkg.models = models_mod
    trezorlib_pkg.thp = thp_pkg
    trezorlib_pkg.btc = btc_mod
    trezorlib_pkg.device = device_mod

    return {
        "trezorlib": trezorlib_pkg,
        "trezorlib.client": client_mod,
        "trezorlib.exceptions": exceptions_mod,
        "trezorlib.messages": messages_mod,
        "trezorlib.models": models_mod,
        "trezorlib.thp": thp_pkg,
        "trezorlib.thp.pairing": thp_pairing_mod,
        "trezorlib.btc": btc_mod,
        "trezorlib.device": device_mod,
    }


class TestTrezorPassphraseValidation(ElectrumTestCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._using_stubs = importlib.util.find_spec("trezorlib") is None
        cls._prev_clientbase = sys.modules.get("electrum.plugins.trezor.clientbase")
        if cls._using_stubs:
            cls._modules_patcher = mock.patch.dict(sys.modules, _build_trezorlib_stubs())
            cls._modules_patcher.start()
            sys.modules.pop("electrum.plugins.trezor.clientbase", None)
        cls.clientbase = importlib.import_module("electrum.plugins.trezor.clientbase")

    @classmethod
    def tearDownClass(cls):
        if cls._using_stubs:
            if cls._prev_clientbase is None:
                sys.modules.pop("electrum.plugins.trezor.clientbase", None)
            else:
                sys.modules["electrum.plugins.trezor.clientbase"] = cls._prev_clientbase
            cls._modules_patcher.stop()
        super().tearDownClass()

    def _make_client_base(
        self,
        *,
        model_name: str,
        version: tuple[int, int, int],
        creating_wallet: bool = False,
    ):
        fake_trezor_client = mock.Mock()
        fake_trezor_client.model = SimpleNamespace(name=model_name, is_unknown=False)
        fake_trezor_client.version = version

        fake_plugin = mock.Mock()
        fake_plugin.device = "Trezor"
        fake_plugin.is_outdated_fw_ignored.return_value = False

        fake_handler = mock.Mock()

        with mock.patch("electrum.hw_wallet.plugin.assert_runs_in_hwd_thread"), \
             mock.patch.object(self.clientbase, "get_client", return_value=fake_trezor_client):
            client_base = self.clientbase.TrezorClientBase(
                transport=None,
                handler=fake_handler,
                plugin=fake_plugin,
            )
        client_base.creating_wallet = creating_wallet
        return client_base, fake_handler

    def test_core_models_new_firmware_allow_up_to_128_bytes(self):
        cases = [
            ("T", (2, 13, 0)),
            ("Safe 3", (2, 13, 0)),
            ("Safe 5", (2, 13, 2)),
            ("Safe 7", (2, 13, 0)),
            ("Safe 3", (3, 0, 0)),
        ]
        for model_name, version in cases:
            for length in (61, 128):
                with self.subTest(model=model_name, version=version, length=length):
                    cb, handler = self._make_client_base(model_name=model_name, version=version)
                    passphrase = "a" * length
                    handler.get_passphrase.return_value = passphrase
                    self.assertEqual(passphrase, cb.get_passphrase(True))
                    handler.show_error.assert_not_called()

            with self.subTest(model=model_name, version=version, length=129):
                cb, handler = self._make_client_base(model_name=model_name, version=version)
                handler.get_passphrase.return_value = "a" * 129
                with self.assertRaises(self.clientbase.Cancelled):
                    cb.get_passphrase(True)
                handler.show_error.assert_called_once_with(
                    "Too long passphrase (129 > 128 bytes)."
                )

    def test_core_models_old_firmware_keep_50_byte_limit(self):
        cases = [
            ("T", (2, 12, 9)),
            ("Safe 3", (2, 10, 0)),
            ("Safe 5", (2, 10, 0)),
            ("Safe 7", (2, 12, 0)),
        ]
        for model_name, version in cases:
            with self.subTest(model=model_name, version=version, length=50):
                cb, handler = self._make_client_base(model_name=model_name, version=version)
                passphrase = "a" * 50
                handler.get_passphrase.return_value = passphrase
                self.assertEqual(passphrase, cb.get_passphrase(False))
                handler.show_error.assert_not_called()

            with self.subTest(model=model_name, version=version, length=51):
                cb, handler = self._make_client_base(model_name=model_name, version=version)
                handler.get_passphrase.return_value = "a" * 51
                with self.assertRaises(self.clientbase.Cancelled):
                    cb.get_passphrase(False)
                handler.show_error.assert_called_once_with(
                    "Too long passphrase (51 > 50 bytes)."
                )

    def test_model_one_keeps_50_byte_limit(self):
        for version in ((1, 10, 0), (1, 14, 0), (1, 15, 0), (2, 13, 0)):
            with self.subTest(version=version, length=50):
                cb, handler = self._make_client_base(model_name="1", version=version)
                passphrase = "a" * 50
                handler.get_passphrase.return_value = passphrase
                self.assertEqual(passphrase, cb.get_passphrase(False))
                handler.show_error.assert_not_called()

            with self.subTest(version=version, length=51):
                cb, handler = self._make_client_base(model_name="1", version=version)
                handler.get_passphrase.return_value = "a" * 51
                with self.assertRaises(self.clientbase.Cancelled):
                    cb.get_passphrase(False)
                handler.show_error.assert_called_once_with(
                    "Too long passphrase (51 > 50 bytes)."
                )

    def test_utf8_byte_length_after_nfkd_normalization(self):
        # "ä" normalizes under NFKD to "a" + combining diaeresis (3 UTF-8 bytes)
        cb, handler = self._make_client_base(model_name="Safe 3", version=(2, 13, 0))
        handler.get_passphrase.return_value = "ä" * 42  # 126 UTF-8 bytes <= 128
        self.assertEqual("a\u0308" * 42, cb.get_passphrase(True))
        handler.show_error.assert_not_called()

        cb, handler = self._make_client_base(model_name="Safe 3", version=(2, 13, 0))
        handler.get_passphrase.return_value = "ä" * 43  # 129 UTF-8 bytes > 128
        with self.assertRaises(self.clientbase.Cancelled):
            cb.get_passphrase(True)
        handler.show_error.assert_called_once_with("Too long passphrase (129 > 128 bytes).")

        # Multi-byte UTF-8 exceeding 50 bytes on Model One despite < 50 characters
        cb, handler = self._make_client_base(model_name="1", version=(1, 15, 0))
        handler.get_passphrase.return_value = "\u20ac" * 17  # 17 chars, 51 UTF-8 bytes
        with self.assertRaises(self.clientbase.Cancelled):
            cb.get_passphrase(False)
        handler.show_error.assert_called_once_with("Too long passphrase (51 > 50 bytes).")

    def test_on_device_cancel_and_empty_passphrase(self):
        cb, handler = self._make_client_base(
            model_name="Safe 3",
            version=(2, 13, 0),
            creating_wallet=True,
        )
        handler.get_passphrase.return_value = self.clientbase.PassphraseSetting.ON_DEVICE
        self.assertIs(self.clientbase.PassphraseSetting.ON_DEVICE, cb.get_passphrase(True))
        self.assertTrue(handler.passphrase_on_device)
        handler.show_error.assert_not_called()

        cb, handler = self._make_client_base(model_name="Safe 3", version=(2, 13, 0))
        handler.get_passphrase.return_value = None
        with self.assertRaises(self.clientbase.Cancelled):
            cb.get_passphrase(False)
        self.assertFalse(handler.passphrase_on_device)
        handler.show_error.assert_not_called()

        cb, handler = self._make_client_base(model_name="Safe 3", version=(2, 13, 0))
        handler.get_passphrase.return_value = ""
        self.assertEqual("", cb.get_passphrase(False))
        handler.show_error.assert_not_called()
