#
# BitBox02 Electrum plugin code.
#
from functools import wraps
from typing import TYPE_CHECKING, Dict, Tuple, Optional, List, Any, Callable

import electrum_ecc as ecc

from electrum import bip32, constants
from electrum.i18n import _
from electrum.hw_wallet.keystore import Hardware_KeyStore
from electrum.transaction import PartialTransaction, Sighash
from electrum.wallet import Multisig_Wallet, Deterministic_Wallet
from electrum.util import UserFacingException, UserCancelled
from electrum.logging import get_logger
from electrum.plugin import DeviceInfo, runs_in_hwd_thread, Plugins, DeviceTransport, HardwareClientFeature
from electrum.simple_config import SimpleConfig
from electrum.storage import get_derivation_used_for_hw_device_encryption
from electrum.bitcoin import OnchainOutputType

import electrum.bitcoin as bitcoin

from electrum.hw_wallet import HW_PluginBase, HardwareClientBase, with_paired_device, DeviceNotInitialized

if TYPE_CHECKING:
    from electrum.wizard import NewWalletWizard
    from electrum.plugin import Device

_logger = get_logger(__name__)


try:
    from bitbox02 import bitbox02
    from bitbox02 import util
    from bitbox02.communication import (devices, HARDENED, u2fhid, bitbox_api_protocol,
                                        FirmwareVersionOutdatedException)
    requirements_ok = True
except ImportError as e:
    if not (isinstance(e, ModuleNotFoundError) and e.name == 'bitbox02'):
        _logger.exception('error importing bitbox02 plugin deps')
    requirements_ok = False


def map_exceptions(func):
    """Decorator for the BitBox02Client methods that wait on the user to confirm on the device. Raises UserCancelled
    if the user cancels the operation:
    - on the device: the device answers with error code 104 (ERR_USER_ABORT), on which the library raises
      UserAbortException.
    - from the host, see BitBox02Client.cancel(): the device cancels the operation, but answers the cancel with NACK,
      on which the library raises a generic exception. The operation is marked as cancelled, and whatever it raises
      is taken as the cancel."""
    @wraps(func)
    def wrapper(self: 'BitBox02Client', *args, **kwargs):
        self._cancel_requested = False
        try:
            return func(self, *args, **kwargs)
        except UserCancelled:
            raise
        except bitbox_api_protocol.UserAbortException as e:
            raise UserCancelled() from e
        except Exception as e:
            if not self._cancel_requested:
                raise
            _logger.info(f'operation cancelled from the host: {e!r}')
            raise UserCancelled() from e
    return wrapper


class BitBox02Client(HardwareClientBase):
    # The host can cancel an operation the device waits on the user for, see cancel().
    # Pairing adds PASSPHRASE_ON_DEVICE if the passphrase is enabled on the device, see _update_feature_flags().
    feature_flags = HardwareClientFeature.HOST_CAN_CANCEL_DEVICE_OP

    def __init__(self, device: 'Device', config: SimpleConfig, *, plugin: HW_PluginBase):
        HardwareClientBase.__init__(self, plugin=plugin, device=device)
        self._client_impl = None  # type: Optional[bitbox02.BitBox02]
        self._cancel_requested = False  # the operation in progress was cancelled from the host, see map_exceptions
        self.config = config
        if self.config.get("bitbox02") is None:
            bitbox02_config: dict = {
                "remote_static_noise_keys": [],
                "noise_privkey": None,
            }
            self.config.set_key("bitbox02", bitbox02_config)

        _logger.info(f'device {device!r}')
        self.bitbox_hid_info = {
            'path': device.path,
            'vendor_id': device.product_key[0],
            'product_id': device.product_key[1],
            'interface_number': 0,
            'bus_type': 1,
            'serial_number': '',
            'product_string': device.product_name,
        }

    def device_model_name(self) -> Optional[str]:
        return 'BitBox02'

    def is_initialized(self) -> bool:
        return True

    def client_impl(self) -> Optional['bitbox02.BitBox02']:
        return self._client_impl

    def is_paired(self):
        return self._client_impl is not None

    @runs_in_hwd_thread
    def close(self):
        try:
            if self._client_impl is not None:
                self._client_impl.close()  # closes the hid device it is paired over
            elif self.transport_handle is not None:
                self.transport_handle.close()  # opened for a pairing that did not complete
        except Exception:
            pass

    def abort(self):
        if self.transport_handle:
            self.transport_handle.close()

    def cancel(self) -> None:
        """Cancels the request that the device waits on the user for, e.g. to confirm a transaction. From any
        thread: while the request waits, on the hwd thread, the library polls the device, and sends the cancel with
        the next poll. The device cancels it, but answers the cancel with NACK, on which the library raises: the
        operation is marked as cancelled, so that map_exceptions raises UserCancelled instead."""
        if (bitbox02_device := self._client_impl) is not None:
            bitbox02_device.cancel_outstanding_request()
            self._cancel_requested = True

    def has_usable_connection_with_device(self) -> bool:
        if self.bitbox_hid_info is None:
            return False
        return True

    def get_soft_device_id(self, *, avoid_pairing: bool = False) -> Optional[str]:
        """None: through the bitbox02 library, a BitBox02 cannot be identified uniquely before pairing. Its USB
        serial number is its firmware version. Its attestation pubkey (permanent) and noise static pubkey (renewed
        by a device reset) are unique, but the library passes on the attestation result only as a bool, and the
        noise pubkey only while pairing (BitBoxNoiseConfig.contains_device_static_pubkey). Reading them from the
        device directly would bypass the library."""
        return None

    @runs_in_hwd_thread
    def get_root_fingerprint(self, *, avoid_pairing: bool = False) -> Optional[str]:
        if not self.is_paired():
            if avoid_pairing or self.get_handler() is None:
                return None  # can't pair without the handler, e.g. when listing the devices
            self.pair()  # can take the user, to unlock the device and confirm the pairing
        return self._client_impl.root_fingerprint().hex()

    @runs_in_hwd_thread
    def pair(self):
        handler = self.get_handler()
        assert handler

        def pairing_step(code: str, device_response: Callable[[], bool]) -> bool:
            msg = "Please compare and confirm the pairing code on your BitBox02:\n\n" + code
            handler.show_message(msg, on_cancel=lambda: self.transport_handle.close())
            try:
                res = device_response()
            except Exception:
                # Close the hid device on exception
                self.transport_handle.close()
                raise
            finally:
                handler.finished()
            return res

        def exists_remote_static_pubkey(pubkey: bytes) -> bool:
            bitbox02_config = self.config.get("bitbox02")
            noise_keys = bitbox02_config.get("remote_static_noise_keys")
            if noise_keys is not None:
                if pubkey.hex() in noise_keys:
                    return True
            return False

        def set_remote_static_pubkey(pubkey: bytes) -> None:
            if not exists_remote_static_pubkey(pubkey):
                bitbox02_config = self.config.get("bitbox02")
                if bitbox02_config.get("remote_static_noise_keys") is not None:
                    bitbox02_config["remote_static_noise_keys"].append(pubkey.hex())
                else:
                    bitbox02_config["remote_static_noise_keys"] = [pubkey.hex()]
                self.config.set_key("bitbox02", bitbox02_config)

        def get_noise_privkey() -> Optional[bytes]:
            bitbox02_config = self.config.get("bitbox02")
            privkey = bitbox02_config.get("noise_privkey")
            if privkey is not None:
                return bytes.fromhex(privkey)
            return None

        def set_noise_privkey(privkey: bytes) -> None:
            bitbox02_config = self.config.get("bitbox02")
            bitbox02_config["noise_privkey"] = privkey.hex()
            self.config.set_key("bitbox02", bitbox02_config)

        def attestation_warning() -> None:
            handler.show_error(
                "The BitBox02 attestation failed.\nTry reconnecting the BitBox02.\nWarning: The device might not be genuine, if the\n problem persists please contact Shift support.",
                blocking=True
            )

        class NoiseConfig(bitbox_api_protocol.BitBoxNoiseConfig):
            """NoiseConfig extends BitBoxNoiseConfig"""

            def show_pairing(self, code: str, device_response: Callable[[], bool]) -> bool:
                return pairing_step(code, device_response)

            def attestation_check(self, result: bool) -> None:
                if not result:
                    attestation_warning()

            def contains_device_static_pubkey(self, pubkey: bytes) -> bool:
                return exists_remote_static_pubkey(pubkey)

            def add_device_static_pubkey(self, pubkey: bytes) -> None:
                set_remote_static_pubkey(pubkey)

            def get_app_static_privkey(self) -> Optional[bytes]:
                return get_noise_privkey()

            def set_app_static_privkey(self, privkey: bytes) -> None:
                set_noise_privkey(privkey)

        if self._client_impl is None:
            self.transport_handle = handler.open_hid_device(self.device)
            try:
                # bitbox02 module needs 'serial_number', which is only available after opening connection
                self.bitbox_hid_info['serial_number'] = self.transport_handle.get_serial_number_string()

                handler.show_message(
                    f'Please unlock your {self.bitbox_hid_info["product_string"]} device',
                    on_cancel=lambda: self.transport_handle.close()
                )

                try:
                    bitbox02_device = bitbox02.BitBox02(
                        transport=u2fhid.U2FHid(self.transport_handle),
                        device_info=self.bitbox_hid_info,
                        noise_config=NoiseConfig(),
                    )
                    bitbox02_device.check_min_version()
                except ValueError as e:
                    if str(e) != 'not open':
                        raise
                    # the hid device was closed under the library: Cancel (on_cancel) or abort()
                    raise UserCancelled() from e
                except FirmwareVersionOutdatedException:
                    raise
                finally:
                    handler.finished()
            except BaseException:
                # the pairing did not complete: don't keep the device open
                self.transport_handle.close()
                raise
            self._client_impl = bitbox02_device

        self.fail_if_not_initialized()

    def fail_if_not_initialized(self) -> None:
        if not self._device_info()["initialized"]:
            raise DeviceNotInitialized(
                "Please initialize the BitBox02 using the BitBox app first before using the BitBox02 in electrum"
            )

    def _device_info(self) -> Dict[str, Any]:
        """The device info of the paired device. It tells the passphrase setting, which feature_flags follow."""
        assert self._client_impl
        device_info = self._client_impl.device_info()
        self._update_feature_flags(device_info)
        return device_info

    def _update_feature_flags(self, device_info: Dict[str, Any]) -> None:
        """Sets feature_flags by the passphrase setting in device_info, which the device applies when it is
        unlocked. With the passphrase enabled, the device then asks for it, on the device: the library unlocks it
        before setting up the noise channel (OP_UNLOCK), where the device takes the passphrase only on the device."""
        flags = type(self).feature_flags
        if device_info["mnemonic_passphrase_enabled"]:
            flags |= HardwareClientFeature.PASSPHRASE_ON_DEVICE
        if flags != self.feature_flags:
            _logger.info(f'feature flags: {flags.name}')
        self.feature_flags = flags

    def coin_network_from_electrum_network(self) -> int:
        if constants.net is constants.BitcoinRegtest:
            return bitbox02.btc.RBTC
        elif constants.net.TESTNET:
            return bitbox02.btc.TBTC
        return bitbox02.btc.BTC

    @runs_in_hwd_thread
    @with_paired_device
    def get_password_for_storage_encryption(self) -> str:
        derivation = get_derivation_used_for_hw_device_encryption()
        derivation_list = bip32.convert_bip32_strpath_to_intpath(derivation)
        xpub = self._client_impl.electrum_encryption_key(derivation_list)
        node = bip32.BIP32Node.from_xkey(xpub, net=constants.BitcoinMainnet()).subkey_at_public_derivation(())
        return node.eckey.get_public_key_bytes(compressed=True).hex()

    @runs_in_hwd_thread
    @with_paired_device
    @map_exceptions
    def get_xpub(self, bip32_path: str, xtype: str, *, display: bool = False) -> str:
        self.fail_if_not_initialized()

        xpub_keypath = bip32.convert_bip32_strpath_to_intpath(bip32_path)
        coin_network = self.coin_network_from_electrum_network()

        if xtype == "p2wpkh":
            if coin_network == bitbox02.btc.BTC:
                out_type = bitbox02.btc.BTCPubRequest.ZPUB
            else:
                out_type = bitbox02.btc.BTCPubRequest.VPUB
        elif xtype == "p2wpkh-p2sh":
            if coin_network == bitbox02.btc.BTC:
                out_type = bitbox02.btc.BTCPubRequest.YPUB
            else:
                out_type = bitbox02.btc.BTCPubRequest.UPUB
        elif xtype == "p2wsh-p2sh":
            if coin_network == bitbox02.btc.BTC:
                out_type = bitbox02.btc.BTCPubRequest.CAPITAL_YPUB
            else:
                out_type = bitbox02.btc.BTCPubRequest.CAPITAL_UPUB
        elif xtype == "p2wsh":
            if coin_network == bitbox02.btc.BTC:
                out_type = bitbox02.btc.BTCPubRequest.CAPITAL_ZPUB
            else:
                out_type = bitbox02.btc.BTCPubRequest.CAPITAL_VPUB
        # The other legacy types are not supported
        else:
            raise Exception("invalid xtype:{}".format(xtype))

        return self._client_impl.btc_xpub(keypath=xpub_keypath, xpub_type=out_type, coin=coin_network,
                                          display=display)

    @runs_in_hwd_thread
    def label(self, *, avoid_pairing: bool = False) -> str:
        if (avoid_pairing and not self._client_impl) or self.get_handler() is None:
            # Can't do the pairing without the handler. This happens at wallet creation time, when
            # listing the devices.
            return super().label()
        if self._client_impl is None:
            self.pair()
        # We add the fingerprint to the label, as if there are two devices with the same label, the
        # device manager can mistake one for another and fail.
        return "%s (%s)" % (
            self._device_info()["name"],
            self._client_impl.root_fingerprint().hex(),
        )

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    def request_root_fingerprint_from_device(self) -> str:
        return self._client_impl.root_fingerprint().hex()

    def is_pairable(self) -> bool:
        if self.bitbox_hid_info is None:
            return False
        return True

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    @map_exceptions
    def btc_multisig_config(
        self, coin, bip32_path: List[int], wallet: Multisig_Wallet, xtype: str,
    ):
        """
        Set and get a multisig config with the current device and some other arbitrary xpubs.
        Registers it on the device if not already registered.
        xtype: 'p2wsh' | 'p2wsh-p2sh'
        """
        assert xtype in ("p2wsh", "p2wsh-p2sh")
        account_keypath = bip32_path[:-2]
        xpubs = wallet.get_master_public_keys()
        our_xpub = self.get_xpub(
            bip32.convert_bip32_intpath_to_strpath(account_keypath), xtype
        )

        multisig_config = bitbox02.btc.BTCScriptConfig(
            multisig=bitbox02.btc.BTCScriptConfig.Multisig(
                threshold=wallet.m,
                xpubs=[util.parse_xpub(xpub) for xpub in xpubs],
                our_xpub_index=xpubs.index(our_xpub),
                script_type={
                    "p2wsh": bitbox02.btc.BTCScriptConfig.Multisig.P2WSH,
                    "p2wsh-p2sh": bitbox02.btc.BTCScriptConfig.Multisig.P2WSH_P2SH,
                }[xtype]
            )
        )

        is_registered = self._client_impl.btc_is_script_config_registered(
            coin, multisig_config, account_keypath
        )
        if not is_registered:
            name = self.get_handler().name_multisig_account()
            try:
                self._client_impl.btc_register_script_config(
                    coin=coin,
                    script_config=multisig_config,
                    keypath=account_keypath,
                    name=name,
                )
            except (bitbox02.DuplicateEntryException, bitbox_api_protocol.UserAbortException):
                raise
            except Exception:
                raise UserFacingException(_('Failed to register multisig\naccount configuration on BitBox02'))
        return multisig_config

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    @map_exceptions
    def show_address(
        self, bip32_path: str, address_type: str, wallet: Deterministic_Wallet
    ) -> str:
        address_keypath = bip32.convert_bip32_strpath_to_intpath(bip32_path)
        coin_network = self.coin_network_from_electrum_network()

        if address_type == "p2wpkh":
            script_config = bitbox02.btc.BTCScriptConfig(
                simple_type=bitbox02.btc.BTCScriptConfig.P2WPKH
            )
        elif address_type == "p2wpkh-p2sh":
            script_config = bitbox02.btc.BTCScriptConfig(
                simple_type=bitbox02.btc.BTCScriptConfig.P2WPKH_P2SH
            )
        elif address_type in ("p2wsh-p2sh", "p2wsh"):
            if type(wallet) is Multisig_Wallet:
                script_config = self.btc_multisig_config(
                    coin_network, address_keypath, wallet, address_type,
                )
            else:
                raise Exception("Can only use p2wsh-p2sh or p2wsh with multisig wallets")
        else:
            raise Exception(
                "invalid address xtype: {} is not supported by the BitBox02".format(
                    address_type
                )
            )

        return self._client_impl.btc_address(
            keypath=address_keypath,
            coin=coin_network,
            script_config=script_config,
            display=True,
        )

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    @map_exceptions
    def sign_transaction(
        self,
        keystore: Hardware_KeyStore,
        tx: PartialTransaction,
        wallet: Deterministic_Wallet,
    ):
        if tx.is_complete():
            return

        coin = self.coin_network_from_electrum_network()
        tx_script_type = None

        # Build BTCInputType list
        inputs = []
        for txin in tx.inputs():
            my_pubkey, full_path = keystore.find_my_pubkey_in_txinout(txin)

            if full_path is None:
                raise Exception(
                    "A wallet owned pubkey was not found in the transaction input to be signed"
                )

            prev_tx = txin.utxo
            if prev_tx is None:
                raise UserFacingException(_('Missing previous tx.'))

            prev_inputs: List[bitbox02.BTCPrevTxInputType] = []
            prev_outputs: List[bitbox02.BTCPrevTxOutputType] = []
            for prev_txin in prev_tx.inputs():
                prev_inputs.append(
                    {
                        "prev_out_hash": prev_txin.prevout.txid[::-1],
                        "prev_out_index": prev_txin.prevout.out_idx,
                        "signature_script": prev_txin.script_sig,
                        "sequence": prev_txin.nsequence,
                    }
                )
            for prev_txout in prev_tx.outputs():
                prev_outputs.append(
                    {
                        "value": prev_txout.value,
                        "pubkey_script": prev_txout.scriptpubkey,
                    }
                )

            inputs.append(
                {
                    "prev_out_hash": txin.prevout.txid[::-1],
                    "prev_out_index": txin.prevout.out_idx,
                    "prev_out_value": txin.value_sats(),
                    "sequence": txin.nsequence,
                    "keypath": full_path,
                    "script_config_index": 0,
                    "prev_tx": {
                        "version": prev_tx.version,
                        "locktime": prev_tx.locktime,
                        "inputs": prev_inputs,
                        "outputs": prev_outputs,
                    },
                }
            )

            desc = txin.script_descriptor
            assert desc
            if tx_script_type is None:
                tx_script_type = desc.to_legacy_electrum_script_type()
            elif tx_script_type != desc.to_legacy_electrum_script_type():
                raise Exception("Cannot mix different input script types")

        if tx_script_type == "p2wpkh":
            tx_script_type = bitbox02.btc.BTCScriptConfig(
                simple_type=bitbox02.btc.BTCScriptConfig.P2WPKH
            )
        elif tx_script_type == "p2wpkh-p2sh":
            tx_script_type = bitbox02.btc.BTCScriptConfig(
                simple_type=bitbox02.btc.BTCScriptConfig.P2WPKH_P2SH
            )
        elif tx_script_type in ("p2wsh-p2sh", "p2wsh"):
            if type(wallet) is Multisig_Wallet:
                tx_script_type = self.btc_multisig_config(coin, full_path, wallet, tx_script_type)
            else:
                raise Exception("Can only use p2wsh-p2sh or p2wsh with multisig wallets")
        else:
            raise UserFacingException(
                _('Invalid input script type: {} is not supported by the BitBox02').format(tx_script_type)
            )

        # Build BTCOutputType list
        outputs = []
        for txout in tx.outputs():
            assert txout.address
            # check for change
            if txout.is_change:
                my_pubkey, change_pubkey_path = keystore.find_my_pubkey_in_txinout(txout)
                outputs.append(
                    bitbox02.BTCOutputInternal(
                        keypath=change_pubkey_path, value=txout.value, script_config_index=0,
                    )
                )
            else:
                addrtype, payload = bitcoin.address_to_payload(txout.address)
                if addrtype == OnchainOutputType.P2PKH:
                    output_type = bitbox02.btc.P2PKH
                elif addrtype == OnchainOutputType.P2SH:
                    output_type = bitbox02.btc.P2SH
                elif addrtype == OnchainOutputType.WITVER0_P2WPKH:
                    output_type = bitbox02.btc.P2WPKH
                elif addrtype == OnchainOutputType.WITVER0_P2WSH:
                    output_type = bitbox02.btc.P2WSH
                elif addrtype == OnchainOutputType.WITVER1_P2TR:
                    output_type = bitbox02.btc.P2TR
                else:
                    raise UserFacingException(
                        _('Received unsupported output type during transaction signing: {} is not supported by the BitBox02').format(
                            addrtype
                        )
                    )
                outputs.append(
                    bitbox02.BTCOutputExternal(
                        output_type=output_type,
                        output_payload=payload,
                        value=txout.value,
                    )
                )

        keypath_account = full_path[:-2]

        format_unit = bitbox02.btc.BTCSignInitRequest.FormatUnit.DEFAULT
        # Base unit is configured to be "sat":
        if self.config.BTC_AMOUNTS_DECIMAL_POINT == 0:
            format_unit = bitbox02.btc.BTCSignInitRequest.FormatUnit.SAT

        sigs = self._client_impl.btc_sign(
            coin,
            [bitbox02.btc.BTCScriptConfigWithKeypath(
                script_config=tx_script_type,
                keypath=keypath_account,
            )],
            inputs=inputs,
            outputs=outputs,
            locktime=tx.locktime,
            version=tx.version,
            format_unit=format_unit,
        )

        # Fill signatures
        if len(sigs) != len(tx.inputs()):
            raise Exception("Incorrect number of inputs signed.")  # Should never occur
        sighash = Sighash.to_sigbytes(Sighash.ALL)
        signatures = [ecc.ecdsa_der_sig_from_ecdsa_sig64(x[1]) + sighash for x in sigs]
        tx.update_signatures(signatures)

    @runs_in_hwd_thread
    @with_paired_device(do_pair=False)
    @map_exceptions
    def sign_message(self, keypath: str, message: bytes, script_type: str) -> bytes:
        try:
            simple_type = {
                "p2wpkh-p2sh":bitbox02.btc.BTCScriptConfig.P2WPKH_P2SH,
                "p2wpkh": bitbox02.btc.BTCScriptConfig.P2WPKH,
            }[script_type]
        except KeyError:
            raise UserFacingException(_('The BitBox02 does not support signing messages for this address type: {}').format(script_type))

        _a, _b, signature = self._client_impl.btc_sign_msg(
            self.coin_network_from_electrum_network(),
            bitbox02.btc.BTCScriptConfigWithKeypath(
                script_config=bitbox02.btc.BTCScriptConfig(
                    simple_type=simple_type,
                ),
                keypath=bip32.convert_bip32_strpath_to_intpath(keypath),
            ),
            message,
        )
        return signature


class BitBox02_KeyStore(Hardware_KeyStore):
    hw_type = "bitbox02"
    device_name = "BitBox02"
    plugin: "BitBox02Plugin"

    def __init__(self, d: dict):
        super().__init__(d)
        self.ux_busy = False

    def give_error(self, message: str | BaseException):
        self.logger.info(message)
        if not self.ux_busy:
            self.get_handler().show_error(str(message))
        else:
            self.ux_busy = False
        raise UserFacingException(message)

    def decrypt_message(self, pubkey, message, password):
        raise UserFacingException(
            _('Message encryption and decryption are currently not supported for {}').format(self.device_name)
        )

    @runs_in_hwd_thread
    def sign_message(self, sequence, message, password, *, script_type=None):
        if password:
            raise Exception("BitBox02 does not accept a password from the host")
        client = self.get_client()
        keypath = self.get_derivation_prefix() + "/%d/%d" % sequence
        with client.device_prompt(_("Please confirm signing the message with your {} device...")
                                  .format(self.device_name)):
            return client.sign_message(keypath, message.encode("utf-8"), script_type)

    @runs_in_hwd_thread
    def sign_transaction(self, tx: PartialTransaction, password: str):
        if tx.is_complete():
            return
        client = self.get_client()
        assert isinstance(client, BitBox02Client)

        try:
            with client.device_prompt("Authorize Transaction..."):
                client.sign_transaction(self, tx, self.get_wallet())
        except UserCancelled:
            raise
        except Exception as e:
            self.logger.exception("")
            self.give_error(e)
            return

    @runs_in_hwd_thread
    def show_address(
        self, sequence: Tuple[int, int], txin_type: str, wallet: Deterministic_Wallet
    ):
        handler = self.get_handler()
        client = self.get_client()
        address_path = "{}/{}/{}".format(
            self.get_derivation_prefix(), sequence[0], sequence[1]
        )
        try:
            with client.device_prompt(_("Showing address ...")):
                dev_addr = client.show_address(address_path, txin_type, wallet)
        except UserCancelled:
            raise
        except Exception as e:
            self.logger.exception("")
            handler.show_error(str(e))


class BitBox02Plugin(HW_PluginBase):
    keystore_class = BitBox02_KeyStore
    minimum_library = (8, 0, 0)
    DEVICE_IDS = [(0x03EB, 0x2403)]

    SUPPORTED_XTYPES = ("p2wpkh-p2sh", "p2wpkh", "p2wsh", "p2wsh-p2sh")

    icon_unpaired = "bitbox02_unpaired.png"
    icon_paired = "bitbox02.png"

    def __init__(self, parent: HW_PluginBase, config: SimpleConfig, name: str):
        super().__init__(parent, config, name)

        self.libraries_available = self.check_libraries_available()
        if not self.libraries_available:
            return
        self.device_manager().register_devices(self.DEVICE_IDS, plugin=self, transport=DeviceTransport.USB_HID)

    def get_library_version(self):
        try:
            from bitbox02.bitbox02 import __version__ as version
        except Exception:
            version = "unknown"
        if requirements_ok:
            return version
        else:
            raise ImportError()

    def can_recognize_device(self, device: 'Device') -> bool:
        # the HWW interface is interface 0, U2F (multi editions) is interface 1.
        # The product string tells the firmware apart from the bootloader (same usb ids); accept the
        # same product strings as the bitbox02 library does (see devices.get_any_bitbox02s()).
        return (super().can_recognize_device(device)
                and device.interface_number == 0
                and device.product_name in (devices.BITBOX02MULTI, devices.BITBOX02BTC,
                                            devices.BITBOX02PLUS_MULTI, devices.BITBOX02PLUS_BTC))

    @runs_in_hwd_thread
    def create_client(self, device: 'Device') -> BitBox02Client:
        return BitBox02Client(device, self.config, plugin=self)

    @runs_in_hwd_thread
    def show_address(
        self,
        wallet: Deterministic_Wallet,
        address: str,
        keystore: BitBox02_KeyStore = None,
    ):
        if keystore is None:
            keystore = wallet.get_keystore()
        if not self.show_address_helper(wallet, address, keystore):
            return

        txin_type = wallet.get_txin_type(address)
        sequence = wallet.get_address_index(address)
        keystore.show_address(sequence, txin_type, wallet)

    @runs_in_hwd_thread
    def show_xpub(self, keystore: BitBox02_KeyStore):
        client = keystore.get_client()
        assert isinstance(client, BitBox02Client)
        derivation = keystore.get_derivation_prefix()
        xtype = keystore.get_bip32_node_for_xpub().xtype
        client.get_xpub(derivation, xtype, display=True)

    def wizard_entry_for_device(self, device_info: 'DeviceInfo', *, new_wallet=True) -> str:
        # Note: device_info.initialized for this hardware doesn't imply a seed is present,
        # only that it has firmware installed
        if new_wallet:
            return 'bitbox02_start' if device_info.initialized else 'bitbox02_not_initialized'
        else:
            return 'bitbox02_unlock'

    # insert bitbox02 pages in new wallet wizard
    def extend_wizard(self, wizard: 'NewWalletWizard'):
        views = {
            'bitbox02_start': {
                'next': 'bitbox02_xpub',
            },
            'bitbox02_xpub': {
                'next': lambda d: wizard.wallet_password_view(d) if wizard.last_cosigner(d) else 'multisig_cosigner_keystore',
                'accept': wizard.maybe_master_pubkey,
                'last': lambda d: wizard.is_single_password() and wizard.last_cosigner(d)
            },
            'bitbox02_not_initialized': {},
            'bitbox02_unlock': {
                'last': True
            },
        }
        wizard.navmap_merge(views)
