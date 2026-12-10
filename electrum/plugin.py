#!/usr/bin/env python
#
# Electrum - lightweight Bitcoin client
# Copyright (C) 2015-2024 Thomas Voegtlin
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

import atexit
import dataclasses
import io
import json
import os
import pkgutil
import importlib.util
import time
import threading
import sys
import weakref
import zipfile as zipfile_lib
from enum import Enum, Flag, auto
from typing import (NamedTuple, Any, Union, TYPE_CHECKING, Optional, Tuple,
                    Dict, Iterable, List, Sequence, Callable, TypeVar, Mapping, MutableMapping, MutableSet)
import concurrent
from concurrent.futures import Future
from functools import wraps, partial

from electrum_ecc import ECPrivkey, ECPubkey

from ._vendor.distutils.version import StrictVersion
from .version import ELECTRUM_VERSION
from .i18n import _
from .util import (profiler, DaemonThread, UserCancelled, ThreadJob, UserFacingException, ChoiceItem,
                   make_dir, make_object_immutable)
from . import bip32, plugins, crandom, platform
from .simple_config import SimpleConfig
from .logging import get_logger, Logger
from .crypto import sha256
from .zip_importer import MemoryZipImporter

if TYPE_CHECKING:
    import usb1
    from .hw_wallet import HW_PluginBase, HardwareClientBase, HardwareHandlerBase
    from .keystore import KeyStore
    from .hw_wallet.keystore import Hardware_KeyStore
    from .wallet import Abstract_Wallet

_logger = get_logger(__name__)
plugin_loaders = {}
hook_names = set()
hooks = {}
_exec_module_failure = {}  # type: Dict[str, Exception]

PLUGIN_PASSWORD_VERSION = 1

class IncorrectPluginHash(Exception):
    pass


@dataclasses.dataclass(frozen=True, kw_only=True)
class PluginMetadata:
    name: str  # e.g. 'amodem'
    fullname: str  # e.g. 'Audio Modem'
    description: str = ''  # e.g. 'This plugin allows to do XYZ...'
    author: str = ''  # e.g. 'Satoshi N.'
    version: Optional[str] = None  # e.g. '0.2.1'
    icon: Optional[str] = None  # e.g. 'modem.png', relative to the plugin directory
    available_for: Tuple[str, ...] = ()  # e.g. ('cmdline', 'qt')
    requires: Tuple[Tuple[str, str], ...] = ()  # (module name, url)
    requires_wallet_type: Tuple[str, ...] = ()  # e.g. ('2fa',)
    registers_wallet_type: Optional[str] = None  # e.g. '2fa'
    registers_keystore: Optional[Tuple[str, ...]] = None  # ('hardware', keystore type, description)
    min_electrum_version: Optional[str] = None  # e.g. '4.6.0'
    max_electrum_version: Optional[str] = None  # e.g. '5.0.0'

    # not read from manifest.json:
    path: str = dataclasses.field(metadata={'json': False})  # the plugin directory, or the zip file
    dirname: Optional[str] = dataclasses.field(default=None, metadata={'json': False})  # the plugin directory inside the zip
    zip_hash_sha256: Optional[str] = dataclasses.field(default=None, metadata={'json': False})

    @property
    def is_zip(self) -> bool:
        return self.zip_hash_sha256 is not None

    def is_electrum_version_compatible(self) -> bool:
        min_version = self.min_electrum_version
        if min_version and StrictVersion(min_version) > StrictVersion(ELECTRUM_VERSION):
            return False
        max_version = self.max_electrum_version
        if max_version and StrictVersion(max_version) < StrictVersion(ELECTRUM_VERSION):
            return False
        return True

    def __post_init__(self):
        def is_str_tuple(v, length: Optional[int] = None) -> bool:
            return isinstance(v, tuple) and all(isinstance(x, str) for x in v) and length in (None, len(v))
        is_valid = {
            'name': isinstance(self.name, str) and self.name.isidentifier(),  # used as module name and config key
            'fullname': isinstance(self.fullname, str),
            'description': isinstance(self.description, str),
            'author': isinstance(self.author, str),
            'version': self.version is None or isinstance(self.version, str),
            'available_for': is_str_tuple(self.available_for),
            'requires': isinstance(self.requires, tuple) and all(is_str_tuple(r, 2) for r in self.requires),
            'registers_keystore': self.registers_keystore is None or is_str_tuple(self.registers_keystore, 3),
        }
        for field, valid in is_valid.items():
            if not valid:
                raise ValueError(f"invalid {field!r} in plugin manifest: {getattr(self, field)!r}")
        for version in (self.version, self.min_electrum_version, self.max_electrum_version):
            if version:  # validate version, it's not hashable so we keep storing it as str
                StrictVersion(version)

    @classmethod
    def from_json(cls, d: Mapping[str, Any], **kwargs) -> 'PluginMetadata':
        """Unknown keys are ignored. `kwargs` override and extend values of `d`"""
        assert isinstance(d, Mapping), d
        json_fields = {f.name for f in dataclasses.fields(cls) if f.metadata.get('json', True)}
        values = {k: make_object_immutable(v) for k, v in d.items() if k in json_fields}
        return cls(**(values | kwargs))


# cached importers
_zip_importers = {}  # type: Dict[str, MemoryZipImporter]  # see _get_zip_importer()
_zip_importers_lock = threading.RLock()


class Plugins(DaemonThread):

    pkgpath = os.path.dirname(plugins.__file__)
    # TODO: use XDG Base Directory Specification instead of hardcoding /etc
    keyfile_posix = '/etc/electrum/plugins_key'
    keyfile_windows = r'HKEY_LOCAL_MACHINE\SOFTWARE\Electrum\PluginsKey'

    @profiler
    def __init__(self, config: SimpleConfig, gui_name: str | None = None, cmd_only: bool = False):
        self.config = config
        self.cmd_only = cmd_only  # type: bool
        self.internal_plugin_metadata = {}  # type: Dict[str, PluginMetadata]
        self.external_plugin_metadata = {}  # type: Dict[str, PluginMetadata]
        if cmd_only:
            # only import the command modules of plugins
            Logger.__init__(self)
            self.find_plugins()
            self.load_plugins()
            return
        DaemonThread.__init__(self)
        self.device_manager = DeviceMgr(config)
        self.name = 'Plugins'  # set name of thread
        self._hw_wallets = {}
        self.plugins = {}  # type: Dict[str, BasePlugin]
        self.gui_name = gui_name
        self.find_plugins()
        self.load_plugins()
        self.add_jobs(self.device_manager.thread_jobs())
        self.start()

    @property
    def descriptions(self) -> Dict[str, PluginMetadata]:
        return self.internal_plugin_metadata | self.external_plugin_metadata

    def find_directory_plugins(self, pkg_path: str, external: bool):
        """Finds plugins in directory form from the given pkg_path and populates the metadata dicts"""
        iter_modules = list(pkgutil.iter_modules([pkg_path]))
        for loader, name, ispkg in iter_modules:
            # FIXME pyinstaller binaries are packaging each built-in plugin twice:
            #       once as data and once as code. To honor the "no duplicates" rule below,
            #       we exclude the ones packaged as *code*, here:
            if loader.__class__.__qualname__ == "PyiFrozenImporter":
                continue
            module_path = os.path.join(pkg_path, name)
            if self.cmd_only and not self.config.get(f'plugins.{name}.enabled') is True:
                continue
            try:
                with open(os.path.join(module_path, 'manifest.json'), 'r') as f:
                    d = json.load(f)
            except FileNotFoundError:
                self.logger.info(f"could not find manifest.json of plugin {name}, skipping...")
                continue
            if 'fullname' not in d:
                continue
            d = PluginMetadata.from_json(d, name=name, path=module_path)
            if not self.cmd_only:
                gui_good = self.gui_name in d.available_for
                if not gui_good:
                    continue
                details = d.registers_wallet_type
                if details:
                    self.register_wallet_type(name, gui_good, details)
                details = d.registers_keystore
                if details:
                    self.register_keystore(name, details)
            if name in self.internal_plugin_metadata or name in self.external_plugin_metadata:
                _logger.info(f"Found the following plugin modules: {iter_modules=}")
                _logger.info(f"duplicate plugins? for {name=}")
                continue
            if not external:
                self.internal_plugin_metadata[name] = d
            else:
                self.external_plugin_metadata[name] = d

    @staticmethod
    def exec_module_from_spec(spec, path: str):
        if prev_fail := _exec_module_failure.get(path):
            raise Exception(f"exec_module already failed once before, with: {prev_fail!r}")
        try:
            module = importlib.util.module_from_spec(spec)
            # sys.modules needs to be modified for relative imports to work
            # see https://stackoverflow.com/a/50395128
            sys.modules[path] = module
            spec.loader.exec_module(module)
        except Exception as e:
            # We can't undo all side-effects, but we at least rm the module from sys.modules,
            # so the import system knows it failed. If called again for the same plugin, we do not
            # retry due to potential interactions with not-undone side-effects (e.g. plugin
            # might have defined commands).
            _exec_module_failure[path] = e
            if path in sys.modules:
                sys.modules.pop(path, None)
            raise Exception(f"Error pre-loading {path}: {repr(e)}") from e
        return module

    def find_plugins(self):
        internal_plugins_path = (self.pkgpath, False)
        external_plugins_path = (self.get_external_plugin_dir(), True)
        for pkg_path, external in (internal_plugins_path, external_plugins_path):
            if pkg_path and os.path.exists(pkg_path):
                if not external:
                    self.find_directory_plugins(pkg_path=pkg_path, external=external)
                else:
                    self.find_zip_plugins(pkg_path=pkg_path, external=external)

    def load_plugins(self):
        for name, d in self.descriptions.items():
            if not d.requires_wallet_type and self.config.get(f'plugins.{name}.enabled'):
                try:
                    if self.cmd_only:  # only load init method to register commands
                        self.maybe_load_plugin_init_method(name)
                    else:
                        self.load_plugin_by_name(name)
                except BaseException as e:
                    self.logger.exception(f"cannot initialize plugin {name}: {e}")

    def _has_root_permissions(self, path):
        return os.stat(path).st_uid == 0 and not os.access(path, os.W_OK)

    def get_keyfile_path(self, key_hex: Optional[str]) -> Tuple[str, str]:
        if platform.is_windows():
            keyfile_path = self.keyfile_windows
            keyfile_help = _('This file can be edited with Regedit')
        elif platform.is_android():
            raise Exception('platform not supported')
        else:
            # treat unknown platforms and macOS as linux-like
            keyfile_path = self.keyfile_posix
            keyfile_help = "" if not key_hex else "".join([
                                         _('The file must have root permissions'),
                                         ".\n\n",
                                         _("To set it you can also use the Auto-Setup or run "
                                           "the following terminal command"),
                                         ":\n\n",
                                         f"sudo sh -c \"{self._posix_plugin_key_creation_command(key_hex)}\"",
            ])
        return keyfile_path, keyfile_help

    def try_auto_key_setup(self, pubkey_hex: str) -> bool:
        """Can be called from the GUI to store the plugin pubkey as root/admin user"""
        try:
            if platform.is_windows():
                self._write_key_to_regedit_windows(pubkey_hex)
            elif platform.is_android():
                raise Exception('platform not supported')
            elif platform.is_mac():
                self._write_key_to_root_file_macos(pubkey_hex)
            else:
                self._write_key_to_root_file_linux(pubkey_hex)
        except Exception:
            self.logger.exception(f"auto-key setup for {pubkey_hex} failed")
            return False
        return True

    def try_auto_key_reset(self) -> bool:
        try:
            if platform.is_windows():
                self._delete_plugin_key_from_windows_registry()
            elif platform.is_android():
                raise Exception('platform not supported')
            elif platform.is_mac():
                self._delete_macos_plugin_keyfile()
            else:
                self._delete_linux_plugin_keyfile()
        except Exception:
            self.logger.exception(f'auto-reset of plugin key failed')
            return False
        return True

    def _posix_plugin_key_creation_command(self, pubkey_hex: str) -> str:
        """creates the dir (dir_path), writes the key in file, and sets permissions to 644"""
        dir_path: str = os.path.dirname(self.keyfile_posix)
        sh_command = (
                     f"mkdir -p {dir_path} "  # create the /etc/electrum dir
                     f"&& printf '%s' '{pubkey_hex}' > {self.keyfile_posix} "  # write the key to the file
                     f"&& chmod 644 {self.keyfile_posix} "  # set read permissions for the file
                     f"&& chmod 755 {dir_path}"  # set read permissions for the dir
        )
        return sh_command

    @staticmethod
    def _get_macos_osascript_command(commands: List[str]) -> List[str]:
        """
        Inspired by
        https://github.com/barneygale/elevate/blob/01263b690288f022bf6fa702711ac96816bc0e74/elevate/posix.py
        Wraps the given commands in a macOS osascript command to prompt for root permissions.
        """
        from shlex import quote

        def quote_shell(args):
            return " ".join(quote(arg) for arg in args)

        def quote_applescript(string):
            charmap = {
                "\n": "\\n",
                "\r": "\\r",
                "\t": "\\t",
                "\"": "\\\"",
                "\\": "\\\\",
            }
            return '"%s"' % "".join(charmap.get(char, char) for char in string)

        commands = [
            "osascript",
            "-e",
            "do shell script %s "
            "with administrator privileges "
            "without altering line endings"
            % quote_applescript(quote_shell(commands))
        ]
        return commands

    @staticmethod
    def _run_win_regedit_as_admin(reg_exe_command: str) -> None:
        """
        Runs reg.exe reg_exe_command and requests admin privileges through UAC prompt.
        """
        # has to use ShellExecuteEx as ShellExecuteW (the simpler api) doesn't allow to wait
        # for the result of the process (returns no process handle)
        from ctypes import byref, sizeof, windll, Structure, c_ulong
        from ctypes.wintypes import HANDLE, DWORD, HWND, HINSTANCE, HKEY, LPCWSTR

        # https://learn.microsoft.com/en-us/windows/win32/api/shellapi/ns-shellapi-shellexecuteinfoa
        class SHELLEXECUTEINFO(Structure):
            _fields_ = [
                ('cbSize', DWORD),
                ('fMask', c_ulong),
                ('hwnd', HWND),
                ('lpVerb', LPCWSTR),
                ('lpFile', LPCWSTR),
                ('lpParameters', LPCWSTR),
                ('lpDirectory', LPCWSTR),
                ('nShow', c_ulong),
                ('hInstApp', HINSTANCE),
                ('lpIDList', c_ulong),
                ('lpClass', LPCWSTR),
                ('hkeyClass', HKEY),
                ('dwHotKey', DWORD),
                ('hIcon', HANDLE),
                ('hProcess', HANDLE)
            ]

        info = SHELLEXECUTEINFO()
        info.cbSize = sizeof(SHELLEXECUTEINFO)
        info.fMask = 0x00000040 # SEE_MASK_NOCLOSEPROCESS (so we can check the result of the process)
        info.hwnd = None
        info.lpVerb = 'runas'  # run as administrator
        info.lpFile = 'reg.exe'  # the executable to run
        info.lpParameters = reg_exe_command  # the registry edit command
        info.lpDirectory = None
        info.nShow = 1

        # Execute and wait
        if not windll.shell32.ShellExecuteExW(byref(info)):
            error = windll.kernel32.GetLastError()
            raise Exception(f'Error executing registry command: {error}')

        # block until the process is done or 5 sec timeout
        windll.kernel32.WaitForSingleObject(info.hProcess, 0x1338)

        # Close handle
        windll.kernel32.CloseHandle(info.hProcess)

    @staticmethod
    def _execute_commands_in_subprocess(commands: List[str]) -> None:
        """
        Executes the given commands in a subprocess and asserts that it was successful.
        """
        import subprocess
        with subprocess.Popen(
            commands,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as process:
            stdout, stderr = process.communicate()
            if process.returncode != 0:
                raise Exception(f'error executing command ({process.returncode}): {stderr}')

    def _write_key_to_root_file_linux(self, key_hex: str) -> None:
        """
        Spawns a pkexec subprocess to write the key to a file with root permissions.
        This will open an OS dialog asking for the root password. Can only succeed if
        the system has polkit installed.
        """
        assert os.path.exists("/etc"), "System does not have /etc directory"

        sh_command: str = self._posix_plugin_key_creation_command(key_hex)
        commands = ['pkexec', 'sh', '-c', sh_command]
        self._execute_commands_in_subprocess(commands)

        # check if the key was written correctly
        with open(self.keyfile_posix, 'r') as f:
            assert f.read() == key_hex, f'file content mismatch: {f.read()} != {key_hex}'
        self.logger.debug(f'file saved successfully to {self.keyfile_posix}')

    def _delete_linux_plugin_keyfile(self) -> None:
        """
        Deletes the root owned key file at self.keyfile_posix.
        """
        if not os.path.exists(self.keyfile_posix):
            self.logger.debug(f'file {self.keyfile_posix} does not exist')
            return
        if not self._has_root_permissions(self.keyfile_posix):
            os.unlink(self.keyfile_posix)
            return

        # use pkexec to delete the file as root user
        commands = ['pkexec', 'rm', self.keyfile_posix]
        self._execute_commands_in_subprocess(commands)
        assert not os.path.exists(self.keyfile_posix), f'file {self.keyfile_posix} still exists'

    def _write_key_to_root_file_macos(self, key_hex: str) -> None:
        assert os.path.exists("/etc"), "System does not have /etc directory"

        sh_command: str = self._posix_plugin_key_creation_command(key_hex)
        macos_commands = self._get_macos_osascript_command(["sh", "-c", sh_command])

        self._execute_commands_in_subprocess(macos_commands)
        with open(self.keyfile_posix, 'r') as f:
            assert f.read() == key_hex, f'file content mismatch: {f.read()} != {key_hex}'
        self.logger.debug(f'file saved successfully to {self.keyfile_posix}')

    def _delete_macos_plugin_keyfile(self) -> None:
        if not os.path.exists(self.keyfile_posix):
            self.logger.debug(f'file {self.keyfile_posix} does not exist')
            return
        if not self._has_root_permissions(self.keyfile_posix):
            os.unlink(self.keyfile_posix)
            return
        # use osascript to delete the file as root user
        macos_commands = self._get_macos_osascript_command(["rm", self.keyfile_posix])
        self._execute_commands_in_subprocess(macos_commands)
        assert not os.path.exists(self.keyfile_posix), f'file {self.keyfile_posix} still exists'

    def _write_key_to_regedit_windows(self, key_hex: str) -> None:
        """
        Writes the key to the Windows registry with windows UAC prompt.
        """
        from winreg import ConnectRegistry, OpenKey, QueryValue, HKEY_LOCAL_MACHINE

        value_type = 'REG_SZ'
        command = f'add "{self.keyfile_windows}" /ve /t {value_type} /d "{key_hex}" /f'

        self._run_win_regedit_as_admin(command)

        # check if the key was written correctly
        with ConnectRegistry(None, HKEY_LOCAL_MACHINE) as hkey:
            with OpenKey(hkey, r'SOFTWARE\Electrum') as key:
                assert key_hex == QueryValue(key, 'PluginsKey'), "incorrect registry key value"
        self.logger.debug(f'key saved successfully to {self.keyfile_windows}')

    def _delete_plugin_key_from_windows_registry(self) -> None:
        """
        Deletes the PluginsKey dir in the Windows registry.
        """
        from winreg import ConnectRegistry, OpenKey, HKEY_LOCAL_MACHINE

        command = f'delete "{self.keyfile_windows}" /f'
        self._run_win_regedit_as_admin(command)

        try:
            # do a sanity check to see if the key has been deleted
            with ConnectRegistry(None, HKEY_LOCAL_MACHINE) as hkey:
                with OpenKey(hkey, r'SOFTWARE\Electrum\PluginsKey'):
                    raise Exception(f'Key {self.keyfile_windows} still exists, deletion failed')
        except FileNotFoundError:
            pass

    def create_new_key(self, password:str) -> str:
        salt = crandom.get_rand_bytes(32)
        privkey = self.derive_privkey(password, salt)
        pubkey = privkey.get_public_key_bytes()
        key = bytes([PLUGIN_PASSWORD_VERSION]) + salt + pubkey
        return key.hex()

    def get_pubkey_bytes(self) -> Tuple[Optional[bytes], Optional[bytes]]:
        """
        returns pubkey, salt
        returns None, None if the pubkey has not been set
        """
        if platform.is_windows():
            import winreg
            with winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE) as hkey:
                try:
                    with winreg.OpenKey(hkey, r"SOFTWARE\\Electrum") as key:
                        key_hex = winreg.QueryValue(key, "PluginsKey")
                except Exception as e:
                    self.logger.info(f'winreg error: {e}')
                    return None, None
        elif platform.is_android():
            return None, None
        else:
            # treat unknown platforms as linux-like
            if not os.path.exists(self.keyfile_posix):
                return None, None
            if not self._has_root_permissions(self.keyfile_posix):
                return None, None
            with open(self.keyfile_posix) as f:
                key_hex = f.read()
        try:
            key = bytes.fromhex(key_hex)
            version = key[0]
        except Exception:
            self.logger.exception(f'{key_hex=} invalid')
            return None, None
        if version != PLUGIN_PASSWORD_VERSION:
            self.logger.info(f'unknown plugin password version: {version}')
            return None, None
        # all good
        salt = key[1:1+32]
        pubkey = key[1+32:]
        return pubkey, salt

    def get_external_plugin_dir(self) -> str:
        pkg_path = os.path.join(self.config.electrum_path(), 'plugins')
        make_dir(pkg_path)
        return pkg_path

    def _read_check_bytes(self, path: str, *, expected_hash: Optional[bytes] = None) -> bytes:
        # Read the file and compare the hash to expectation
        MAX_SIZE = 10_000_000
        with open(path, 'rb') as f:
            blob = f.read(MAX_SIZE + 1)
        if len(blob) > MAX_SIZE:
            raise Exception(f'Plugin file too large {path}')
        if expected_hash is not None and sha256(blob) != expected_hash:
            raise IncorrectPluginHash(f'Plugin file {path} has been modified (sha256 mismatch)')
        return blob

    def read_manifest(self, path) -> PluginMetadata:
        """ return plugin manifest """
        blob = self._read_check_bytes(path, expected_hash=None)
        with zipfile_lib.ZipFile(io.BytesIO(blob)) as file:
            for filename in file.namelist():
                if filename.endswith('manifest.json'):
                    break
            else:
                raise Exception('could not find manifest.json in zip archive')
            with file.open(filename, 'r') as f:
                return PluginMetadata.from_json(
                    json.load(f),
                    path=path,  # external, path of the zipfile
                    dirname=os.path.dirname(filename),  # internal
                    zip_hash_sha256=sha256(blob).hex(),
                )

    def zip_plugin_path(self, name) -> str:
        path = self.get_metadata(name).path
        filename = os.path.basename(path)
        if name in self.internal_plugin_metadata:
            pkg_path = self.pkgpath
        else:
            pkg_path = self.get_external_plugin_dir()
        return os.path.join(pkg_path, filename)

    def find_zip_plugins(self, pkg_path: str, external: bool):
        """Finds plugins in zip form in the given pkg_path and populates the metadata dicts"""
        if pkg_path is None:
            return
        for filename in os.listdir(pkg_path):
            path = os.path.join(pkg_path, filename)
            if not filename.endswith('.zip'):
                continue
            try:
                d = self.read_manifest(path)
                name = d.name
            except Exception:
                self.logger.info(f"could not load manifest.json from zip plugin {filename}", exc_info=True)
                continue
            if name in self.internal_plugin_metadata or name in self.external_plugin_metadata:
                self.logger.info(f"duplicate plugins for {name=}")
                continue
            if self.cmd_only and not self.config.get(f'plugins.{name}.enabled'):
                continue
            if not d.is_electrum_version_compatible():
                self.logger.info(f"version mismatch for zip plugin {filename}")
                continue

            if not self.cmd_only:
                gui_good = self.gui_name in d.available_for
                if not gui_good:
                    continue
                details = d.registers_keystore
                if details:
                    self.register_keystore(name, details)
            if external:
                self.external_plugin_metadata[name] = d
            else:
                self.internal_plugin_metadata[name] = d

    def get(self, name):
        return self.plugins.get(name)

    def count(self):
        return len(self.plugins)

    def load_plugin(self, name) -> 'BasePlugin':
        """Imports the code of the given plugin.
        note: can be called from any thread.
        """
        if self.get_metadata(name):
            return self.load_plugin_by_name(name)
        else:
            raise Exception(f"could not find plugin {name!r}")

    def base_module_name(self, name: str) -> str:
        return ('electrum_external_plugins.' if self.is_external(name) else 'electrum.plugins.') + name

    def maybe_load_plugin_init_method(self, name: str) -> None:
        """Loads the __init__.py module of the plugin if it is not already loaded."""
        if not self.is_authorized(name):
            return
        base_name = self.base_module_name(name)
        if base_name not in sys.modules:
            metadata = self.get_metadata(name)
            is_zip = metadata.is_zip
            # if the plugin was not enabled on startup the init module hasn't been loaded yet
            if not is_zip:
                if self.is_external(name):
                    # this branch is deprecated: external plugins are always zip files
                    path = os.path.join(metadata.path, '__init__.py')
                    init_spec = importlib.util.spec_from_file_location(base_name, path)
                else:
                    init_spec = importlib.util.find_spec(base_name)
            else:
                # This registers the importer on sys.meta_path
                importer = self._get_zip_importer(name)
                if importer is None:
                    raise Exception(f"plugin {name!r} is not authorized")
                init_spec = importer.find_spec(base_name)
                if init_spec is None:
                    raise Exception(f"no __init__.py for plugin {name!r} in {metadata.path}")

            self.exec_module_from_spec(init_spec, base_name)

    def load_plugin_by_name(self, name: str) -> Optional['BasePlugin']:
        if not self.is_authorized(name):
            return None
        if name in self.plugins:
            return self.plugins[name]
        # if the plugin was not enabled on startup the init module hasn't been loaded yet
        self.maybe_load_plugin_init_method(name)
        full_name = f'{self.base_module_name(name)}.{self.gui_name}'
        spec = importlib.util.find_spec(full_name)
        if spec is None:
            raise RuntimeError(f"{self.gui_name} implementation for {name} plugin not found")
        try:
            module = self.exec_module_from_spec(spec, full_name)
            plugin = module.Plugin(self, self.config, name)
        except Exception as e:
            raise Exception(f"Error loading {name} plugin: {repr(e)}") from e
        self.add_jobs(plugin.thread_jobs())
        self.plugins[name] = plugin
        self.logger.info(f"loaded plugin {name!r}. (from thread: {threading.current_thread().name!r})")
        return plugin

    def close_plugin(self, plugin):
        self.remove_jobs(plugin.thread_jobs())

    @staticmethod
    def derive_privkey(pw: str, salt: bytes) -> ECPrivkey:
        from hashlib import pbkdf2_hmac
        secret = pbkdf2_hmac('sha256', pw.encode('utf-8'), salt, iterations=10**5)
        return ECPrivkey(secret)

    def add_external_plugin_metadata(self, manifest: PluginMetadata) -> None:
        """Registers the metadata of a newly installed external plugin."""
        name = manifest.name
        assert name not in self.external_plugin_metadata
        self.external_plugin_metadata[name] = manifest

    def remove_external_plugin_metadata(self, name: str) -> None:
        """Unregisters an external plugin that did not end up being installed."""
        self.external_plugin_metadata.pop(name, None)

    def uninstall(self, name: str):
        self.disable(name)
        if self.config.get(f'plugins.{name}'):
            self.config.set_key(f'plugins.{name}', None)
        if name in self.external_plugin_metadata:
            zipfile = self.zip_plugin_path(name)
            os.unlink(zipfile)
            self.external_plugin_metadata.pop(name)

    def is_internal(self, name) -> bool:
        return name in self.internal_plugin_metadata

    def is_external(self, name) -> bool:
        return name in self.external_plugin_metadata

    def is_auto_loaded(self, name) -> bool:
        metadata = self.get_metadata(name)
        return bool(metadata and (metadata.registers_keystore or metadata.registers_wallet_type))

    def is_installed(self, name) -> bool:
        """an external plugin may be installed but not authorized """
        return (name in self.internal_plugin_metadata or name in self.external_plugin_metadata)

    def _get_zip_importer(self, name: str, *, cache_only: bool = False) -> Optional[MemoryZipImporter]:
        """Returns an in-memory copy of a zip plugin's archive, or None if the
        plugin is not (or no longer) authorized.
        """
        metadata = self.get_metadata(name)
        if metadata is None or not metadata.is_zip:
            return None
        is_external = self.is_external(name)
        # internal plugins ship inside the application bundle, and are not signed separately
        if is_external and not self.is_authorized(name):
            return None
        with _zip_importers_lock:
            if (cached := _zip_importers.get(name)) is not None:
                return cached
            elif cache_only:
                return None
            blob = self._read_check_bytes(metadata.path, expected_hash=bytes.fromhex(metadata.zip_hash_sha256))
            archive_path = self.zip_plugin_path(name)
            importer = MemoryZipImporter(
                blob,
                root_name=self.base_module_name(name),
                prefix=metadata.dirname,
                archive_path=archive_path,
            )
            _zip_importers[name] = importer.install()
            return importer

    def is_authorized(self, name) -> bool:
        if name in self.internal_plugin_metadata:
            return True
        if name not in self.external_plugin_metadata:
            return False
        pubkey_bytes, salt = self.get_pubkey_bytes()
        if not pubkey_bytes:
            return False
        metadata = self.external_plugin_metadata[name]
        if not metadata.is_zip:
            return False
        if metadata.path != self.zip_plugin_path(name):
            # not installed yet, or was manually deleted
            return False
        hex_hash = metadata.zip_hash_sha256
        sig = self.config.get(f'plugins.{name}.authorized')
        if not sig:
            return False
        try:
            verified = ECPubkey(pubkey_bytes).ecdsa_verify(bytes.fromhex(sig), bytes.fromhex(hex_hash))
        except Exception:
            self.logger.info(f"malformed signature for plugin {name!r}", exc_info=True)
            verified = False
        return verified

    def _sign_plugin_hash(self, name: str, privkey: ECPrivkey) -> None:
        pubkey_bytes, salt = self.get_pubkey_bytes()
        assert pubkey_bytes == privkey.get_public_key_bytes()
        plugin_hash = bytes.fromhex(self.get_metadata(name).zip_hash_sha256)
        sig = privkey.ecdsa_sign(plugin_hash)
        self.config.set_key(f'plugins.{name}.authorized', sig.hex())

    def authorize_plugin(self, name: str, privkey: ECPrivkey):
        metadata = self.get_metadata(name)
        if metadata.path != self.zip_plugin_path(name):
            # new plugin, not yet in the plugins directory
            path = self.copy_external_plugin_file(metadata)
            self.external_plugin_metadata[name] = dataclasses.replace(metadata, path=path)
        self._sign_plugin_hash(name, privkey)
        self.config.set_key(f'plugins.{name}.enabled', True)

    def copy_external_plugin_file(self, manifest: PluginMetadata, *, replace: Optional[str] = None) -> str:
        """Copies the zip described by `manifest` (as returned by read_manifest) into
        the external plugins directory, keeping its name, and returns its new path.
        If `replace` is given, that file is removed first.
        """
        # the bytes we write are the bytes described by the manifest
        blob = self._read_check_bytes(manifest.path, expected_hash=bytes.fromhex(manifest.zip_hash_sha256))
        path = os.path.join(self.get_external_plugin_dir(), os.path.basename(manifest.path))
        if path != replace and os.path.exists(path):
            raise FileExistsError(f"Plugin file {path} already exists")
        if replace:
            # Remove old file first
            os.unlink(replace)
        with open(path, 'wb') as f:
            f.write(blob)
        return path

    def upgrade_external_plugin(self, manifest: PluginMetadata, privkey: ECPrivkey) -> None:
        """Replaces the zip of an installed external plugin with the one described
        by `manifest` (as returned by read_manifest), and signs it. The new file
        keeps its own name, which often contains the version, and the old file
        is removed.

        This does not go through uninstall(): the 'plugins.<name>' config subtree is
        kept, and so is the plugin's wallet data (see WalletDB.prune_uninstalled_plugin_data).
        The client must be restarted: we cannot undo the side effects of the old
        code, which is imported on startup if the plugin is enabled. Until then,
        the old code keeps running from memory.
        """
        name = manifest.name
        assert self.is_external(name) and self.is_plugin_zip(name), name
        if not manifest.is_electrum_version_compatible():
            raise Exception(f"plugin {name!r} is not compatible with Electrum {ELECTRUM_VERSION}")
        # If we stop before signing, the plugin is missing or unauthorized, but its config is kept.
        path = self.copy_external_plugin_file(manifest, replace=self.zip_plugin_path(name))
        self.external_plugin_metadata[name] = dataclasses.replace(manifest, path=path)
        self._sign_plugin_hash(name, privkey)

    def enable(self, name: str) -> 'BasePlugin':
        self.config.enable_plugin(name)
        p = self.get(name)
        if p:
            return p
        return self.load_plugin(name)

    def disable(self, name: str) -> None:
        self.config.disable_plugin(name)
        p = self.get(name)
        if not p:
            return
        self.plugins.pop(name)
        p.close()
        self.logger.info(f"closed {name}")

    @classmethod
    def is_plugin_enabler_config_key(cls, key: str) -> bool:
        return key.startswith('plugins.')

    def is_available(self, name: str) -> bool:
        d = self.descriptions.get(name)
        if not d:
            return False
        deps = d.requires
        for dep, s in deps:
            try:
                __import__(dep)
            except ImportError as e:
                self.logger.warning(f'Plugin {name} unavailable: {repr(e)}')
                return False
        return True

    def get_hardware_support(self):
        out = []
        for name, details in self._hw_wallets.items():
            if not self.is_authorized(name):
                # we allow non-authorized plugins to populate self._hw_wallets
                # so that a plugin can be loaded and authorized without having
                # to start a new session
                continue
            try:
                p = self.get_plugin(name)
                if p.is_available():
                    out.append(HardwarePluginToScan(
                        name=name,
                        description=details[2],
                        plugin=p,
                        exception=None))
            except Exception as e:
                self.logger.exception(f"cannot load plugin for: {name}")
                out.append(HardwarePluginToScan(
                    name=name,
                    description=details[2],
                    plugin=None,
                    exception=e))
        return out

    def register_wallet_type(self, name, gui_good, wallet_type):
        from .wallet import register_wallet_type, register_constructor
        self.logger.info(f"registering wallet type {(wallet_type, name)}")

        def loader():
            plugin = self.get_plugin(name)
            register_constructor(wallet_type, plugin.wallet_class)
        register_wallet_type(wallet_type)
        plugin_loaders[wallet_type] = loader

    def register_keystore(self, name, details):
        from .hw_wallet.keystore import register_keystore

        def dynamic_constructor(d):
            return self.get_plugin(name).keystore_class(d)
        if details[0] == 'hardware':
            self._hw_wallets[name] = details
            self.logger.info(f"registering hardware {name}: {details}")
            register_keystore(details[1], dynamic_constructor)

    def get_plugin(self, name: str) -> 'BasePlugin':
        assert self.is_authorized(name), f"plugin {name!r} not authorized"
        if name not in self.plugins:
            self.load_plugin(name)
        return self.plugins[name]

    def is_plugin_zip(self, name: str) -> bool:
        """Returns True if the plugin is a zip file"""
        if (metadata := self.get_metadata(name)) is None:
            return False
        return metadata.is_zip

    def get_metadata(self, name: str) -> Optional[PluginMetadata]:
        """Returns the metadata of the plugin"""
        return self.internal_plugin_metadata.get(name) or self.external_plugin_metadata.get(name)

    def run(self):
        while self.is_running():
            self.wake_up_event.wait(0.1)  # time.sleep(0.1) OR event
            self.run_jobs()
        self.on_stop()

    def read_file(self, name: str, filename: str) -> bytes:
        if self.is_plugin_zip(name):
            if importer := self._get_zip_importer(name, cache_only=True):
                return importer.read(filename)
            # Plugins not in authorized list
            # We allow reading files without importing code (eg to display icon)
            return self.read_zip_file(self.get_metadata(name), filename)
        elif name in self.internal_plugin_metadata:
            path = os.path.join(os.path.dirname(__file__), 'plugins', name, filename)
            with open(path, 'rb') as myfile:
                return myfile.read()
        else:
            raise Exception(f"plugin not found: {name!r}")

    def read_zip_file(self, manifest: PluginMetadata, filename: str) -> bytes:
        """Reads a file from the zip described by `manifest`, without importing its code."""
        dirname = manifest.dirname
        blob = self._read_check_bytes(manifest.path, expected_hash=bytes.fromhex(manifest.zip_hash_sha256))
        member = "/".join([dirname, filename]) if dirname else filename
        with zipfile_lib.ZipFile(io.BytesIO(blob)) as myzip:
            with myzip.open(member) as myfile:
                return myfile.read()


def hook(func):
    hook_names.add(func.__name__)
    return func


def run_hook(name, *args):
    results = []
    f_list = hooks.get(name, [])
    for p, f in f_list:
        if p.is_enabled():
            try:
                r = f(*args)
            except Exception:
                _logger.exception(f"Plugin error. plugin: {p}, hook: {name}")
                r = False
            if r:
                results.append(r)

    if results:
        assert len(results) == 1, results
        return results[0]


class BasePlugin(Logger):

    def __init__(self, parent, config: 'SimpleConfig', name):
        self.parent = parent  # type: Plugins  # The plugins object
        self.name = name
        self.config = config
        Logger.__init__(self)
        # add self to hooks
        for k in dir(self):
            if k in hook_names:
                l = hooks.get(k, [])
                l.append((self, getattr(self, k)))
                hooks[k] = l

    def __str__(self):
        return self.name

    def close(self):
        # remove self from hooks
        for attr_name in dir(self):
            if attr_name in hook_names:
                # found attribute in self that is also the name of a hook
                l = hooks.get(attr_name, [])
                try:
                    l.remove((self, getattr(self, attr_name)))
                except ValueError:
                    # maybe attr name just collided with hook name and was not hook
                    continue
                hooks[attr_name] = l
        self.parent.close_plugin(self)
        self.on_close()

    def on_close(self):
        pass

    def requires_settings(self) -> bool:
        return False

    def thread_jobs(self):
        return []

    def is_enabled(self):
        if not self.is_available():
            return False
        if not self.parent.is_authorized(self.name):
            return False
        return self.config.is_plugin_enabled(self.name)

    def is_available(self):
        return True

    def can_user_disable(self):
        return True

    def settings_widget(self, window):
        raise NotImplementedError()

    def settings_dialog(self, window):
        raise NotImplementedError()

    def read_file(self, filename: str) -> bytes:
        return self.parent.read_file(self.name, filename)

    def get_storage(self, wallet: 'Abstract_Wallet') -> dict:
        """Returns a dict which is persisted in the per-wallet database."""
        plugin_storage = wallet.db.get_plugin_storage()
        return plugin_storage.setdefault(self.name, {})


class DeviceUnpairableError(UserFacingException): pass
class HardwarePluginLibraryUnavailable(Exception): pass
class CannotAutoSelectDevice(Exception): pass


class DeviceTransport(Enum):
    # the device's link, and what the device exposes on it:
    USB_HID = 'usb_hid'        # HID interface (hidapi)
    USB_VENDOR = 'usb_vendor'  # vendor-specific interface (libusb), called WebUSB by trezorlib and keepkeylib
    USB_SERIAL = 'usb_serial'  # serial port, CDC-ACM or a USB-UART chip (pyserial)
    BLE = 'ble'                # Bluetooth LE, a vendor GATT service with a write and a notify characteristic
    BRIDGE = 'bridge'          # Trezor Bridge (trezord), which holds the USB device
    NET = 'net'                # IP network: emulator (trezor, UDP), simulator (jade, TCP)
    SOCKET = 'socket'          # simulator (coldcard)
    # NFC = 'nfc'              # NFC, ISO-DEP (ISO 14443-4) APDUs to a smartcard (Android)
    # PCSC = 'pcsc'            # PC/SC, which holds the smartcard reader; the card on contact or NFC

    def ui_string(self) -> str:
        """How the device is connected, in the user's terms (translated), e.g. in the device selection."""
        return {
            # the user plugs in a cable, whatever interface the device exposes on it
            DeviceTransport.USB_HID: _('USB'),
            DeviceTransport.USB_VENDOR: _('USB'),
            DeviceTransport.USB_SERIAL: _('USB'),
            DeviceTransport.BLE: _('Bluetooth'),
            DeviceTransport.BRIDGE: _('Trezor Bridge'),
            DeviceTransport.NET: _('Network'),
            DeviceTransport.SOCKET: _('Local socket'),
        }[self]


class HardwareClientFeature(Flag):
    """What a hardware wallet client can do, see HardwareClientBase.feature_flags. Flags that depend on a setting of
    the device follow it, as far as the client knows it: e.g. with passphrases disabled, no passphrase flags."""
    # The client can serve several roots (passphrases) at the same time, e.g. with a session per passphrase.
    # If not, pairing it with one root unpairs the keystores of the others.
    CONCURRENT_ROOTS = auto()
    # Connecting to the device needs no user interaction on it (e.g. no unlock or pairing confirmation).
    # Such a client, if it doesn't connect when it is created, is connected by select_device to tell the
    # devices apart by their soft device id.
    CONNECTS_WITHOUT_INTERACTION = auto()
    # An operation on the device, e.g. one that waits for the user to confirm it on the device, can be
    # cancelled from the host. If not, it can only be cancelled on the device, and the GUI says so when it is
    # told (HardwareHandlerBase.show_message's can_cancel).
    HOST_CAN_CANCEL_DEVICE_OP = auto()
    # The passphrase can be entered on the device itself.
    PASSPHRASE_ON_DEVICE = auto()
    # The passphrase can be entered on the host, which sends it to the device: not if a setting of the device
    # requires entering it there, e.g. Trezor's "passphrase always on device".
    PASSPHRASE_ON_HOST = auto()


class Device(NamedTuple):
    path: Union[str, bytes]
    interface_number: int
    id_: str
    product_key: Any   # when using hid, often Tuple[int, int]
    usage_page: int
    product_name: Optional[str] = None  # USB product name, used for matching hww subtypes (e.g. bitbox02)
    serial_number: Optional[str] = None  # USB serial number, if the enumeration provides it
    transport: Optional[DeviceTransport] = None


class DeviceInfo(NamedTuple):
    device: Device
    label: Optional[str] = None  # name given to device by user
    initialized: Optional[bool] = None
    exception: Optional[Exception] = None
    plugin_name: Optional[str] = None  # manufacturer, e.g. "trezor"
    soft_device_id: Optional[str] = None  # if available, used to distinguish same-type hw devices
    model_name: Optional[str] = None  # e.g. "Ledger Nano S"
    root_fingerprint: Optional[str] = None  # of the seed and passphrase the device serves, as far as its client knows

    def label_for_device_select(self) -> str:
        transport = self.device.transport.ui_string() if self.device.transport else 'unknown'
        if self.initialized is None:  # unknown until it is connected, e.g. for a KeepKey
            maybe_init = ''
        else:
            maybe_init = (_("initialized") if self.initialized else _("wiped")) + ', '
        return (
            "{label} ({maybe_model}{maybe_init}{transport})"
            .format(
                label=self.label or _("An unnamed {}").format(self.plugin_name),
                maybe_init=maybe_init,
                transport=transport,
                maybe_model=f"{self.model_name}, " if self.model_name else ""
            )
        )


class HardwarePluginToScan(NamedTuple):
    name: str
    description: str
    plugin: Optional['HW_PluginBase']
    exception: Optional[Exception]


PLACEHOLDER_HW_CLIENT_LABELS = {None, "", " "}


# hidapi is not thread-safe
# see https://github.com/signal11/hidapi/issues/205#issuecomment-527654560
#     https://github.com/libusb/hidapi/issues/45
#     https://github.com/signal11/hidapi/issues/45#issuecomment-4434598
#     https://github.com/signal11/hidapi/pull/414#issuecomment-445164238
# It is not entirely clear to me, exactly what is safe and what isn't, when
# using multiple threads...
# Hence, we use a single thread for all device communications, including
# enumeration. Everything that uses hidapi, libusb, etc, MUST run on
# the following thread:
_hwd_comms_executor = concurrent.futures.ThreadPoolExecutor(
    max_workers=1,
    thread_name_prefix='hwd_comms_thread'
)

# hidapi needs to be imported from the main thread. Otherwise, at least on macOS,
# segfaults will follow. (see https://github.com/trezor/cython-hidapi/pull/150#issuecomment-1542391087)
# To keep it simple, let's just import it now, as we are likely in the main thread here.
if threading.current_thread() is not threading.main_thread():
    _logger.warning("expected to be in main thread... hidapi will not be safe to use now!")
try:
    import hid
except ImportError:
    pass


T = TypeVar('T')


def run_in_hwd_thread(func: Callable[[], T]) -> T:
    if threading.current_thread().name.startswith("hwd_comms_thread"):
        return func()
    else:
        fut = _hwd_comms_executor.submit(func)
        return fut.result()
        #except (concurrent.futures.CancelledError, concurrent.futures.TimeoutError) as e:


def runs_in_hwd_thread(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        return run_in_hwd_thread(partial(func, *args, **kwargs))
    return wrapper


def assert_runs_in_hwd_thread():
    if not threading.current_thread().name.startswith("hwd_comms_thread"):
        raise Exception("must only be called from HWD communication thread")


class DeviceMgr(ThreadJob):
    """Manages hardware clients.  A client communicates over a hardware
    channel with the device.

    In addition to tracking device HID IDs, the device manager tracks
    hardware wallets and manages wallet pairing.  A HID ID may be
    paired with a wallet when it is confirmed that the hardware device
    matches the wallet, i.e. they have the same master public key.  A
    HID ID can be unpaired if e.g. it is wiped.

    Because of hotplugging, a wallet must request its client
    dynamically each time it is required, rather than caching it
    itself.

    The device manager is shared across plugins, so just one place
    does hardware scans when needed.  By tracking HID IDs, if a device
    is plugged into a different port the wallet is automatically
    re-paired.

    A keystore is bound to the device it last paired with.  When the
    pairing changes, e.g. the device is unplugged, the keystores bound
    to the device are informed through their handler's update_status().
    When a device is paired, the other keystores with the same pairing
    code, e.g. of other open wallets, are paired along.  That can happen
    in any thread context, and we do it without holding the lock.

    Confusingly, the HID ID (serial number) reported by the HID system
    doesn't match the device ID reported by the device itself.  We use
    the HID IDs.

    This plugin is thread-safe.  The core enumeration lists hid devices
    (hidapi) and usb devices with a vendor-specific interface (libusb);
    plugins add other devices with register_enumerate_func()."""

    def __init__(self, config: SimpleConfig):
        ThreadJob.__init__(self)
        # A pairing_code->id_ map. Item only present if we have active pairing. Needs self.lock.
        self.pairing_code_to_id = {}  # type: Dict[str, str]
        # A client->id_ map. Needs self.lock.
        self._clients = {}  # type: Dict[HardwareClientBase, str]
        # A keystore->id_ map, of the device the keystore last paired with. Needs self.lock.
        self._keystore_to_id = weakref.WeakKeyDictionary()  # type: MutableMapping[Hardware_KeyStore, str]
        # The keystores that looked up a device, bound or not, until released: e.g. those of all open
        # wallets. They are paired along when a device is paired with their pairing code. Needs self.lock.
        self._keystores = weakref.WeakSet()  # type: MutableSet[Hardware_KeyStore]
        # What we recognise.  (vendor_id, product_id) -> Plugin
        self._recognised_usb_hid_hardware = {}  # type: Dict[Tuple[int, int], HW_PluginBase]
        self._recognised_vendor = {}  # type: Dict[int, HW_PluginBase]  # vendor_id -> Plugin
        # The same, for the usb devices with a vendor-specific interface
        self._recognised_usb_vendor_hardware = {}  # type: Dict[Tuple[int, int], HW_PluginBase]
        # The libusb context, opened by the first usb enumeration (False if libusb is unavailable),
        # and the libusb devices of the last usb enumeration by Device.id_, to open them with:
        # libusb cannot open a device by its path.
        self._usb_context = None  # type: Union[None, bool, usb1.USBContext]
        self._usb_devices = {}  # type: Dict[str, usb1.USBDevice]
        # Custom enumerate functions for devices we don't know about.
        self._enumerate_func = set()  # Needs self.lock.
        self._ongoing_timeout_checks = {}  # type: Dict[str, Future]

        self.lock = threading.RLock()

        self.config = config

    @property
    def clients(self) -> Dict['HardwareClientBase', str]:
        """A copy of the client->id_ map, taken under the lock"""
        with self.lock:
            return dict(self._clients)

    def thread_jobs(self):
        # Thread job to handle device timeouts
        return [self]

    def run(self):
        """Handle device timeouts.  Runs in the context of the Plugins
        thread."""
        cutoff = time.time() - self.config.get_session_timeout()
        for client, client_id in self.clients.items():
            if fut := self._ongoing_timeout_checks.get(client_id):
                if not fut.done():
                    continue
            # scheduling the timeout check prevents blocking the Plugins DaemonThread if the
            # _hwd_comms_executor Thread is blocked (e.g. due to it awaiting user input).
            fut = _hwd_comms_executor.submit(client.timeout, cutoff)
            self._ongoing_timeout_checks[client_id] = fut

    def register_devices(self, device_pairs, *, plugin: 'HW_PluginBase',
                         transport: DeviceTransport):
        """Registers (vendor_id, product_id) pairs with the core enumeration of transport:
        USB_HID (hidapi) or USB_VENDOR (libusb)."""
        if transport == DeviceTransport.USB_HID:
            recognised = self._recognised_usb_hid_hardware
        elif transport == DeviceTransport.USB_VENDOR:
            recognised = self._recognised_usb_vendor_hardware
        else:
            raise ValueError(f"no core enumeration for {transport}")
        for pair in device_pairs:
            recognised[pair] = plugin

    def register_vendor_ids(self, vendor_ids: Iterable[int], *, plugin: 'HW_PluginBase'):
        for vendor_id in vendor_ids:
            self._recognised_vendor[vendor_id] = plugin

    def register_enumerate_func(self, func):
        with self.lock:
            self._enumerate_func.add(func)

    @runs_in_hwd_thread
    def create_client(self, device: 'Device', plugin: 'HW_PluginBase', *,
                      keystore: 'Hardware_KeyStore' = None) -> Optional['HardwareClientBase']:
        """Returns the client of device, creating it if needed. A new client serves keystore, if given."""
        # Get from cache first
        client = self._client_by_id(device.id_)
        if client:
            return client
        client = plugin.create_client(device)
        if client:
            if keystore:
                client.set_keystore(keystore)
            self.logger.info(f"Registering {client}")
            with self.lock:
                self._clients[client] = device.id_
        return client

    def id_by_pairing_code(self, pairing_code):
        with self.lock:
            return self.pairing_code_to_id.get(pairing_code)

    def _drop_pairing_codes(self, id_: str, *, keep: str = None) -> None:
        """Drops the pairing codes of the device, except keep. A device has one per root it is paired with."""
        with self.lock:
            for pairing_code in [pc for pc, id2 in self.pairing_code_to_id.items() if id2 == id_ and pc != keep]:
                del self.pairing_code_to_id[pairing_code]

    def unpair_pairing_code(self, pairing_code):
        with self.lock:
            if pairing_code not in self.pairing_code_to_id:
                return
            _id = self.pairing_code_to_id.pop(pairing_code)
        self._close_client(_id)

    def release_keystore(self, keystore: 'Hardware_KeyStore', *, wait: bool = True) -> None:
        """The keystore no longer uses its device, e.g. because its wallet was closed.
        Unpairs the device, unless other keystores still use it. With wait=False the device is closed on
        the hwd thread without waiting for it, for callers that must not block on device I/O."""
        with self.lock:
            self._keystores.discard(keystore)
            id_ = self._keystore_to_id.pop(keystore, None)
            if id_ is None:
                id_ = self.pairing_code_to_id.get(keystore.pairing_code())
            still_used = id_ in self._keystore_to_id.values()
        if id_ is not None and not still_used:
            self._close_client(id_, wait=wait)

    def release_client(self, client: 'HardwareClientBase') -> None:
        """A user without a keystore, e.g. a wizard, is done with client: unpairs its device, unless a keystore
        uses it. The hwd thread closes it, without waiting for it, as it may still be busy with the device."""
        with self.lock:
            id_ = self._clients.get(client)
            if id_ is None or id_ in self._keystore_to_id.values():
                return  # forgotten already, or a keystore uses the device
            self._forget_client(id_)
        _hwd_comms_executor.submit(self._try_close_client, client)

    def unpair_id(self, id_):
        self._close_client(id_)

    def _close_client(self, id_, *, wait: bool = True):
        if client := self._forget_client(id_):
            if wait:
                self._try_close_client(client)
            else:
                _hwd_comms_executor.submit(self._try_close_client, client)
        self._unbind_device(id_)

    def _forget_client(self, id_) -> Optional['HardwareClientBase']:
        """Forgets the client of the device, and unpairs the device."""
        with self.lock:
            client = self._client_by_id(id_)
            self._clients.pop(client, None)
            self._drop_pairing_codes(id_)
            if fut := self._ongoing_timeout_checks.pop(id_, None):
                fut.cancel()
        return client

    def _try_close_client(self, client: 'HardwareClientBase'):
        try:
            client.close()
        except Exception as e:
            # closing is best-effort: it does device I/O, which can fail,
            # e.g. if the device was unplugged
            self.logger.info(f"failed to close hardware client cleanly: {e!r}")

    def on_device_removed(self, id_: str) -> None:
        """Invalidates the client of a device that is gone, e.g. unplugged.
        Meant for device-removal notifications: it can be called from any thread, and it does
        not wait for the hwd thread, which may still be busy with an operation on the device."""
        self.logger.info(f"device removed: {id_}")
        # unpair and forget it right away, so that nothing picks it up anymore
        client = self._forget_client(id_)
        self._unbind_device(id_)
        if not client:
            return
        if threading.current_thread().name.startswith("hwd_comms_thread"):
            # e.g. in scan_devices: no operation can be in progress, and abort() must not be called here.
            # Close right away, so that the device is free when the caller continues, e.g. when
            # client_for_keystore creates a new client for it in the same hwd task.
            self._try_close_client(client)
        else:
            try:
                client.abort()  # make an operation in progress on the device give up
            except Exception as e:
                self.logger.info(f"failed to abort the operation on the removed device: {e!r}")
            # closing does device I/O: queue it on the hwd thread instead of waiting for it
            _hwd_comms_executor.submit(self._try_close_client, client)

    def _client_by_id(self, id_) -> Optional['HardwareClientBase']:
        for client, client_id in self.clients.items():
            if client_id == id_:
                return client
        return None

    def get_bound_client(self, keystore: 'Hardware_KeyStore') -> Optional['HardwareClientBase']:
        """The client of the device keystore is bound to, if any. Does no device I/O."""
        with self.lock:
            id_ = self._keystore_to_id.get(keystore)
            return self._client_by_id(id_) if id_ is not None else None

    def _bind_keystore(self, keystore: 'Hardware_KeyStore', client: 'HardwareClientBase') -> None:
        with self.lock:
            id_ = self._clients.get(client)
            if id_ is None:  # forgotten meanwhile, e.g. the device was unplugged
                return
            self._keystore_to_id[keystore] = id_
        # the other keystores bound to the device were informed when they were bound
        self._notify_status([keystore], True)

    def _unbind_keystore(self, keystore: 'Hardware_KeyStore') -> None:
        with self.lock:
            self._keystore_to_id.pop(keystore, None)
        self._notify_status([keystore], False)

    def _unbind_device(self, id_: str) -> None:
        with self.lock:
            keystores = [keystore for keystore, id2 in self._keystore_to_id.items() if id2 == id_]
            for keystore in keystores:
                del self._keystore_to_id[keystore]
        self._notify_status(keystores, False)

    def _unpair_other_roots(self, id_: str, pairing_code: str) -> None:
        """The device was paired with the root (passphrase) of pairing_code, and its client can't serve
        other roots at the same time: unpair those, and unbind their keystores."""
        with self.lock:
            self._drop_pairing_codes(id_, keep=pairing_code)
            others = [ks for ks, id2 in self._keystore_to_id.items()
                      if id2 == id_ and ks.pairing_code() != pairing_code]
            for ks in others:
                del self._keystore_to_id[ks]
        self._notify_status(others, False)

    def _pair_matching_keystores(self, id_: str, keystore: 'Hardware_KeyStore') -> None:
        """The device was paired with keystore: pair the other keystores with the same pairing code along,
        e.g. of other open wallets with the same passphrase."""
        pairing_code = keystore.pairing_code()
        with self.lock:
            others = [ks for ks in self._keystores
                      if ks is not keystore and self._keystore_to_id.get(ks) != id_
                      and ks.pairing_code() == pairing_code]
            for ks in others:
                self._keystore_to_id[ks] = id_
        self._notify_status(others, True)

    @staticmethod
    def _notify_status(keystores: Sequence['Hardware_KeyStore'], paired: bool) -> None:
        # keystores can share a handler, e.g. on QML, where there is one per device
        handlers = []
        for keystore in keystores:
            handler = keystore.get_handler()
            if handler is not None and not any(handler is h for h in handlers):
                handlers.append(handler)
        for handler in handlers:
            handler.update_status(paired)

    def client_by_id(self, id_, *, scan_now: bool = True) -> Optional['HardwareClientBase']:
        """Returns a client for the device ID if one is registered.  If
        a device is wiped or in bootloader mode pairing is impossible;
        in such cases we communicate by device ID and not wallet."""
        if scan_now:
            self.scan_devices()
        return self._client_by_id(id_)

    @runs_in_hwd_thread
    def client_for_keystore(self, plugin: 'HW_PluginBase', keystore: 'Hardware_KeyStore',
                            force_pair: bool, *,
                            devices: Sequence['Device'] = None,
                            allow_user_interaction: bool = True) -> Optional['HardwareClientBase']:
        self.logger.info("getting client for keystore")
        if keystore.get_handler() is None:
            raise Exception(_("Handler not found for {}").format(plugin.name) + '\n' + _("A library is probably missing."))
        with self.lock:
            self._keystores.add(keystore)
        pcode = keystore.pairing_code()
        client = None
        try:
            # search existing clients first (fast-path)
            if not devices:
                client = self.client_by_pairing_code(plugin=plugin, pairing_code=pcode, keystore=keystore, devices=[])
            # search clients again, now allowing a (slow) scan
            if client is None:
                if devices is None:
                    devices = self.scan_devices()
                client = self.client_by_pairing_code(plugin=plugin, pairing_code=pcode, keystore=keystore, devices=devices)
            if client is None and force_pair:
                try:
                    info = self.select_device(plugin, keystore, devices,
                                              allow_user_interaction=allow_user_interaction)
                except CannotAutoSelectDevice:
                    pass
                else:
                    client = self.force_pair_keystore(plugin=plugin, info=info, keystore=keystore)
        finally:
            if client is None:  # not found, or failed, e.g. the user cancelled
                self._unbind_keystore(keystore)
        if client:
            client.set_keystore(keystore)
            self._bind_keystore(keystore, client)
            # note: if select_device was called, we might also update label etc here:
            keystore.opportunistically_fill_in_missing_info_from_device(client)
        self.logger.info("end client for keystore")
        return client

    def client_by_pairing_code(
        self, *, plugin: 'HW_PluginBase', pairing_code: str, keystore: 'Hardware_KeyStore',
        devices: Sequence['Device'],
    ) -> Optional['HardwareClientBase']:
        _id = self.id_by_pairing_code(pairing_code)
        client = self._client_by_id(_id)
        if client:
            if type(client.plugin) != type(plugin):
                return
            return client

        for device in devices:
            if device.id_ == _id:
                return self.create_client(device, plugin, keystore=keystore)

    def force_pair_keystore(
        self,
        *,
        plugin: 'HW_PluginBase',
        info: 'DeviceInfo',
        keystore: 'Hardware_KeyStore',
    ) -> 'HardwareClientBase':
        xpub = keystore.xpub
        derivation = keystore.get_derivation_prefix()
        assert derivation is not None
        xtype = bip32.xpub_type(xpub)
        client = self._client_by_id(info.device.id_)
        if client and client.is_pairable() and type(client.plugin) == type(plugin):
            client.set_keystore(keystore)  # so that the prompts below go to the keystore's handler
            keystore_root = keystore.get_root_fingerprint()
            try:
                device_root = client.get_root_fingerprint() if keystore_root else None
                if device_root and device_root.lower() != keystore_root.lower() and client.is_session_stale():
                    # The client told the root its session was set up with, which the device no longer serves, e.g.
                    # as the passphrase was changed on the device. Nor does it serve the keystores paired over that
                    # session: unpair the device, which tells them, and ask it again on a new client.
                    self.logger.info(f"stale session: {client}. unpairing the device, and connecting anew")
                    self.unpair_id(info.device.id_)
                    client = self.create_client(info.device, plugin, keystore=keystore)
                    device_root = client.get_root_fingerprint() if client else None
                if client is None:
                    client_xpub = None
                elif device_root and device_root.lower() != keystore_root.lower():
                    # The device serves another root, i.e. another seed or passphrase, so it does not serve the
                    # keystore, even if it derives the keystore's xpub: then the keystore's root doesn't match its xpub.
                    client_xpub = None
                else:
                    # This will trigger a PIN/passphrase entry request
                    client_xpub = client.get_xpub(derivation, xtype)
            except (UserCancelled, RuntimeError):
                # Bad / cancelled PIN / passphrase
                client_xpub = None
            if client_xpub == xpub:
                keystore.opportunistically_fill_in_missing_info_from_device(client)  # fills in its root, if missing
                pairing_code = keystore.pairing_code()
                with self.lock:
                    self.pairing_code_to_id[pairing_code] = info.device.id_
                if HardwareClientFeature.CONCURRENT_ROOTS not in client.feature_flags:
                    self._unpair_other_roots(info.device.id_, pairing_code)
                self._pair_matching_keystores(info.device.id_, keystore)
                return client

        # The user input has wrong PIN or passphrase, or cancelled input,
        # or it is not pairable
        raise DeviceUnpairableError(
            _('Electrum cannot pair with your {}.\n\n'
              'Before you request bitcoins to be sent to addresses in this '
              'wallet, ensure you can pair with your device, or that you have '
              'its seed (and passphrase, if any).  Otherwise all bitcoins you '
              'receive will be unspendable.').format(plugin.device_name))

    def list_pairable_device_infos(
        self,
        *,
        plugin: 'HW_PluginBase',
        keystore: 'Hardware_KeyStore' = None,
        devices: Sequence['Device'] = None,
        include_failing_clients: bool = False,
    ) -> List['DeviceInfo']:
        """Returns a list of DeviceInfo objects: one for each connected device accepted by the plugin.
        Already paired devices are also included, as it is okay to reuse them.
        New clients serve keystore, if given; without it, they have no handler.
        On desktop, devices are connected to when that needs no user interaction, see _connect_on_scan.
        """
        if not plugin.libraries_available:
            message = plugin.get_library_not_available_message()
            raise HardwarePluginLibraryUnavailable(message)
        if devices is None:
            devices = self.scan_devices()
        infos = []
        for device in devices:
            if not plugin.can_recognize_device(device):
                continue
            try:
                client = self.create_client(device, plugin, keystore=keystore)
                if not client:
                    continue
                self._connect_on_scan(client)
                # since we just enumerate devices here, avoid entering pairing flow. avoiding pairing is also
                # implicitly done when the client has no handler, but a cached client can have one (it serves
                # a keystore or a wizard), which would trigger pairing on a later enumeration.
                infos.append(client.get_device_info_for_enumeration())
            except Exception as e:
                self.logger.error(f'failed to create client for {plugin.name} at {device.path}: {repr(e)}')
                if include_failing_clients:
                    infos.append(DeviceInfo(device=device, exception=e, plugin_name=plugin.name))
                continue

        return infos

    def _connect_on_scan(self, client: 'HardwareClientBase') -> None:
        """On desktop, connects to a listed device if that needs no user interaction, so that the listing has its
        id, root, label and state. Not on Android, where opening a usb device asks the user for permission: there,
        a device is connected to when it is first used. A device that may need the user to pair it (BitBox02) is
        paired when it is selected for a keystore, see select_device."""
        if (platform.is_android() or client.is_paired()
                or HardwareClientFeature.CONNECTS_WITHOUT_INTERACTION not in client.feature_flags):
            return

        def connect():
            from .hw_wallet import plugin as hw_wallet_plugin  # not at the top: it imports this module
            # a client that serves no one yet has no handler: on desktop, opening a device needs none of the GUI
            handler = client.get_handler() or hw_wallet_plugin.HardwareHandlerBase()
            try:
                with client.fixed_handler(handler):
                    client.connect()
            except Exception as e:
                self.logger.info(f"cannot connect to {client.device.id_} to list it: {e!r}")
        run_in_hwd_thread(connect)

    def select_device(self, plugin: 'HW_PluginBase', keystore: 'Hardware_KeyStore',
                      devices: Sequence['Device'] = None,
                      *, allow_user_interaction: bool = True) -> 'DeviceInfo':
        """Select the device to use for keystore."""
        handler = keystore.get_handler()
        # ideally this should not be called from the GUI thread...
        # assert handler.get_gui_thread() != threading.current_thread(), 'must not be called from GUI thread'
        while True:
            infos = self.list_pairable_device_infos(plugin=plugin, keystore=keystore, devices=devices)
            if infos:
                break
            if not allow_user_interaction:
                raise CannotAutoSelectDevice()
            msg = _('Please insert your {}').format(plugin.device_name)
            msg += " ("
            if keystore.label and keystore.label not in PLACEHOLDER_HW_CLIENT_LABELS:
                msg += f"label: {keystore.label}, "
            msg += f"bip32 root fingerprint: {keystore.get_root_fingerprint()!r}"
            msg += ').\n\n{}\n\n{}'.format(
                _('Verify the cable is connected and that '
                  'no other application is using it.'),
                _('Try to connect again?')
            )
            if not handler.yes_no_question(msg):
                raise UserCancelled()
            devices = None

        # select device automatically. (but only if we have reasonable expectation it is the correct one)
        # A device known to serve another root than the keystore's is never selected automatically: it can't serve
        # the keystore before the user changes its seed or passphrase.
        keystore_root = keystore.get_root_fingerprint()
        keystore_root = keystore_root.lower() if keystore_root else None
        # the roots the devices serve now, as far as known: from the listing, or once connected below
        device_roots = {info.device.id_: info.root_fingerprint for info in infos}

        def serves_keystore_root(info: 'DeviceInfo') -> Optional[bool]:
            """Whether the device serves the root of the keystore now, None if unknown."""
            device_root = device_roots.get(info.device.id_)
            if keystore_root is None or device_root is None:
                return None
            return device_root.lower() == keystore_root

        def is_keystore_device(soft_device_id: Optional[str]) -> bool:
            return bool(keystore.soft_device_id) and soft_device_id == keystore.soft_device_id

        # method 1: select a device serving the root of the keystore, i.e. its seed and passphrase.
        #           If several do, preferably the device of the keystore, by soft_device_id
        serving = [info for info in infos if serves_keystore_root(info)]
        if serving:
            self.logger.debug(f"select_device. auto-selected(1) {plugin.device_name}: root fingerprint matched")
            return next((info for info in serving if is_keystore_device(info.soft_device_id)), serving[0])
        # method 2: select the device of the keystore, by soft_device_id
        for info in infos:
            if is_keystore_device(info.soft_device_id) and serves_keystore_root(info) is not False:
                self.logger.debug(f"select_device. auto-selected(2) {plugin.device_name}: soft_device_id matched")
                return info
        # the devices not connected to yet were listed without root and id (on Android, or failing to connect):
        # connect to those that need no user interaction for it, and, if the user can be asked, pair with those that
        # may need it, and match their root and id as above
        if keystore_root or keystore.soft_device_id:
            for info in infos:
                client = self._client_by_id(info.device.id_)
                if client is None or client.is_paired():
                    continue
                if (HardwareClientFeature.CONNECTS_WITHOUT_INTERACTION not in client.feature_flags
                        and not allow_user_interaction):
                    continue
                client.set_keystore(keystore)  # so that it connects through the keystore's handler
                try:
                    if keystore_root:
                        device_roots[info.device.id_] = client.get_root_fingerprint()
                    soft_device_id = client.get_soft_device_id() if keystore.soft_device_id else None
                except UserCancelled:  # e.g. the pairing of a BitBox02
                    raise
                except Exception as e:
                    self.logger.info(f"select_device. cannot connect {plugin.device_name} {info.device.id_}: {e!r}")
                    continue
                if serves_keystore_root(info):
                    self.logger.debug(f"select_device. auto-selected(1) {plugin.device_name}: root fingerprint matched "
                                      f"once connected")
                    return info
                if is_keystore_device(soft_device_id) and serves_keystore_root(info) is not False:
                    self.logger.debug(f"select_device. auto-selected(2) {plugin.device_name}: soft_device_id matched "
                                      f"once connected")
                    return info
        # method 3: select device by label
        #           but only if not a placeholder label and only if there is no collision
        device_labels = [info.label for info in infos]
        if (keystore.label not in PLACEHOLDER_HW_CLIENT_LABELS
                and device_labels.count(keystore.label) == 1):
            for info in infos:
                if info.label == keystore.label and serves_keystore_root(info) is not False:
                    self.logger.debug(f"select_device. auto-selected(3) {plugin.device_name}: label recognised")
                    return info
        # method 4: if there is only one device connected, and we don't have useful label/soft_device_id
        #           saved for keystore anyway, select it
        if (len(infos) == 1
                and keystore.label in PLACEHOLDER_HW_CLIENT_LABELS
                and keystore.soft_device_id is None
                and serves_keystore_root(infos[0]) is not False):
            self.logger.debug(f"select_device. auto-selected(4) {plugin.device_name}: only one device")
            return infos[0]

        self.logger.debug(f"select_device. auto-select failed for {plugin.device_name}. {allow_user_interaction=}")
        if not allow_user_interaction:
            raise CannotAutoSelectDevice()
        # ask user to select device manually
        msg = (
                _("Could not automatically pair with device for given keystore.") + "\n"
                + f"(keystore label: {keystore.label!r}, "
                + f"bip32 root fingerprint: {keystore.get_root_fingerprint()!r})\n\n")
        msg += _("Please select which {} device to use:").format(plugin.device_name)
        msg += "\n(" + _("Or click cancel to skip this keystore instead.") + ")"
        choices = [ChoiceItem(key=idx, label=info.label_for_device_select())
                   for (idx, info) in enumerate(infos)]
        self.logger.debug(f"select_device. prompting user for manual selection of {plugin.device_name}. "
                          f"num options: {len(infos)}. options: {infos}")
        c = handler.query_choice(msg, choices)
        if c is None:
            raise UserCancelled()
        info = infos[c]
        self.logger.debug(f"select_device. user manually selected {plugin.device_name}. device info: {info}")
        # note: updated label/soft_device_id will be saved after pairing succeeds
        return info

    @runs_in_hwd_thread
    def platform_scan_devices(self) -> List['Device']:
        # platform specific enumerate, will be monkeypatched on android
        return self._scan_hid_devices() + self._scan_usb_vendor_devices()

    def _scan_hid_devices(self) -> List['Device']:
        try:
            import hid  # noqa: F811
        except ImportError:
            return []

        devices = []
        for d in hid.enumerate(0, 0):
            vendor_id = d['vendor_id']
            product_key = (vendor_id, d['product_id'])
            plugin = None
            if product_key in self._recognised_usb_hid_hardware:
                plugin = self._recognised_usb_hid_hardware[product_key]
            elif vendor_id in self._recognised_vendor:
                plugin = self._recognised_vendor[vendor_id]
            if plugin:
                device = plugin.create_device_from_hid_enumeration(d, product_key=product_key)
                if device:
                    devices.append(device)
        return devices

    def _scan_usb_vendor_devices(self) -> List['Device']:
        # usb devices with a vendor-specific interface, which hidapi does not list
        devices = []
        usb_devices = {}
        if self._recognised_usb_vendor_hardware and (context := self._get_usb_context()):
            import usb1
            try:
                for dev in context.getDeviceIterator(skip_on_error=True):
                    product_key = (dev.getVendorID(), dev.getProductID())
                    if product_key not in self._recognised_usb_vendor_hardware:
                        continue
                    try:
                        d = {
                            # where the device is plugged in: unique between simultaneously connected devices, and
                            # unchanged while a device is connected. Formatted like trezorlib's webusb paths.
                            'path': ':'.join([f"{dev.getBusNumber():03}"] + [str(p) for p in dev.getPortNumberList()]),
                            'vendor_id': product_key[0],
                            'product_id': product_key[1],
                            'product_string': None,  # reading it would mean opening the device
                            'interfaces': tuple((interface[0].getNumber(), interface[0].getClass())
                                                for interface in dev[0]),
                        }
                    except (IndexError, usb1.USBError):  # e.g. no configuration
                        continue
                    if device := self.create_device_from_usb_enumeration(d):
                        devices.append(device)
                        usb_devices[device.id_] = dev
            except usb1.USBError as e:  # keep the hid devices
                self.logger.error(f"usb enumeration failed: {e!r}")
        self._usb_devices = usb_devices
        return devices

    def create_device_from_usb_enumeration(self, d: dict) -> Optional['Device']:
        """Makes a Device of a device that a usb enumeration found, if a plugin registered its usb id for
        USB_VENDOR. d has its 'path', 'vendor_id', 'product_id', 'product_string' (None if unknown) and
        'interfaces': the (number, class) of each interface of its first configuration (the one in use for a device
        that has only one, like the hardware wallets), in their first alternate setting (the one a device starts
        in)."""
        product_key = (d['vendor_id'], d['product_id'])
        if plugin := self._recognised_usb_vendor_hardware.get(product_key):
            return plugin.create_device_from_usb_enumeration(d, product_key=product_key)
        return None

    def _get_usb_context(self) -> Optional['usb1.USBContext']:
        if self._usb_context is None:
            self._usb_context = False
            try:
                import usb1
                context = usb1.USBContext()
                context.open()
            except Exception as e:  # python-libusb1 or libusb missing
                self.logger.info(f"no usb enumeration: {e!r}")
            else:
                atexit.register(context.close)
                self._usb_context = context
        return self._usb_context or None

    def get_usb_device(self, device: 'Device') -> Optional['usb1.USBDevice']:
        """Returns the libusb device of a USB_VENDOR device, from the last scan, to open it with."""
        return self._usb_devices.get(device.id_)

    @runs_in_hwd_thread
    @profiler
    def scan_devices(self) -> Sequence['Device']:
        self.logger.info("scanning devices...")

        devices = self.platform_scan_devices()

        # Let plugin handlers enumerate devices we don't know about
        with self.lock:
            enumerate_funcs = list(self._enumerate_func)
        for f in enumerate_funcs:
            try:
                new_devices = f()
            except BaseException as e:
                self.logger.error(f'custom device enum failed. func {str(f)}, error {e!r}')
            else:
                devices.extend(new_devices)

        # find out what was disconnected. note: pinging does device I/O, so not while holding the lock
        client_ids = [dev.id_ for dev in devices]
        disconnected_ids = [id_ for client, id_ in self.clients.items()
                            if id_ not in client_ids or not client.has_usable_connection_with_device()]
        for id_ in disconnected_ids:
            self.on_device_removed(id_)

        return devices

    @classmethod
    def version_info(cls) -> Mapping[str, Optional[str]]:
        ret = {}
        # add libusb
        try:
            import usb1
        except Exception as e:
            ret["libusb.version"] = None
        else:
            ret["libusb.version"] = ".".join(map(str, usb1.getVersion()[:4]))
            try:
                ret["libusb.path"] = usb1.libusb1.libusb._name
            except AttributeError:
                ret["libusb.path"] = None
        # add hidapi
        try:
            import hid  # noqa: F811
            ret["hidapi.version"] = hid.__version__  # available starting with 0.12.0.post2
        except Exception as e:
            from importlib.metadata import version
            try:
                ret["hidapi.version"] = version("hidapi")
            except ImportError:
                ret["hidapi.version"] = None
        return ret

    def trigger_pairings(
            self,
            keystores: Sequence['KeyStore'],
            *,
            allow_user_interaction: bool = True,
            devices: Sequence['Device'] = None,
    ) -> None:
        """Given a list of keystores, try to pair each with a connected hardware device.
        The user is not asked to connect a device: a keystore whose device is not connected, e.g. when its wallet
        is opened, stays unpaired until the device is needed, e.g. to sign, or the user pairs it.

        E.g. for a multisig-wallet, it is more user-friendly to use this method than to
        try to pair each keystore individually. Consider the following scenario:
        - three hw keystores in a 2-of-3 multisig wallet, devices d2 (for ks2) and d3 (for ks3) are connected
        - assume none of the devices are paired yet
        1. if we tried to individually pair keystores, we might try with ks1 first
           - but ks1 cannot be paired automatically, as neither d2 nor d3 matches the stored fingerprint
           - the user might then be prompted if they want to manually pair ks1 with either d2 or d3,
             which is confusing and error-prone. It's especially problematic if the hw device does
             not support labels (such as Ledger), as then the user cannot easily distinguish
             same-type devices. (see #4199)
        2. instead, if using this method, we would auto-pair ks2-d2 and ks3-d3 first,
           and then tell the user ks1 could not be paired (and there are no devices left to try)
        """
        from .hw_wallet.keystore import Hardware_KeyStore
        keystores = [ks for ks in keystores if isinstance(ks, Hardware_KeyStore)]
        if not keystores:
            return
        if devices is None:
            devices = self.scan_devices()
        # first pair with all devices that can be auto-selected
        for ks in keystores:
            try:
                ks.get_client(
                    force_pair=True,
                    allow_user_interaction=False,
                    devices=devices,
                )
            except UserCancelled:
                pass
        if allow_user_interaction:
            # now do manual selections, for the keystores that are not paired now. Getting the client of a paired
            # one again would only talk to its device again. Only if a device is connected to select: without one,
            # select_device would ask the user to connect it.
            for ks in keystores:
                if self.get_bound_client(ks) is not None:
                    continue
                if not self.list_pairable_device_infos(plugin=ks.plugin, keystore=ks, devices=devices):
                    continue
                try:
                    ks.get_client(
                        force_pair=True,
                        allow_user_interaction=True,
                        devices=devices,
                    )
                except UserCancelled:
                    pass
