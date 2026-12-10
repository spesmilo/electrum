import re
import queue
import time
import os
import sys
import html
import threading
from functools import partial
from typing import TYPE_CHECKING, Set, List, Optional, Callable

from PyQt6.QtCore import (pyqtSlot, pyqtSignal, pyqtProperty, QObject, QT_VERSION_STR, PYQT_VERSION_STR,
                          qInstallMessageHandler, QTimer, QSortFilterProxyModel)
from PyQt6.QtGui import QGuiApplication
from PyQt6.QtQml import qmlRegisterType, QQmlApplicationEngine

import electrum
from electrum import version, constants, platform
from electrum.i18n import _
from electrum.logging import (Logger, get_logger, read_recent_logs, redact_log_text, filter_log_for_sharing,
                              what_identifies_us_in_logs, log_sharing_key)
from electrum.bip21 import BITCOIN_BIP21_URI_SCHEME, LIGHTNING_URI_SCHEME
from electrum.base_crash_reporter import BaseCrashReporter, EarlyExceptionsQueue
from electrum.network import Network
from electrum.plugin import run_hook
from electrum.gui.common_qt.util import get_font_id, break_qt_network
from electrum.util import profiler
from electrum.lnurl import SUPPORTED_LNURL_SCHEMES

from .qeconfig import QEConfig
from .qedaemon import QEDaemon
from .qenetwork import QENetwork
from .qewallet import QEWallet
from .qeqr import QEQRParser, QEQRImageProvider, QEQRImageProviderHelper
from .qebitcoin import QEBitcoin
from .qefx import QEFX
from .qetxfinalizer import QETxFinalizer, QETxRbfFeeBumper, QETxCpfpFeeBumper, QETxCanceller, QETxSweepFinalizer, FeeSlider
from .qeinvoice import QEInvoice, QEInvoiceParser
from .qepiresolver import QEPIResolver
from .qerequestdetails import QERequestDetails
from .qetypes import QEAmount, QEBytes
from .qeaddressdetails import QEAddressDetails
from .qetxdetails import QETxDetails
from .qechannelopener import QEChannelOpener
from .qelnpaymentdetails import QELnPaymentDetails
from .qechanneldetails import QEChannelDetails
from .qeswaphelper import QESwapHelper
from .qewizard import QENewWalletWizard, QEServerConnectWizard, QETermsOfUseWizard
from .qemodelfilter import QEFilterProxyModel
from .qebip39recovery import QEBip39RecoveryListModel
from .qebiometrics import QEBiometrics

if TYPE_CHECKING:
    from electrum.simple_config import SimpleConfig
    from electrum.wallet import Abstract_Wallet
    from electrum.daemon import Daemon
    from electrum.plugin import Plugins

if platform.is_android():
    from jnius import autoclass, cast
    from android import activity, permissions

    jpythonActivity = autoclass('org.kivy.android.PythonActivity').mActivity
    jHfc = autoclass('android.view.HapticFeedbackConstants')
    jString = autoclass('java.lang.String')
    jIntent = autoclass('android.content.Intent')
    jview = jpythonActivity.getWindow().getDecorView()
    systemSdkVersion = autoclass('android.os.Build$VERSION').SDK_INT

notification = None


def _save_text_to_downloads(filename: str, text: str):
    """Creates a text file in the public Downloads folder (android 10+). returns its content uri."""
    jMediaDownloads = autoclass('android.provider.MediaStore$Downloads')
    jContentValues = autoclass('android.content.ContentValues')
    values = jContentValues()
    values.put('_display_name', filename)
    values.put('mime_type', 'text/plain')
    resolver = jpythonActivity.getContentResolver()
    uri = resolver.insert(jMediaDownloads.EXTERNAL_CONTENT_URI, values)
    if uri is None:
        raise Exception('could not create the file in Downloads')
    pfd = resolver.openFileDescriptor(uri, 'w')
    with os.fdopen(pfd.detachFd(), 'wb') as f:
        f.write(text.encode('utf-8'))
    return uri


def _share_file(uri, title: str) -> None:
    sendIntent = jIntent()
    sendIntent.setAction(jIntent.ACTION_SEND)
    sendIntent.setType('text/plain')
    sendIntent.putExtra(jIntent.EXTRA_STREAM, cast('android.os.Parcelable', uri))
    sendIntent.addFlags(jIntent.FLAG_GRANT_READ_URI_PERMISSION)
    it = jIntent.createChooser(sendIntent, cast('java.lang.CharSequence', jString(title)))
    it.addFlags(jIntent.FLAG_GRANT_READ_URI_PERMISSION)
    jpythonActivity.startActivity(it)


class QEAppController(BaseCrashReporter, QObject):
    _dummy = pyqtSignal()
    _logFileReady = pyqtSignal(str, str)
    MAX_SHARED_LOG_SIZE = 20_000_000  # bytes read from the end of the newest log files, before filtering
    userNotify = pyqtSignal(str, str)
    uriReceived = pyqtSignal(str)
    showException = pyqtSignal('QVariantMap')
    sendingBugreport = pyqtSignal()
    sendingBugreportSuccess = pyqtSignal(str)
    sendingBugreportFailure = pyqtSignal(str)
    secureWindowChanged = pyqtSignal()
    wantCloseChanged = pyqtSignal()
    pluginLoaded = pyqtSignal(str)
    startupFinished = pyqtSignal()

    def __init__(self, qeapp: 'ElectrumQmlApplication', plugins: 'Plugins'):
        BaseCrashReporter.__init__(self, None, None, None)
        QObject.__init__(self)

        self._app = qeapp
        self._plugins = plugins
        self.config = QEConfig.instance.config

        self._crash_user_text = ''
        self._app_started = False
        self._intent = ''
        self._secureWindow = False

        # map of permissions and grant status _after_ asking user
        self._permissions = {}  # type: dict[str, bool]

        # set up notification queue and notification_timer
        self.user_notification_queue = queue.Queue()
        self.user_notification_last_time = 0

        self.notification_timer = QTimer(self)
        self.notification_timer.setSingleShot(False)
        self.notification_timer.setInterval(500)  # msec
        self.notification_timer.timeout.connect(self.on_notification_timer)

        QEDaemon.instance.walletLoaded.connect(self.on_wallet_loaded)

        self.userNotify.connect(self.doNotify)
        self._log_file_busy = False
        self._logFileReady.connect(self._on_log_file_ready)

        if self.isAndroid():
            self.bindIntent()

        self._want_close = False

    def on_wallet_loaded(self):
        qewallet = QEDaemon.instance.currentWallet
        if not qewallet:
            return

        # register wallet in Exception_Hook
        Exception_Hook.maybe_setup(wallet=qewallet.wallet)

        # attach to the wallet user notification events
        # connect only once
        try:
            qewallet.userNotify.disconnect(self.on_wallet_usernotify)
        except Exception:
            pass
        qewallet.userNotify.connect(self.on_wallet_usernotify)

    def on_wallet_usernotify(self, wallet, message):
        self.logger.debug(message)
        self.user_notification_queue.put((wallet, message))
        if not self.notification_timer.isActive():
            self.logger.debug('starting app notification timer')
            self.notification_timer.start()
            self.on_notification_timer()

    def on_notification_timer(self):
        if self.user_notification_queue.qsize() == 0:
            self.logger.debug('queue empty, stopping app notification timer')
            self.notification_timer.stop()
            return
        now = time.time()
        rate_limit = 20  # seconds
        if self.user_notification_last_time + rate_limit > now:
            return
        self.user_notification_last_time = now
        self.logger.info("Notifying GUI about new user notifications")
        # request permission and defer notify until after permission request callback
        # note: permission request is only shown to user once, so it is safe to request
        # multiple times
        if self.isAndroid() and not self.hasPermission(permissions.Permission.POST_NOTIFICATIONS) \
                and self._permissions.get(permissions.Permission.POST_NOTIFICATIONS) is None:
            self.requestPermission(permissions.Permission.POST_NOTIFICATIONS)
            return
        try:
            wallet, message = self.user_notification_queue.get_nowait()
            self.userNotify.emit(str(wallet), message)
        except queue.Empty:
            pass

    def doNotify(self, wallet_name, message):
        self.logger.debug(f'sending push notification to OS: {message=!r}')
        if os.name == 'nt':
            icon = ""  # plyer wants image to be in .ico format on Windows
        else:
            icon = os.path.join(
                os.path.dirname(os.path.dirname(os.path.realpath(__file__))), "icons", "electrum.png",
            )
        try:
            if self.isAndroid():
                self._notify_android('Electrum', message, large_icon=icon)
                return
            # TODO: lazy load not in UI thread please
            global notification
            if not notification:
                from plyer import notification
            notification.notify('Electrum', message, app_icon=icon, app_name='Electrum')
        except ImportError:
            self.logger.warning('Notification: needs plyer; `python3 -m pip install plyer`')
        except Exception as e:
            self.logger.error(repr(e))

    def _notify_android(self, title: str, message: str, *, large_icon: str):
        # Not using plyer here, as it uses the launcher icon as small icon. Android only
        # uses the alpha channel of the small icon, so our opaque adaptive launcher icon
        # is shown as a blank disc.
        jContext = autoclass('android.content.Context')
        jNotificationManager = autoclass('android.app.NotificationManager')
        jNotificationChannel = autoclass('android.app.NotificationChannel')
        jNotificationBuilder = autoclass('android.app.Notification$Builder')
        jPendingIntent = autoclass('android.app.PendingIntent')
        jBitmapFactory = autoclass('android.graphics.BitmapFactory')

        package_name = jpythonActivity.getPackageName()
        channel_id = package_name  # same channel id as plyer used, keeps user's channel settings
        nm = cast(jNotificationManager, jpythonActivity.getSystemService(jContext.NOTIFICATION_SERVICE))
        nm.createNotificationChannel(
            jNotificationChannel(channel_id, jString(title), jNotificationManager.IMPORTANCE_DEFAULT))

        # electrum_light_icon.png is added to res/drawable by android.add_resources in buildozer_qml.spec
        small_icon = jpythonActivity.getResources().getIdentifier('electrum_light_icon', 'drawable', package_name)
        if not small_icon:  # not packaged as expected, fall back to app icon
            self.logger.warning('Notification icon not found')
            small_icon = jpythonActivity.getApplicationInfo().icon

        builder = jNotificationBuilder(jpythonActivity, channel_id)
        builder.setSmallIcon(small_icon)
        builder.setContentTitle(jString(title))
        builder.setContentText(jString(message))
        bitmap = jBitmapFactory.decodeFile(large_icon)
        if bitmap is not None:
            builder.setLargeIcon(bitmap)
        launch_intent = jpythonActivity.getPackageManager().getLaunchIntentForPackage(package_name)
        if launch_intent is not None:
            builder.setContentIntent(
                jPendingIntent.getActivity(jpythonActivity, 0, launch_intent, jPendingIntent.FLAG_IMMUTABLE))
        builder.setAutoCancel(True)
        nm.notify(0, builder.build())

    def bindIntent(self):
        if not self.isAndroid():
            return
        try:
            self.on_new_intent(jpythonActivity.getIntent())
            activity.bind(on_new_intent=self.on_new_intent)
        except Exception as e:
            self.logger.error(f'unable to bind intent: {repr(e)}')

    @pyqtSlot(str, result=bool)
    def hasPermission(self, permissionFqcn: str) -> bool:
        if not self.isAndroid():
            return True
        result = permissions.check_permission(permissionFqcn)
        return result

    @pyqtSlot(str)
    def requestPermission(self, permissionFqcn: str, permission_result_cb: Optional[Callable] = None):
        if self.hasPermission(permissionFqcn):
            return
        self.logger.debug(f'requesting {permissionFqcn=}')
        permissions.request_permission(
            permissionFqcn,
            callback=partial(self.on_request_permissions_result, permissionFqcn, permission_result_cb)
        )

    def on_request_permissions_result(
            self,
            permission: str,
            permission_result_cb: Optional[Callable[[bool], None]],
            permissions: List[str],
            grant_results: List[bool]
    ):
        self.logger.debug(f'on_request_permissions_result, len={len(permissions)}, p={repr(permissions)}, g={repr(grant_results)}')
        grant_result = None
        try:
            grant_result = grant_results[permissions.index(permission)]
        except ValueError:
            pass

        if grant_result is not None:
            self._permissions[permission] = grant_result

        if permission_result_cb:
            permission_result_cb(grant_result)

    def on_new_intent(self, intent):
        if not self._app_started:
            self._intent = intent
            return

        data = str(intent.getDataString())
        self.logger.debug(f'received intent: {repr(data)}')
        scheme = str(intent.getScheme()).lower()
        if scheme == BITCOIN_BIP21_URI_SCHEME \
                or scheme == LIGHTNING_URI_SCHEME \
                or scheme in SUPPORTED_LNURL_SCHEMES:
            self.uriReceived.emit(data)

    def startup_finished(self):
        self._app_started = True
        self.startupFinished.emit()
        for plugin_name in self._plugins.plugins.keys():
            self.pluginLoaded.emit(plugin_name)
        if self._intent:
            self.on_new_intent(self._intent)

    @pyqtProperty(bool, notify=wantCloseChanged)
    def wantClose(self):
        return self._want_close

    @wantClose.setter
    def wantClose(self, want_close):
        if want_close != self._want_close:
            self._want_close = want_close
            self.wantCloseChanged.emit()

    @pyqtSlot(str, str)
    def doShare(self, data, title):
        if not self.isAndroid():
            return

        sendIntent = jIntent()
        sendIntent.setAction(jIntent.ACTION_SEND)
        sendIntent.setType("text/plain")
        sendIntent.putExtra(jIntent.EXTRA_TEXT, jString(data))
        it = jIntent.createChooser(sendIntent, cast('java.lang.CharSequence', jString(title)))
        jpythonActivity.startActivity(it)

    @pyqtSlot()
    def shareLogFile(self):
        """Saves the end of the log files, without private data (see redact_log_text), to a file, and shares it:
        e.g. to send it to the developers. The files can be big, so they are read in a thread."""
        if self._log_file_busy or not self.isAndroid():
            return
        self._log_file_busy = True
        try:
            daemon = QEDaemon.instance.daemon if QEDaemon.instance else None
            ours = what_identifies_us_in_logs(daemon.get_wallets().values() if daemon else [])
            key = log_sharing_key(self.config)
        except Exception:
            self.logger.exception('failed to collect what to remove from the logs')
            self._log_file_busy = False
            self.userNotify.emit('', _('Could not collect the log'))
            return

        def task():
            try:
                text = filter_log_for_sharing(read_recent_logs(self.config, max_size=self.MAX_SHARED_LOG_SIZE))
                self._logFileReady.emit(redact_log_text(text, key=key, **ours), '')
            except Exception as e:
                self.logger.exception('failed to collect the logs')
                self._logFileReady.emit('', repr(e))
        self.userNotify.emit('', _('Collecting the log...'))
        threading.Thread(target=task, daemon=True, name='log-file').start()

    def _on_log_file_ready(self, text: str, error: str):
        self._log_file_busy = False
        if error:
            self.userNotify.emit('', _('Could not collect the log') + f': {error}')
            return
        if not text:
            self.userNotify.emit('', _('The log is empty'))
            return
        try:
            if systemSdkVersion < 29:  # no MediaStore.Downloads: share the end of it as plain text instead
                end = text[-100_000:]
                self.doShare(end[end.find('\n') + 1:] if len(text) > len(end) else end, _('Electrum log'))
                return
            filename = f'electrum-log-{time.strftime("%Y%m%d-%H%M%S")}.txt'
            uri = _save_text_to_downloads(filename, text)
            self.userNotify.emit('', _('Saved to Downloads') + f': {filename}')
            _share_file(uri, _('Electrum log'))
        except Exception as e:
            self.logger.exception('failed to save the log file')
            self.userNotify.emit('', _('Could not save the log') + f': {e!r}')

    @pyqtSlot(result=bool)
    def isMaxBrightnessOnQrDisplayEnabled(self):
        return self.config.GUI_QML_SET_MAX_BRIGHTNESS_ON_QR_DISPLAY

    @pyqtSlot()
    def setMaxScreenBrightness(self):
        self._set_screen_brightness(1.0)

    @pyqtSlot()
    def resetScreenBrightness(self):
        self._set_screen_brightness(-1.0)

    def _set_screen_brightness(self, br: float) -> None:
        """br is the desired screen brightness, a value in the [0, 1] interval.
        A negative value, e.g. -1.0, means a "reset" back to the system preferred value.
        """
        if not self.isAndroid():
            return
        from android.runnable import run_on_ui_thread

        @run_on_ui_thread
        def set_br():
            window = jpythonActivity.getWindow()
            attrs = window.getAttributes()
            attrs.screenBrightness = br
            window.setAttributes(attrs)
        set_br()

    @pyqtSlot('QString')
    def textToClipboard(self, text):
        QGuiApplication.clipboard().setText(text)

    @pyqtSlot(result='QString')
    def clipboardToText(self):
        clip = QGuiApplication.clipboard()
        return clip.text() if clip.mimeData().hasText() else ''

    @pyqtSlot(str, result=QObject)
    def plugin(self, plugin_name):
        self.logger.debug(f'now {self._plugins.count()} plugins loaded')
        plugin = self._plugins.get(plugin_name)
        self.logger.debug(f'plugin with name {plugin_name} is {str(type(plugin))}')
        if plugin and hasattr(plugin, 'so'):
            return plugin.so
        else:
            self.logger.debug('None!')
            return None

    @pyqtProperty('QVariantList', notify=_dummy)
    def plugins(self):
        s = []
        for item in self._plugins.descriptions:
            s.append({
                'name': item,
                'fullname': self._plugins.descriptions[item].fullname,
                'enabled': bool(self._plugins.get(item))
                })

        return s

    @pyqtSlot(str, bool)
    def setPluginEnabled(self, plugin: str, enabled: bool):
        if enabled:
            self._plugins.enable(plugin)
            # note: all enabled plugins will receive this hook:
            run_hook('init_qml', self._app)
        else:
            self._plugins.disable(plugin)

    @pyqtSlot(str, result=bool)
    def isPluginEnabled(self, plugin: str):
        return bool(self._plugins.get(plugin))

    @pyqtSlot(result=bool)
    def isAndroid(self):
        return platform.is_android()

    @pyqtSlot(result='QVariantMap')
    def crashData(self):
        return {
            'traceback': self.get_traceback_info(*self.exc_args),
            'extra': self.get_additional_info(),
            'reportstring': self.get_report_string()
        }

    @pyqtSlot(object, object, object)
    def crash(self, e, text, tb):
        self.exc_args = (e, text, tb)  # for BaseCrashReporter
        self.showException.emit(self.crashData())

    @pyqtSlot(str)
    def sendReport(self, user_text: str):
        self._crash_user_text = user_text
        network = Network.get_instance()
        proxy = network.proxy

        def report_task():
            self.logger.debug('starting report_task')
            try:
                response = BaseCrashReporter.send_report(self, network.asyncio_loop, proxy)
            except Exception as e:
                self.logger.error('There was a problem with the automatic reporting', exc_info=e)
                self.sendingBugreportFailure.emit(_('There was a problem with the automatic reporting:') + '<br/>' +
                                        repr(e)[:120] + '<br/><br/>' +
                                        _("Please report this issue manually") +
                                        f' <a href="{constants.GIT_REPO_ISSUES_URL}">on GitHub</a>.')
            else:
                text = response.text
                if response.url:
                    text += f" You can track further progress on <a href='{response.url}'>GitHub</a>."
                self.sendingBugreportSuccess.emit(text)

        self.sendingBugreport.emit()
        threading.Thread(target=report_task, daemon=True).start()

    def _get_traceback_str_to_display(self) -> str:
        # The msg_box that shows the report uses rich_text=True, so
        # if traceback contains special HTML characters, e.g. '<',
        # they need to be escaped to avoid formatting issues.
        traceback_str = super()._get_traceback_str_to_display()
        return html.escape(traceback_str).replace('&#x27;', '&apos;')

    def get_user_description(self):
        return self._crash_user_text

    def get_wallet_type(self):
        wallet_types = Exception_Hook._INSTANCE.wallet_types_seen
        return ",".join(wallet_types)

    @pyqtSlot()
    def haptic(self):
        if not self.isAndroid():
            return
        jview.performHapticFeedback(jHfc.VIRTUAL_KEY)

    @pyqtProperty(bool, notify=secureWindowChanged)
    def secureWindow(self):
        return self._secureWindow

    @secureWindow.setter
    def secureWindow(self, secure):
        if not self.isAndroid():
            return
        if self.config.GUI_QML_ALWAYS_ALLOW_SCREENSHOTS:
            return
        if self._secureWindow != secure:
            jpythonActivity.setSecureWindow(secure)
            self._secureWindow = secure
            self.secureWindowChanged.emit()

    @pyqtSlot(result=bool)
    def enforcesEdgeToEdge(self) -> bool:
        if not self.isAndroid():
            return False
        return bool(systemSdkVersion >= 35)

    @profiler(min_threshold=0.02)
    def _getSystemBarHeight(self, bar_type: str) -> int:
        if not self.enforcesEdgeToEdge():
            return 0
        assert systemSdkVersion >= 30, \
            f"Android WindowInsets unavailable on {systemSdkVersion=}"
        try:
            root_insets = jview.getRootWindowInsets()
            window_insets_type = autoclass('android.view.WindowInsets$Type')

            if bar_type == 'status':
                ins = root_insets.getInsets(window_insets_type.statusBars())
            elif bar_type == 'navigation':
                ins = root_insets.getInsets(window_insets_type.navigationBars())
            else:
                raise ValueError(f"Invalid bar_type: {bar_type}")

            # Get the display metrics to convert pixels to dp
            display_metrics = jpythonActivity.getResources().getDisplayMetrics()
            density = display_metrics.density

            height = int(max(ins.bottom, ins.right, ins.left, ins.top, 0))
            if not height > 0:
                return 0

            # Convert from pixels to dp for QML
            height_dp = int(height / density)

            self.logger.debug(f"_getSystemBarHeight: {height=}, {height_dp=}, {bar_type=}")
            return max(0, height_dp)
        except Exception as e:
            self.logger.debug(f"{bar_type} fallback due to: {e!r}")
            return 0

    @pyqtSlot(result=int)
    def getStatusBarHeight(self) -> int:
        return self._getSystemBarHeight('status')

    @pyqtSlot(result=int)
    def getNavigationBarHeight(self) -> int:
        return self._getSystemBarHeight('navigation')

    @pyqtSlot(str, result=str)
    def escapeHtmlStr(self, rich_text: str):
        return html.escape(rich_text)


class ElectrumQmlApplication(QGuiApplication):

    _valid = True

    def __init__(self, args, *, config: 'SimpleConfig', daemon: 'Daemon', plugins: 'Plugins'):
        super().__init__(args)

        self.logger = get_logger(__name__)

        # TODO QT6 order of declaration is important now?
        qmlRegisterType(QEAmount, 'org.electrum', 1, 0, 'Amount')
        qmlRegisterType(QEBytes, 'org.electrum', 1, 0, 'Bytes')
        qmlRegisterType(QENewWalletWizard, 'org.electrum', 1, 0, 'QNewWalletWizard')
        qmlRegisterType(QETermsOfUseWizard, 'org.electrum', 1, 0, 'QTermsOfUseWizard')
        qmlRegisterType(QEServerConnectWizard, 'org.electrum', 1, 0, 'QServerConnectWizard')
        qmlRegisterType(QEFilterProxyModel, 'org.electrum', 1, 0, 'FilterProxyModel')
        qmlRegisterType(QSortFilterProxyModel, 'org.electrum', 1, 0, 'QSortFilterProxyModel')

        qmlRegisterType(QEWallet, 'org.electrum', 1, 0, 'Wallet')
        qmlRegisterType(QEBitcoin, 'org.electrum', 1, 0, 'Bitcoin')
        qmlRegisterType(QEQRParser, 'org.electrum', 1, 0, 'QRParser')
        qmlRegisterType(QEFX, 'org.electrum', 1, 0, 'FX')
        qmlRegisterType(QETxFinalizer, 'org.electrum', 1, 0, 'TxFinalizer')
        qmlRegisterType(QEPIResolver, 'org.electrum', 1, 0, 'PIResolver')
        qmlRegisterType(QEInvoice, 'org.electrum', 1, 0, 'Invoice')
        qmlRegisterType(QEInvoiceParser, 'org.electrum', 1, 0, 'InvoiceParser')
        qmlRegisterType(QEAddressDetails, 'org.electrum', 1, 0, 'AddressDetails')
        qmlRegisterType(QETxDetails, 'org.electrum', 1, 0, 'TxDetails')
        qmlRegisterType(QEChannelOpener, 'org.electrum', 1, 0, 'ChannelOpener')
        qmlRegisterType(QELnPaymentDetails, 'org.electrum', 1, 0, 'LnPaymentDetails')
        qmlRegisterType(QEChannelDetails, 'org.electrum', 1, 0, 'ChannelDetails')
        qmlRegisterType(QESwapHelper, 'org.electrum', 1, 0, 'SwapHelper')
        qmlRegisterType(QERequestDetails, 'org.electrum', 1, 0, 'RequestDetails')
        qmlRegisterType(QETxRbfFeeBumper, 'org.electrum', 1, 0, 'TxRbfFeeBumper')
        qmlRegisterType(QETxCpfpFeeBumper, 'org.electrum', 1, 0, 'TxCpfpFeeBumper')
        qmlRegisterType(QETxCanceller, 'org.electrum', 1, 0, 'TxCanceller')
        qmlRegisterType(QETxSweepFinalizer, 'org.electrum', 1, 0, 'SweepFinalizer')
        qmlRegisterType(QEBip39RecoveryListModel, 'org.electrum', 1, 0, 'Bip39RecoveryListModel')
        qmlRegisterType(FeeSlider, 'org.electrum', 1, 0, 'FeeSlider')
        # TODO QT6: these were declared as uncreatable, but that doesn't seem to work for pyqt6
        # qmlRegisterUncreatableType(QEAmount, 'org.electrum', 1, 0, 'Amount', 'Amount can only be used as property')
        # qmlRegisterUncreatableType(QENewWalletWizard, 'org.electrum', 1, 0, 'QNewWalletWizard', 'QNewWalletWizard can only be used as property')
        # qmlRegisterUncreatableType(QEServerConnectWizard, 'org.electrum', 1, 0, 'QServerConnectWizard', 'QServerConnectWizard can only be used as property')
        # qmlRegisterUncreatableType(QEFilterProxyModel, 'org.electrum', 1, 0, 'FilterProxyModel', 'FilterProxyModel can only be used as property')
        # qmlRegisterUncreatableType(QSortFilterProxyModel, 'org.electrum', 1, 0, 'QSortFilterProxyModel', 'QSortFilterProxyModel can only be used as property')

        self.engine = QQmlApplicationEngine(parent=self)
        break_qt_network()

        screensize = self.primaryScreen().size()

        qr_size = min(screensize.width(), screensize.height()) * 7/8
        self.qr_ip = QEQRImageProvider(qr_size)
        self.engine.addImageProvider('qrgen', self.qr_ip)
        self.qr_ip_h = QEQRImageProviderHelper(qr_size)

        # add a monospace font as we can't rely on device having one
        self.fixedFont = 'PT Mono'
        not_loaded = get_font_id('PTMono-Regular.ttf') < 0
        not_loaded = get_font_id('PTMono-Bold.ttf') < 0 and not_loaded
        if not_loaded:
            self.logger.warning('Could not load font PT Mono')
            self.fixedFont = 'Monospace' # hope for the best

        self.context = self.engine.rootContext()
        self.plugins = plugins
        self.config = QEConfig(config)
        self.network = QENetwork(daemon.network)
        self.daemon = QEDaemon(daemon, self.plugins)
        self.appController = QEAppController(self, self.plugins)
        self.maxAmount = QEAmount(is_max=True)
        self.biometrics = QEBiometrics(config=config, parent=self)
        self.context.setContextProperty('AppController', self.appController)
        self.context.setContextProperty('Config', self.config)
        self.context.setContextProperty('Network', self.network)
        self.context.setContextProperty('Daemon', self.daemon)
        self.context.setContextProperty('FixedFont', self.fixedFont)
        self.context.setContextProperty('MAX', self.maxAmount)
        self.context.setContextProperty('QRIP', self.qr_ip_h)
        self.context.setContextProperty('Biometrics', self.biometrics)
        self.context.setContextProperty('BUILD', {
            'electrum_version': version.ELECTRUM_VERSION,
            'protocol_version': f"[{version.PROTOCOL_VERSION_MIN}, {version.PROTOCOL_VERSION_MAX}]",
            'qt_version': QT_VERSION_STR,
            'pyqt_version': PYQT_VERSION_STR
        })
        self.context.setContextProperty('UI_UNIT_NAME', {
            "FEERATE_SAT_PER_VBYTE": electrum.util.UI_UNIT_NAME_FEERATE_SAT_PER_VBYTE,
            "FEERATE_SAT_PER_VB":    electrum.util.UI_UNIT_NAME_FEERATE_SAT_PER_VB,
            "FIXED_SAT":             electrum.util.UI_UNIT_NAME_FIXED_SAT,
            "TXSIZE_VBYTES":         electrum.util.UI_UNIT_NAME_TXSIZE_VBYTES,
            "MEMPOOL_MB":            electrum.util.UI_UNIT_NAME_MEMPOOL_MB,
        })

        self.plugins.load_plugin_by_name('trustedcoin')

        qInstallMessageHandler(self.message_handler)

        # get notified whether root QML document loads or not
        self.engine.objectCreated.connect(self.objectCreated)

    # slot is called after loading root QML. If object is None, it has failed.
    @pyqtSlot('QObject*', 'QUrl')
    def objectCreated(self, object, url):
        self.engine.objectCreated.disconnect(self.objectCreated)
        if object is None:
            self._valid = False
        else:
            self.appController.startup_finished()

    def message_handler(self, line, funct, file):
        # filter out common harmless messages
        if re.search('file:///.*TypeError: Cannot read property.*null$', file):
            return
        self.logger.warning(file)


class Exception_Hook(QObject, Logger):
    _report_exception = pyqtSignal(object, object, object)

    _INSTANCE = None  # type: Optional[Exception_Hook]  # singleton

    def __init__(self, *, slot):
        QObject.__init__(self)
        Logger.__init__(self)
        assert self._INSTANCE is None, "Exception_Hook is supposed to be a singleton"
        self.wallet_types_seen = set()  # type: Set[str]
        self.exception_ids_seen = set()  # type: Set[bytes]

        sys.excepthook = self.handler
        threading.excepthook = self.handler

        if slot:
            self._report_exception.connect(slot)
        EarlyExceptionsQueue.set_hook_as_ready()

    @classmethod
    def maybe_setup(cls, *, wallet: 'Abstract_Wallet' = None, slot=None) -> None:
        if not cls._INSTANCE:
            cls._INSTANCE = Exception_Hook(slot=slot)
        if wallet:
            cls._INSTANCE.wallet_types_seen.add(wallet.wallet_type)

    def handler(self, *exc_info):
        if len(exc_info) == 1:  # threading.excepthook passes a single ExceptHookArgs
            args = exc_info[0]
            exc_info = (args.exc_type, args.exc_value, args.exc_traceback)
        self.logger.error(f'exception caught by crash reporter {repr(exc_info[1])}', exc_info=exc_info)
        groupid_hash = BaseCrashReporter.get_traceback_groupid_hash(*exc_info)
        if groupid_hash in self.exception_ids_seen:
            return  # to avoid annoying the user, only show crash reporter once per exception groupid
        self.exception_ids_seen.add(groupid_hash)
        self._report_exception.emit(*exc_info)
