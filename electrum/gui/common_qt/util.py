import queue
import sys
from contextlib import contextmanager
from functools import wraps
from typing import Optional, NamedTuple, Callable, Iterator, Tuple, Union, TYPE_CHECKING
import os.path

from PyQt6 import QtGui, sip
from PyQt6.QtCore import Qt, QThread, QObject, pyqtSignal
from PyQt6.QtGui import QColor, QPen, QPaintDevice, QFontDatabase, QImage
import qrcode
import qrcode.exceptions

from electrum.bcur import UREncoder, UR_TYPE_CRYPTO_PSBT
from electrum.i18n import _
from electrum.logging import Logger, get_logger
from electrum.util import EventListener, event_listener

if TYPE_CHECKING:
    from electrum.transaction import Transaction
    from electrum.simple_config import SimpleConfig

_logger = get_logger(__name__)

_cached_font_ids: dict[str, int] = {}


@contextmanager
def ignore_if_destroyed(qobj: QObject) -> Iterator[None]:
    """
    Objects owned by qt (e.g. a child of a dialog) or by QML are destroyed as soon as the user
    closes the dialog, while threads and tasks may still hold a reference to the python wrapper,
    and writing a property or emitting a signal on it then raises RuntimeError.
    Any other RuntimeError is re-raised.
    """
    try:
        yield
    except RuntimeError:
        if not sip.isdeleted(qobj):
            raise
        _logger.debug(f'{type(qobj).__name__} has been destroyed, ignoring')


def get_font_id(filename: str) -> int:
    font_id = _cached_font_ids.get(filename)
    if font_id is not None:
        return font_id
    # font_id will be negative on error
    font_id = QFontDatabase.addApplicationFont(
        os.path.join(os.path.dirname(__file__), '..', 'fonts', filename)
    )
    _cached_font_ids[filename] = font_id
    return font_id


def draw_qr(
    *,
    qr: Optional[qrcode.main.QRCode],
    paint_device: QPaintDevice,  # target to paint on
    is_enabled: bool = True,
    min_boxsize: int = 2,  # min size in pixels of single black/white unit box of the qr code
) -> None:
    """Draw 'qr' onto 'paint_device'.
    - qr.box_size is ignored. We will calculate our own boxsize to fill the whole size of paint_device.
    - qr.border is respected.
    """
    black = QColor(0, 0, 0, 255)
    grey = QColor(196, 196, 196, 255)
    white = QColor(255, 255, 255, 255)
    black_pen = QPen(black) if is_enabled else QPen(grey)
    black_pen.setJoinStyle(Qt.PenJoinStyle.MiterJoin)

    if not qr:
        qp = QtGui.QPainter()
        qp.begin(paint_device)
        qp.setBrush(white)
        qp.setPen(white)
        r = qp.viewport()
        qp.drawRect(0, 0, r.width(), r.height())
        qp.end()
        return

    # note: next line can raise qrcode.exceptions.DataOverflowError (or ValueError)
    matrix = qr.get_matrix()  # includes qr.border
    k = len(matrix)
    qp = QtGui.QPainter()
    qp.begin(paint_device)
    r = qp.viewport()
    framesize = min(r.width(), r.height())
    boxsize = int(framesize / k)
    if boxsize < min_boxsize:
        # The amount of data is still within what can fit into a QR code,
        # however we don't have enough pixels to draw it.
        qp.setBrush(white)
        qp.setPen(white)
        qp.drawRect(0, 0, r.width(), r.height())
        qp.setBrush(black)
        qp.setPen(black)
        qp.drawText(0, 20, _("Cannot draw QR code") + ":")
        qp.drawText(0, 40, _("Not enough space available."))
        qp.end()
        return
    size = k * boxsize
    left = (framesize - size) / 2
    top = (framesize - size) / 2
    # Draw white background with margin
    qp.setBrush(white)
    qp.setPen(white)
    qp.drawRect(0, 0, framesize, framesize)
    # Draw qr code
    qp.setBrush(black if is_enabled else grey)
    qp.setPen(black_pen)
    for r in range(k):
        for c in range(k):
            if matrix[r][c]:
                qp.drawRect(
                    int(left + c * boxsize), int(top + r * boxsize),
                    boxsize - 1, boxsize - 1)
    qp.end()


def paintQR(data) -> Optional[QImage]:
    if not data:
        return None

    # Create QR code
    qr = qrcode.QRCode()
    qr.add_data(data)

    # Create a QImage to draw on
    matrix = qr.get_matrix()
    k = len(matrix)
    boxsize = 5
    size = k * boxsize

    # Create the image with appropriate size
    base_img = QImage(size, size, QImage.Format.Format_ARGB32)

    # Use draw_qr to paint on the image
    draw_qr(
        qr=qr,
        paint_device=base_img,
        is_enabled=True,
        min_boxsize=boxsize
    )

    return base_img


class TaskThread(QThread, Logger):
    """Thread that runs background tasks.  Callbacks are guaranteed
    to happen in the context of its parent."""

    class Task(NamedTuple):
        task: Callable
        cb_success: Optional[Callable]
        cb_done: Optional[Callable]
        cb_error: Optional[Callable]
        cancel: Optional[Callable] = None

    doneSig = pyqtSignal(object, object, object)

    def __init__(self, parent, on_error=None):
        QThread.__init__(self, parent)
        Logger.__init__(self)
        self.on_error = on_error
        self.tasks = queue.Queue()
        self._cur_task = None  # type: Optional[TaskThread.Task]
        self._stopping = False
        self.doneSig.connect(self.on_done)
        self.start()

    def add(self, task, on_success=None, on_done=None, on_error=None, *, cancel=None):
        if self._stopping:
            self.logger.warning(f"stopping or already stopped but tried to add new task.")
            return
        on_error = on_error or self.on_error
        task_ = TaskThread.Task(task, on_success, on_done, on_error, cancel=cancel)
        self.tasks.put(task_)

    def run(self):
        while True:
            if self._stopping:
                break
            task = self.tasks.get()  # type: TaskThread.Task
            self._cur_task = task
            if not task or self._stopping:
                break
            try:
                result = task.task()
                self.doneSig.emit(result, task.cb_done, task.cb_success)
            except BaseException:
                self.doneSig.emit(sys.exc_info(), task.cb_done, task.cb_error)

    def on_done(self, result, cb_done, cb_result):
        # This runs in the parent's thread.
        if cb_done:
            cb_done()
        if cb_result:
            cb_result(result)

    def stop(self):
        self._stopping = True
        # try to cancel currently running task now.
        # if the task does not implement "cancel", we will have to wait until it finishes.
        task = self._cur_task
        if task and task.cancel:
            task.cancel()
        # cancel the remaining tasks in the queue
        while True:
            try:
                task = self.tasks.get_nowait()
            except queue.Empty:
                break
            if task and task.cancel:
                task.cancel()
        self.tasks.put(None)  # in case the thread is still waiting on the queue
        self.exit()
        self.wait()


class QtEventListener(EventListener):
    qt_callback_signal = pyqtSignal(tuple)

    def register_callbacks(self):
        self.qt_callback_signal.connect(self.on_qt_callback_signal)
        EventListener.register_callbacks(self)

    def unregister_callbacks(self):
        try:
            self.qt_callback_signal.disconnect()
        except (RuntimeError, TypeError):  # wrapped Qt object might be deleted
            # "TypeError: disconnect() failed between 'qt_callback_signal' and all its connections"
            pass
        EventListener.unregister_callbacks(self)

    def on_qt_callback_signal(self, args):
        func = args[0]
        return func(self, *args[1:])


# decorator for members of the QtEventListener class
def qt_event_listener(func):
    func = event_listener(func)

    @wraps(func)
    def decorator(self, *args):
        # runs in the asyncio thread. The GUI thread might have destroyed us after
        # trigger_callback picked up this callback, even if we got unregistered first.
        with ignore_if_destroyed(self):
            self.qt_callback_signal.emit((func,) + args)
    return decorator


def break_qt_network() -> None:
    """Poor man's attempt at disabling Qt's networking functionality at runtime.

    If Qt managed to make network requests, those would use its own SSL cert store,
    would not go through the user-configured proxy, etc.
    """
    try:
        import PyQt6.QtNetwork
    except ImportError as e:
        _logger.debug("QtNetwork module not available? No need to runtime-disable it then.")
        return
    from PyQt6.QtNetwork import QNetworkProxy
    proxy = QNetworkProxy()
    # FIXME localhost as destination seems to be exempt from the proxy, so this approach still
    #  lets through network requests to localhost. This is not intended but accepted for now.
    proxy.setType(QNetworkProxy.ProxyType.Socks5Proxy)
    proxy.setHostName("127.0.0.1")
    proxy.setPort(1)
    # Remove all proxy capabilities, so QtNetwork requests
    # fail back before even trying to connect to the proxy:
    proxy.setCapabilities(QNetworkProxy.Capability(0))
    QNetworkProxy.setApplicationProxy(proxy)


def data_fits_qr(data: str, *, error_correction: int, max_version: int = 40) -> bool:
    """Returns whether data fits into a single QR code, of at most max_version."""
    qr = qrcode.QRCode(error_correction=error_correction)
    qr.add_data(data)
    try:
        version = qr.best_fit()
    except (ValueError, qrcode.exceptions.DataOverflowError):
        return False
    return version <= max_version


def tx_to_qr_data(
    tx: 'Transaction', *,
    config: 'SimpleConfig',
    error_correction: int,
    max_version: int = 40,
) -> Tuple[Union[str, UREncoder], bool]:
    if tx.is_complete():
        # Show a final tx as hex network tx if possible (must fit a single QR). Otherwise, as UR-PSBT.
        tx_hex = tx.serialize().upper()
        if data_fits_qr(tx_hex, error_correction=error_correction, max_version=max_version):
            return tx_hex, False
    # animated QR code
    psbt, data_stripped = tx.to_ur_psbt()
    ur_encoder = UREncoder(UR_TYPE_CRYPTO_PSBT, psbt, max_fragment_len=config.GUI_UR_MAX_FRAGMENT_LEN)
    return ur_encoder, data_stripped
