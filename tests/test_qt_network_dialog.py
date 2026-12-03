import gc
import locale
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from PyQt6 import sip
from PyQt6.QtCore import QCoreApplication, QEvent
from PyQt6.QtWidgets import QApplication, QWidget

from electrum.gui.qt.network_dialog import ServerWidget
from electrum.simple_config import SimpleConfig
from electrum.util import callback_mgr


class TestServerWidgetCallbacks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        saved_locale = locale.setlocale(locale.LC_ALL)
        cls.app = QApplication(['test', '-platform', 'offscreen'])
        locale.setlocale(locale.LC_ALL, saved_locale)
        cls.addClassCleanup(sip.delete, cls.app)

    def setUp(self):
        super().setUp()
        directory = tempfile.TemporaryDirectory(prefix='electrum-network-dialog-')
        self.addCleanup(directory.cleanup)
        self.network = Mock()
        self.network.config = SimpleConfig({'electrum_path': directory.name})
        self.network.get_blockchains.return_value = {}
        self.network.get_disconnected_server_addrs.return_value = []
        self.network._was_started = False
        self.callback_count = callback_mgr.count_all_callbacks()
        self.parent = QWidget()
        self.widget = ServerWidget(self.network, self.parent)
        self.addCleanup(self.delete_widgets)
        self.errors = []
        # Exceptions escaping a Qt slot go to sys.excepthook instead of its caller.
        self.enterContext(patch.object(sys, 'excepthook', self.on_exception))

    def on_exception(self, exc_type, exc, traceback):
        self.errors.append((exc_type, str(exc)))

    def delete_widgets(self):
        if self.parent is not None and not sip.isdeleted(self.parent):
            sip.delete(self.parent)
        if not sip.isdeleted(self.widget):
            sip.delete(self.widget)
        QCoreApplication.sendPostedEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete.value)
        self.assertEqual(self.callback_count, callback_mgr.count_all_callbacks())

    def queue_network_update(self):
        # Like the network thread, emit from outside the Qt thread. Waiting for
        # the worker leaves the Qt callback queued until processEvents below.
        with ThreadPoolExecutor(max_workers=1) as executor:
            executor.submit(self.widget.on_event_network_updated).result(timeout=5)

    def test_live_network_update(self):
        self.network.get_blockchains.reset_mock()
        self.queue_network_update()
        self.network.get_blockchains.assert_not_called()
        self.app.processEvents()
        self.network.get_blockchains.assert_called_once_with()
        self.assertEqual(2, self.widget.nodes_list_widget.topLevelItemCount())
        self.assertEqual([], self.errors)

    def test_parent_collected_during_network_update(self):
        # A closed wizard page can be collected while its child's callback is
        # running: a Python reference to the child does not keep its Qt parent alive.
        if gc.isenabled():
            gc.disable()
            self.addCleanup(gc.enable)
        self.parent.cycle = self.parent
        self.parent = None

        def collect_parent():
            self.assertFalse(sip.isdeleted(self.widget.nodes_list_widget))
            gc.collect()
            self.assertTrue(sip.isdeleted(self.widget.nodes_list_widget))
            return {}

        # NodesListWidget.update has already called clear() when it queries
        # the network. Collecting here reproduces #8929 at addTopLevelItem().
        self.network.get_blockchains.side_effect = collect_parent
        self.queue_network_update()
        self.app.processEvents()
        self.assertTrue(sip.isdeleted(self.widget))
        self.assertEqual([], self.errors)

    def test_network_update_after_parent_deleted(self):
        sip.delete(self.parent)
        self.queue_network_update()
        self.app.processEvents()
        self.assertEqual([], self.errors)

    def test_parent_deleted_before_queued_update(self):
        self.queue_network_update()
        sip.delete(self.parent)
        self.app.processEvents()
        self.assertEqual([], self.errors)

    def test_live_callback_runtime_error_is_not_suppressed(self):
        self.network.get_blockchains.side_effect = RuntimeError('network query failed')
        self.queue_network_update()
        self.app.processEvents()
        self.assertEqual([(RuntimeError, 'network query failed')], self.errors)

    def test_deleted_child_of_live_listener_is_not_suppressed(self):
        sip.delete(self.widget.nodes_list_widget)
        self.queue_network_update()
        self.app.processEvents()
        self.assertFalse(sip.isdeleted(self.widget))
        self.assertEqual([
            (RuntimeError, 'wrapped C/C++ object of type NodesListWidget has been deleted'),
        ], self.errors)
