from .keepkeylib.keepkeylib.client import proto, BaseClient, ProtocolMixin
from .clientbase import KeepKeyClientBase


class KeepKeyClient(KeepKeyClientBase, ProtocolMixin, BaseClient):
    def __init__(self, device, plugin):
        # Not ProtocolMixin.__init__, which talks to the device: pair() does that, with the transport it
        # gets when the device is first used.
        BaseClient.__init__(self, None)
        KeepKeyClientBase.__init__(self, device, plugin, proto)

    def recovery_device(self, *args):
        ProtocolMixin.recovery_device(self, False, *args)


KeepKeyClientBase.wrap_methods(KeepKeyClient)
