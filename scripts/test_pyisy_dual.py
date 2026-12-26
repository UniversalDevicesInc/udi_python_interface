"""Mocked tests for udi_interface PyISY 2/3 dual support."""

import asyncio
import importlib.util
import sys
import types
import unittest
from pathlib import Path

# Load helper modules without importing udi_interface/__init__.py
# (that path needs MQTT / PG3INIT).
_PKG = Path(__file__).resolve().parents[1] / 'udi_interface'


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, _PKG / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# pyisy_sync is imported as a sibling by isy.py via relative import, so
# register a tiny package first.
_pkg = types.ModuleType('udi_interface')
_pkg.__path__ = [str(_PKG)]
sys.modules.setdefault('udi_interface', _pkg)
pyisy_sync = _load('udi_interface.pyisy_sync', 'pyisy_sync.py')
isy_mod = _load('udi_interface.isy', 'isy.py')
connect_pyisy3_sync = pyisy_sync.connect_pyisy3_sync


class FakePoly:
    ISY = 'ISY'

    def __init__(self):
        self.handlers = {}

    def subscribe(self, event, handler):
        self.handlers[event] = handler

    def send(self, message, topic):
        self.last = (message, topic)

    def authorize(self, helper):
        helper._info({
            'isy_ip_address': '127.0.0.1',
            'isy_username': 'admin',
            'isy_password': 'token',
            'isy_port': 443,
            'isy_https': 1,
        })


class FakeNode:
    def __init__(self):
        self.address = '1'
        self.name = 'Lamp'
        self.status = 255
        self.status_events = FakeEmitter()
        self.turned_on = False

    async def turn_on(self, val=None):
        self.turned_on = True
        self.status = 255 if val is None else val
        return True


class FakeFolder:
    pass


class FakeEmitter:
    def __init__(self):
        self.callback = None

    def subscribe(self, callback):
        self.callback = callback
        return callback


class FakeNodes:
    def __init__(self, node):
        self._node = node

    def __iter__(self):
        yield ('Lamp', self._node)
        yield ('Folder', FakeFolder())

    def __getitem__(self, key):
        return self._node

    def get_by_id(self, address):
        return self._node


class FakeWebsocket:
    def __init__(self):
        self.status = 'not_started'
        self.started = False

    def start(self):
        self.started = True
        self.status = 'connected'

    def stop(self):
        self.started = False
        self.status = 'disconnected'


class FakePyISY3:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.connected = False
        self.nodes = None
        self.websocket = FakeWebsocket() if kwargs.get('use_websocket') else None
        self.auto_update = False
        self._node = FakeNode()

    async def initialize(self):
        self.connected = True
        self.nodes = FakeNodes(self._node)

    async def shutdown(self):
        self.connected = False


class FakePyISY2:
    last_kwargs = None

    def __init__(self, **kwargs):
        FakePyISY2.last_kwargs = kwargs
        self.connected = True
        self.nodes = FakeNodes(FakeNode())
        self.auto_update = False


def _install_fake_pyisy(major):
    module = types.ModuleType('pyisy')
    module.__version__ = '{}.0.0'.format(major)
    constants = types.ModuleType('pyisy.constants')
    constants.ISY_VALUE_UNKNOWN = float('inf')
    if major >= 3:
        module.ISY = FakePyISY3
    else:
        module.ISY = FakePyISY2
    sys.modules['pyisy'] = module
    sys.modules['pyisy.constants'] = constants
    isy_mod._PYISY = None
    isy_mod._CONSTANTS = None
    isy_mod._PYISY_MAJOR = None
    return module


class TestPyISYDual(unittest.TestCase):

    def tearDown(self):
        isy_mod._PYISY = None
        isy_mod._CONSTANTS = None
        isy_mod._PYISY_MAJOR = None

    def _helper(self):
        poly = FakePoly()
        helper = isy_mod.ISY(poly)
        poly.authorize(helper)
        return helper

    def test_lazy_import_helper_detects_major(self):
        _install_fake_pyisy(2)
        self.assertEqual(isy_mod.pyisy_major(), 2)
        _install_fake_pyisy(3)
        self.assertEqual(isy_mod.pyisy_major(), 3)

    def test_v2_pyisy_uses_sync_constructor(self):
        _install_fake_pyisy(2)
        helper = self._helper()
        client = helper.pyisy()
        self.assertTrue(client.connected)
        self.assertEqual(FakePyISY2.last_kwargs['tls_ver'], 1.2)
        self.assertEqual(FakePyISY2.last_kwargs['address'], '127.0.0.1')
        self.assertNotIn('use_websocket', FakePyISY2.last_kwargs)

    def test_pyisy_async_refuses_v2(self):
        _install_fake_pyisy(2)
        helper = self._helper()

        async def _run():
            await helper.pyisy_async()

        with self.assertRaises(RuntimeError):
            asyncio.run(_run())

    def test_v3_sync_facade_connect_and_command(self):
        _install_fake_pyisy(3)
        helper = self._helper()
        client = helper.pyisy()
        try:
            self.assertTrue(client.connected)
            node = client.nodes.get_by_id('1')
            self.assertEqual(type(node).__name__, 'FakeNode')
            names = [type(child).__name__ for _, child in client.nodes]
            self.assertIn('FakeFolder', names)
            self.assertTrue(node.turn_on())
            self.assertTrue(node._obj.turned_on)
            seen = []
            node.status_events.subscribe(lambda event: seen.append(event))
            node._obj.status_events.callback({'address': '1', 'status': 0})
            self.assertEqual(seen[0]['status'], 0)
            client.auto_update = True
            self.assertTrue(client.auto_update)
            client.auto_update = False
            self.assertFalse(client.auto_update)
        finally:
            client.shutdown()

    def test_v3_native_async(self):
        _install_fake_pyisy(3)
        helper = self._helper()

        async def _run():
            client = await helper.pyisy_async(use_websocket=True)
            self.assertTrue(client.connected)
            self.assertIsInstance(client, FakePyISY3)
            self.assertTrue(client.kwargs['use_websocket'])
            self.assertFalse(client.kwargs['verify_ssl'])
            await client.shutdown()

        asyncio.run(_run())

    def test_connect_helper_requires_initialize(self):
        fake = _install_fake_pyisy(3)
        client = connect_pyisy3_sync(
            fake, '127.0.0.1', 443, 'admin', 'token', True
        )
        try:
            self.assertTrue(client.connected)
        finally:
            client.shutdown()


if __name__ == '__main__':
    unittest.main()
