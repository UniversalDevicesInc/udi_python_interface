"""Sync facade over asyncio PyISY 3.

Plugins that still call ``isy.pyisy()`` after pinning PyISY 3 get this
wrapper. It owns a private event-loop thread, runs ``await initialize()``,
and turns coroutine node methods into blocking calls.
"""

from __future__ import annotations

import asyncio
import inspect
import threading
from typing import Any, Callable, Optional


_PROXY_TYPES = frozenset({
    'ISY',
    'Nodes',
    'Node',
    'Group',
    'Folder',
    'EventEmitter',
    'Programs',
    'Variables',
    'NodeServers',
    'NetworkResources',
})


class PyISYSyncError(RuntimeError):
    """Raised when the PyISY 3 sync facade cannot start or run a call."""


class _LoopThread:
    """Daemon thread that runs one asyncio loop until stop()."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(
            target=self._run,
            name='udi-pyisy3-loop',
            daemon=True,
        )
        self._thread.start()
        if not self._ready.wait(timeout=10):
            raise PyISYSyncError('PyISY 3 event loop thread failed to start')

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.call_soon(self._ready.set)
        self.loop.run_forever()
        pending = asyncio.all_tasks(self.loop)
        for task in pending:
            task.cancel()
        if pending:
            self.loop.run_until_complete(
                asyncio.gather(*pending, return_exceptions=True)
            )
        self.loop.close()

    def run(self, coro, timeout: Optional[float] = 60):
        if not self.loop.is_running():
            raise PyISYSyncError('PyISY 3 event loop is not running')
        future = asyncio.run_coroutine_threadsafe(coro, self.loop)
        return future.result(timeout=timeout)

    def call(self, func: Callable, *args, timeout: Optional[float] = 30):
        """Run a sync callable on the loop thread and wait for it."""
        done = threading.Event()
        box: dict[str, Any] = {}

        def _inner() -> None:
            try:
                box['result'] = func(*args)
            except Exception as err:  # noqa: BLE001 — propagate to caller
                box['error'] = err
            finally:
                done.set()

        self.loop.call_soon_threadsafe(_inner)
        if not done.wait(timeout=timeout):
            raise PyISYSyncError('Timed out waiting for PyISY 3 loop callback')
        if 'error' in box:
            raise box['error']
        return box.get('result')

    def stop(self) -> None:
        if self.loop.is_running():
            self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(timeout=10)


_STREAM_ACTIVE = frozenset({
    'connected',
    'stream_syncing',
    'stream_initializing',
    'reconnecting',
    'start_updates',
    'stream_loaded',
})


def _wrap(value: Any, facade: 'SyncPyISY3') -> Any:
    if value is None or isinstance(value, (str, bytes, int, float, bool)):
        return value
    if isinstance(value, (dict, SyncProxy)):
        return value
    if inspect.iscoroutine(value):
        return facade._run(value)
    type_name = type(value).__name__
    if type_name in _PROXY_TYPES or hasattr(value, 'status_events') or hasattr(value, 'get_by_id'):
        return _make_proxy(value, facade)
    return value


class SyncProxy:
    """Attribute proxy that preserves ``type(obj).__name__`` for plugin filters."""

    def __init__(self, obj: Any, facade: 'SyncPyISY3') -> None:
        object.__setattr__(self, '_obj', obj)
        object.__setattr__(self, '_facade', facade)

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._obj, name)
        if callable(attr) and not isinstance(attr, type):
            def _call(*args, **kwargs):
                result = attr(*args, **kwargs)
                if inspect.iscoroutine(result):
                    result = self._facade._run(result)
                return _wrap(result, self._facade)
            return _call
        return _wrap(attr, self._facade)

    def __setattr__(self, name: str, value: Any) -> None:
        if name in ('_obj', '_facade'):
            object.__setattr__(self, name, value)
            return
        setattr(self._obj, name, value)

    def __getitem__(self, key: Any) -> Any:
        return _wrap(self._obj[key], self._facade)

    def __iter__(self):
        for item in self._obj:
            if isinstance(item, tuple) and len(item) == 2:
                yield (item[0], _wrap(item[1], self._facade))
            else:
                yield _wrap(item, self._facade)

    def __repr__(self) -> str:
        return repr(self._obj)

    def __str__(self) -> str:
        return str(self._obj)

    def __bool__(self) -> bool:
        return bool(self._obj)


_PROXY_CLASS_CACHE = {}


def _make_proxy(obj: Any, facade: 'SyncPyISY3') -> SyncProxy:
    # ELK / HomeKit skip folders with type(child).__name__.
    name = type(obj).__name__
    cls = _PROXY_CLASS_CACHE.get(name)
    if cls is None:
        cls = type(name, (SyncProxy,), {})
        _PROXY_CLASS_CACHE[name] = cls
    proxy = cls.__new__(cls)
    SyncProxy.__init__(proxy, obj, facade)
    return proxy


class SyncPyISY3:
    """Blocking stand-in for a connected PyISY 3 ``ISY`` instance."""

    def __init__(self, native: Any, loop_thread: _LoopThread, use_websocket: bool) -> None:
        self._isy = native
        self._loop_thread = loop_thread
        self._use_websocket = use_websocket
        self._closed = False

    def _run(self, coro, timeout: Optional[float] = 60):
        return self._loop_thread.run(coro, timeout=timeout)

    @property
    def connected(self) -> bool:
        return bool(getattr(self._isy, 'connected', False))

    @property
    def nodes(self):
        return _wrap(self._isy.nodes, self)

    @property
    def auto_update(self) -> bool:
        if self._use_websocket and getattr(self._isy, 'websocket', None) is not None:
            status = getattr(self._isy.websocket, 'status', None)
            # PyISY 3 ES_CONNECTED is the string 'connected' in recent releases;
            # also accept a boolean auto_update if websocket is unused.
            if status is None:
                return bool(getattr(self._isy, 'auto_update', False))
            return str(status).lower() in _STREAM_ACTIVE or status is True
        return bool(getattr(self._isy, 'auto_update', False))

    @auto_update.setter
    def auto_update(self, val: bool) -> None:
        want = bool(val)
        websocket = getattr(self._isy, 'websocket', None) if self._use_websocket else None
        if websocket is not None:
            if want:
                self._loop_thread.call(websocket.start)
            else:
                self._loop_thread.call(websocket.stop)
            return
        self._isy.auto_update = want

    def shutdown(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.auto_update = False
        except Exception:
            pass
        try:
            shutdown = getattr(self._isy, 'shutdown', None)
            if callable(shutdown):
                result = shutdown()
                if inspect.iscoroutine(result):
                    self._run(result)
        finally:
            self._loop_thread.stop()

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._isy, name)
        if callable(attr) and not isinstance(attr, type):
            def _call(*args, **kwargs):
                result = attr(*args, **kwargs)
                if inspect.iscoroutine(result):
                    result = self._run(result)
                return _wrap(result, self)
            return _call
        return _wrap(attr, self)


def connect_pyisy3_sync(
    pyisy_mod: Any,
    address: str,
    port: Any,
    username: str,
    password: str,
    use_https: bool,
    use_websocket: bool = True,
) -> SyncPyISY3:
    """Connect PyISY 3 on a private loop and return the sync facade."""
    loop_thread = _LoopThread()

    async def _connect():
        client = pyisy_mod.ISY(
            address=address,
            port=port,
            username=username,
            password=password,
            use_https=use_https,
            tls_ver='auto',
            webroot='',
            use_websocket=use_websocket,
            verify_ssl=False,
        )
        await client.initialize()
        return client

    try:
        native = loop_thread.run(_connect(), timeout=120)
    except Exception:
        loop_thread.stop()
        raise
    if native is None or not getattr(native, 'connected', False):
        try:
            loop_thread.stop()
        except Exception:
            pass
        raise PyISYSyncError('PyISY 3 failed to connect to the ISY')
    return SyncPyISY3(native, loop_thread, use_websocket=use_websocket)
