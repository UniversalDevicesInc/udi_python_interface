# PyISY 2 / 3 conversion guide

This file is the plugin-developer KB for moving a PG3 / eisy-ui Node Server from PyISY 2.x to PyISY 3.x. It is also written so a later session can paste it to an AI and convert one plugin.

`udi_interface` 3.5.0 can run with either major version. Un-updated plugins stay on PyISY 2.

## What stays the same

- Construct `ISY(self.poly)` and wait until `self.isy.valid` or `self.isy.unauthorized`.
- Credentials come only from PG3 (`getIsyInfo`). Never ask the user for IoX host or password.
- On eISY the password is a JWT, host is usually `127.0.0.1`, HTTPS port 443.
- `isy.cmd('/rest/...')` is unchanged. It does not use PyISY.
- Enable live events only when the plugin needs them. Do not start the stream during the first REST connect/scan.

```python
self.isy = ISY(self.poly)
while not (self.isy.valid or self.isy.unauthorized):
    time.sleep(...)
if self.isy.unauthorized:
    ...  # prompt Allow Unrestricted IoX Access
```

## Stay on PyISY 2

Use this for ELK, HomeKit Bridge, Matter Bridge, and any plugin that is not being converted yet.

`requirements.txt`:

```
udi_interface>=3.5.0
pyisy>=2.1.4,<3.0.0
```

Keep the current sync call:

```python
self.pyisy = self.isy.pyisy()
if self.pyisy.connected:
    ...
```

On PyISY 2, `isy.pyisy()` still returns the native connected client. ELK and HomeKit Bridge already pin `pyisy<3` and need no runtime changes.

Plugins that never listed `pyisy` still get PyISY 2 from `udi_interface`. `udi_interface` continues to require and install `pyisy >2.0, != 2.1.5, <3.0.0`. Do not drop that dependency, and do not raise the upper bound to 4. A fresh install of a plugin that lists only `udi_interface` must keep resolving PyISY 2.

## Switch with the sync shim

Use this when the plugin should keep threaded / blocking IoX code.

1. Keep `udi_interface>=3.5.0` in `requirements.txt`. Do **not** put `pyisy>=3.8,<4` in that same file: `udi_interface` still requires `pyisy<3`, and pip will refuse the install.

   After the normal `pip3 install -r requirements.txt`, upgrade PyISY in `install.sh`:

```
pip3 install 'pyisy>=3.8,<4' --user --upgrade --no-warn-script-location
```

PyISY 3.8 requires Python `>=3.11`.

2. Keep calling `self.isy.pyisy()`. The interface detects major version 3, starts a private asyncio loop, runs `await initialize()`, and returns a sync facade.

3. Existing sync call sites keep working: `connected`, `nodes`, `nodes.get_by_id()`, `for _, node in pyisy.nodes`, `node.status_events.subscribe(...)`, `node.turn_on()` / `turn_off()`, `auto_update = True/False`.

4. Drop the PyISY 2 eISY SOAP patch (`pyisy_eisy.py`). PyISY 3 authenticates with `aiohttp.encode_basic_auth`, which does not insert the JWT newlines that break PyISY 2 `base64.encodebytes()`. The shim prefers the websocket (`use_websocket=True`) and maps `auto_update` to `websocket.start()` / `stop()`.

5. On stop, `auto_update = False` still works. Optional: `self.pyisy.shutdown()`.

## Switch natively (asyncio)

Use this when the plugin already has an event loop (HomeKit HAP, Matter). Install PyISY 3 the same way as the shim: keep `udi_interface` on the default PyISY 2 requirements install, then upgrade `pyisy>=3.8,<4` in `install.sh`.

```python
self.pyisy = await self.isy.pyisy_async(use_websocket=True)
# later, when live status is needed:
self.pyisy.websocket.start()
# commands:
await node.turn_on()
await node.turn_off()
# stop:
self.pyisy.websocket.stop()
await self.pyisy.shutdown()
```

`pyisy_async()` requires PyISY 3 and a running loop. It initializes the client and does **not** start the event stream.

If the event stream is off, refresh a node after a command with `await node.update()`.

## Breaking API table

| PyISY 2 | PyISY 3 |
|---|---|
| `ISY(...)` constructor connects | `ISY(...)` then `await isy.initialize()` |
| Sync `requests` | asyncio + aiohttp |
| `node.turn_on()` returns immediately | `await node.turn_on()` |
| `node.update()` sync | `await node.update()` |
| `auto_update = True` starts SOAP stream | websocket: `websocket.start()` / `.stop()`; SOAP `auto_update` still exists if websocket is off |
| `node.dimmable` | `node.is_dimmable` (`dimmable` still works, logs a deprecation) |
| `tls_ver=1.2` | prefer `tls_ver="auto"`; `1.2` warns |
| No `verify_ssl` | `verify_ssl=False` for eISY self-signed certs |
| Stop: `auto_update = False` | `await isy.shutdown()` |

`isy.pyisy()` hides the initialize / coroutine differences when the shim is used. Native conversion must not.

## Current consumers

- **ELK:** sync, threaded, `status_events`, `auto_update`. Stays on PyISY 2 until converted. Shim first, native later. Live IoX events on 2.x still need `udi-poly-ELK/pyisy_eisy.py`.
- **HomeKit Bridge:** sync scan plus `turn_on` / `turn_off`. Stays on PyISY 2 until converted. HAP already has a loop, so native async is the better end state. 2.x still needs `homekit_bridge/pyisy_eisy.py` before `auto_update`.
- **Matter Bridge:** same ISY pattern as HomeKit. Pin `pyisy>=2.1.4,<3.0.0` until converted.
- **hue-emu:** constructs `pyisy.ISY(...)` itself, not `udi_interface.ISY.pyisy()`. The shim does not cover that path. Keep `pyisy<3` until that plugin is updated to go through the helper.

## AI conversion checklist

Paste this file plus the target plugin tree. Convert **one** plugin.

1. Read the plugin `requirements.txt`, controller `init_isy` / `isy_stop`, and every `pyisy` / `ISY` call site.
2. Choose one path:
   - stay on 2: leave the default `udi_interface` PyISY 2 install alone, or keep `pyisy>=2.1.4,<3.0.0`; change no IoX runtime code
   - shim: after `requirements.txt` install, upgrade to `pyisy>=3.8,<4` in `install.sh`; keep sync call sites; remove `pyisy_eisy` usage
   - native: same PyISY 3 upgrade; switch to `await isy.pyisy_async()`, `await` every command/update, start/stop websocket, `await shutdown()`
3. Keep the PG3 credential wait (`ISY(poly)`, `valid` / `unauthorized`). Do not add host/password custom params.
4. Do not change Notices, profile XML/NLS, or `addNode(..., rename=)` bool handling unless the conversion requires it.
5. Do not enable the event stream until live status is required.
6. If any `profile/**` or `template/**` file is untouched, do not bump `profile/version.txt`.
7. Update the plugin `CHANGELOG.md` `[Unreleased]` section. Do not cut a release unless asked.
8. Run the plugin tests if it has them. Smoke-test REST connect (`pyisy.connected` or native `connected`) and, if the plugin uses live status, one IoX node change.
9. Confirm an un-updated sibling plugin that still pins `pyisy<3` is unchanged.

Do not convert hue-emu by only bumping the pin. It calls PyISY 2 positional constructor arguments and expects a sync connect.
