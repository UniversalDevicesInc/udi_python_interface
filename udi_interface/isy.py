#from .polylogger import LOGGER
import urllib3
import logging
import requests

ILOGGER = logging.getLogger(__name__)
ILOGGER.setLevel("ERROR")

# requests.get() with verify=False creates a warning. InsecureRequestWarning: Unverified HTTPS request is being made to host '127.0.0.1'.
# We use a self-signed, so we don't care. Disable the warning.
urllib3.disable_warnings()

_PYISY = None
_CONSTANTS = None
_PYISY_MAJOR = None


def _load_pyisy():
    """Import PyISY on first ISY use. udi_interface still depends on pyisy."""
    global _PYISY, _CONSTANTS, _PYISY_MAJOR
    if _PYISY is not None:
        return _PYISY, _CONSTANTS, _PYISY_MAJOR
    try:
        import pyisy as pyisy_mod
        from pyisy import constants as pyisy_constants
    except ImportError as err:
        raise ImportError(
            'pyisy is required for ISY access. It is installed with udi_interface; '
            'reinstall plugin requirements if the import failed.'
        ) from err
    version = getattr(pyisy_mod, '__version__', None)
    if not version:
        try:
            from importlib.metadata import version as pkg_version
            version = pkg_version('pyisy')
        except Exception:
            version = '0'
    try:
        major = int(str(version).split('.', 1)[0])
    except (TypeError, ValueError):
        major = 0
    _PYISY = pyisy_mod
    _CONSTANTS = pyisy_constants
    _PYISY_MAJOR = major
    return _PYISY, _CONSTANTS, _PYISY_MAJOR


def pyisy_major():
    """Return the installed PyISY major version (2 or 3)."""
    return _load_pyisy()[2]


class ISY(object):

    def __init__(self, poly):
        self.poly = poly
        self.valid = False
        self.unauthorized = False
        self._isy_ip = ''
        self._isy_port = 80
        self._isy_user = ''
        self._isy_pass = ''
        self._isy_https = False
        self._pyisy_client = None
        _, constants, _ = _load_pyisy()
        self.constants = constants

        """
        self.poly.onIsyInfo(self._info) #listen for info response
        """
        self.poly.subscribe(self.poly.ISY, self._info)

        message = {'getIsyInfo': {}}
        ILOGGER.debug('ISYINFO: sending {} to PG3 core'.format(message))
        self.poly.send(message, 'system')


    def _info(self, info):
        if info is not None:
            ILOGGER.info('ISYINFO: Got ISY data from PG3')
            self._isy_ip = info['isy_ip_address']
            self._isy_user = info['isy_username']
            self._isy_pass = info['isy_password']
            self._isy_port = info['isy_port']
            if info['isy_https'] == 1:
                self._isy_https = True
            self.valid = True
        else:
            self.unauthorized = True
            ILOGGER.error('Access to ISY is not authorized. To allow node server to access ISY directly, go to the node server configuration and click Allow Unrestricted ISY Access by Node Server')

    # Send command to ISY and get response
    def cmd(self, command):
        results = None

        if self.unauthorized:
            raise PermissionError('Access to ISY is not authorized')

        if not self.valid:
            raise RuntimeError('ISY info not available')

        if self._isy_https:
            isy_cmd = 'https://' + self._isy_ip + ':' + str(self._isy_port) + command
        else:
            isy_cmd = 'http://' + self._isy_ip + ':' + str(self._isy_port) + command

        try:
            # If using eisy-ui, it is a self signed, so we need to have verify=False
            c = requests.get(isy_cmd, auth=(self._isy_user, self._isy_pass), verify=False)
            results = c.text
            c.close()
        except Exception as e:
            ILOGGER.error('Requests failed: {}'.format(e))

        return results

    def _require_credentials(self):
        if self.unauthorized:
            raise PermissionError('Access to ISY is not authorized')
        if not self.valid:
            raise RuntimeError('ISY info not available')

    def pyisy(self):
        """Return a sync PyISY client.

        PyISY 2: native connected client (unchanged).
        PyISY 3: sync facade over the asyncio client.
        """
        self._require_credentials()
        pyisy_mod, _, major = _load_pyisy()

        if major >= 3:
            from .pyisy_sync import connect_pyisy3_sync
            try:
                client = connect_pyisy3_sync(
                    pyisy_mod,
                    address=self._isy_ip,
                    port=self._isy_port,
                    username=self._isy_user,
                    password=self._isy_pass,
                    use_https=self._isy_https,
                    use_websocket=True,
                )
                self._pyisy_client = client
                return client
            except Exception as err:
                ILOGGER.error('Failed to connect to the ISY: {}'.format(err))
                return None

        try:
            isy = pyisy_mod.ISY(address=self._isy_ip,
                            port=self._isy_port,
                            username=self._isy_user,
                            password=self._isy_pass,
                            use_https=self._isy_https,
                            tls_ver=1.2,
                            webroot="")
            return isy
        except ValueError as err:
            ILOGGER.error('Failed to connect to the ISY: {}'.format(err))

        return None

    async def pyisy_async(self, use_websocket=True):
        """Return a native PyISY 3 client after ``await initialize()``.

        Requires PyISY 3 and a running asyncio loop. Does not start the
        event stream; the caller enables websocket / auto_update when live
        status is needed.
        """
        self._require_credentials()
        pyisy_mod, _, major = _load_pyisy()
        if major < 3:
            raise RuntimeError(
                'isy.pyisy_async() requires PyISY 3. Upgrade pyisy to >=3.8,<4 after install, or keep using isy.pyisy() with PyISY 2.'
            )
        client = pyisy_mod.ISY(
            address=self._isy_ip,
            port=self._isy_port,
            username=self._isy_user,
            password=self._isy_pass,
            use_https=self._isy_https,
            tls_ver='auto',
            webroot='',
            use_websocket=use_websocket,
            verify_ssl=False,
        )
        await client.initialize()
        self._pyisy_client = client
        return client
