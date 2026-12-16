import datetime as dt
import time
import json
from copy import deepcopy
from operator import itemgetter
#from .polylogger import LOGGER
import logging

NLOGGER = logging.getLogger(__name__)
NLOGGER.setLevel("ERROR")

class Node(object):
    """
    Node Class for individual devices.
    """

    def __init__(self, poly, primary, address, name):
        try:
            self.poly = poly
            self.primary = primary # parent address
            self.address = address
            self.name = name
            self.polyConfig = None
            self.drivers = deepcopy(self.drivers)
            self.isPrimary = None
            self.config = None
            self.timeAdded = dt.datetime.now()
            self.enabled = None
            self.added = None
            self.private = None
            # Update driver value/uom from database
            self._updateDrivers(poly, address)
        except (KeyError) as err:
            NLOGGER.error('Error Creating node: {}'.format(err), exc_info=True)

    def __setitem__(self, name, value):
        self.__dict__[name] = value

    def _convertDrivers(self, drivers):
        return deepcopy(drivers)
        """
        if isinstance(drivers, list):
            newFormat = {}
            for driver in drivers:
                newFormat[driver['driver']] = {}
                newFormat[driver['driver']]['value'] = driver['value']
                newFormat[driver['driver']]['uom'] = driver['uom']
            return newFormat
        else:
            return deepcopy(drivers)
        """

    def updateDrivers(self, drivers):
        """
        Called by the interface when PG3 sends back stored node data from its
        database (via the getAll/config response). Only uom is synced — not
        value — because the stored value is stale (from the previous run) and
        should not suppress setDriver reports on startup. This function is
        only called during startup, not by query.
        """
        for drv in drivers:
            for d in self.drivers:
                if d['driver'] == drv['driver']:
                    d['uom'] = drv['uom']

    def _updateDrivers(self, poly, address, init=True):
        """
        Called during Node.__init__ to sync driver defaults from the PG3
        database before the node server's start() runs. Only uom is synced —
        not value — because the stored value is from the previous run. Leaving
        value at its class default ensures the first setDriver call after
        startup always reports to Polyglot, regardless of what the plugin sets.
        setDriver itself updates the in-memory value after each call, so
        subsequent duplicate values are correctly suppressed from that point on.
        This function is only called during startup, not by query.
        """
        db_drivers = poly.db_getNodeDrivers(address)
        try:
            for drv in db_drivers:
                for d in self.drivers:
                    if 'driver' in drv and d['driver'] == drv['driver']:
                        NLOGGER.debug(f"Update {address} default {d['driver']} uom to {drv['uom']}")
                        d['uom'] = drv['uom']
        except Exception as e:
            NLOGGER.error(f'Failed to update driver default values for node {address} of drv={drv}: {e}',exc_info=True)

    def getDriver(self, driver):
        """
        Get the driver value
        """
        for dv in self.drivers:
            NLOGGER.debug('{}:{} {} - {} :: getting dv {}'.format(self.address, self.name, dv['driver'], dv['value'], driver))
            if dv['driver'] == driver:
                return dv['value']

        return None

    def setDriver(self, driver, value, report=True, force=False, uom=None, text=None):
        """ Update the driver's value and when report=True, update the ISY """
        changed = False

        drv = next((item for (item,d) in enumerate(self.drivers) if d['driver'] == driver), None)
        if drv == None:
            NLOGGER.error('{}:{} Invalid driver: {}'.format(self.address,self.name,driver))
            return

        if uom != None and self.drivers[drv]['uom'] != uom:
            self.drivers[drv]['uom'] = uom
            changed = True

        if self.drivers[drv]['value'] != value:
            self.drivers[drv]['value'] = value
            changed = True

        if text != None and self.drivers[drv].get('text') != text:
            self.drivers[drv]['text'] = text
            changed = True

        if report and (changed or force):
            NLOGGER.debug('{}:{} Reporting set {} to {} to Polyglot'.format(self.address, self.name, driver, value))
            self.reportDriver(driver, force)
        else:
            NLOGGER.debug('{}:{} No change in {}\'s value'.format(self.address, self.name, driver))

        return changed

    def reportDriver(self, driver, force):
        """ Send existing driver value to ISY """
        drv = next((item for (item,d) in enumerate(self.drivers) if d['driver'] == driver), None)
        if drv is not None:
            message = {
                'set': [{
                    'address': self.address,
                    'driver': self.drivers[drv]['driver'],
                    'value': str(self.drivers[drv]['value']),
                    'uom': self.drivers[drv]['uom'],
                    'text': self.drivers[drv].get('text')
                }]
            }
            NLOGGER.debug('Updating value to {}'.format(self.drivers[drv]['value']))
            self.poly.send(message, 'status')

    def reportDrivers(self):
        NLOGGER.info('Updating All Drivers to ISY for {}({})'.format(
            self.name, self.address))

        if self.drivers:
            message = {'set': []}
            for driver in self.drivers:
                message['set'].append(
                    {
                        'address': self.address,
                        'driver': driver['driver'],
                        'value': driver['value'],
                        'uom': driver['uom'],
                        'text': driver.get('text')
                    })
            self.poly.send(message, 'status')
        else:
            NLOGGER.debug('There are no drivers to report on {}({})'.format(
            self.name, self.address))

    def query(self):
        self.reportDrivers()

    def status(self):
        self.reportDrivers()

    def rename(self, newname):
        message = {
                'renamenode': [{
                    'address': self.address,
                    'name': newname
                    }]
        }

        self.poly.send(message, 'command')
        self.name = newname

    def reportCmd(self, command, value=None, uom=None):
        message = {
            'command': [{
                'address': self.address,
                'cmd': command
            }]
        }
        if value is not None and uom is not None:
            message['command'][0]['value'] = str(value)
            message['command'][0]['uom'] = uom
        self.poly.send(message, 'command')

    def runCmd(self, command):
        """ Execute the function attached to the command """
        if 'cmd' in command:
            if command['cmd'] in self.commands:
                fun = self.commands[command['cmd']]
                fun(self, command)
            else:
                NLOGGER.error('node {} command {} not defined'.format(self.address,command['cmd']))
        elif 'success' in command:
            if not command['success']:
                NLOGGER.error('Command message failed for node {}: {}'.format(self.address,command))

        else:
            NLOGGER.error('Invalid command message for node {}: {}'.format(self.address,command))


    def start(self):
        pass

    def toJSON(self):
        NLOGGER.debug(json.dumps(self.__dict__))

    def __rep__(self):
        return self.toJSON()

    id = ''
    commands = {}
    drivers = []
    sends = {}
    hint = [0, 0, 0, 0]
    private = None

