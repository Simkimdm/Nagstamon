# -*- encoding: utf-8; py-indent-offset: 4 -*-
#
# Zabbix.py based on Checkmk Multisite.py
import base64
import copy
import json
import sys
import time
import datetime
import socket
from concurrent.futures import ThreadPoolExecutor
from packaging import version

from Nagstamon.helpers import (human_readable_duration_from_timestamp,
                               webbrowser_open)
from Nagstamon.config import conf
from Nagstamon.objects import (GenericHost,
                               GenericService,
                               Result)
from Nagstamon.servers.Generic import GenericServer, BearerAuth


PARALLEL_CHUNKS = 4
VERSION_RECHECK_SECONDS = 3600

PROXY_HINT = 'If the credentials are correct, check that no proxy strips the Authorization header.'


class ZabbixError(Exception):

    def __init__(self, terminate, result):
        self.terminate = terminate
        self.result = result


class ZabbixServer(GenericServer):
    """
       special treatment for Zabbix, taken from Check_MK Multisite JSON API
    """
    TYPE = 'Zabbix'

    def __init__(self, **kwds):
        GenericServer.__init__(self, **kwds)

        # Prepare all urls needed by nagstamon -
        self.authentication = conf.servers[self.get_name()].authentication
        self.urls = {}
        # self.statemap = {}
        self.statemap = {
            'UNREACH': 'UNREACHABLE',
            'CRIT': 'CRITICAL',
            'WARN': 'WARNING',
            'UNKN': 'UNKNOWN',
            'PEND': 'PENDING',
            '0': 'OK',
            '1': 'INFORMATION',
            '2': 'WARNING',
            '3': 'AVERAGE',
            '4': 'HIGH',
            '5': 'DISASTER'}

        # Entries for monitor default actions in context menu
        self.MENU_ACTIONS = ['Monitor', 'Acknowledge', 'Downtime']
        # URLs for browser shortlinks/buttons on popup window
        self.BROWSER_URLS = {'monitor': '$MONITOR$',
                             'hosts': '$MONITOR$/zabbix.php?action=host.view',
                             'services': '$MONITOR$/zabbix.php?action=problem.view&fullscreen=0&page=1&filter_show=3&filter_set=1',
                             'history': '$MONITOR$/zabbix.php?action=problem.view&fullscreen=0&page=1&filter_show=2&filter_set=1'}

        self.username = conf.servers[self.get_name()].username
        self.password = conf.servers[self.get_name()].password
        self.timeout = conf.servers[self.get_name()].timeout
        self.ignore_cert = conf.servers[self.get_name()].ignore_cert
        self.use_description_name_service = conf.servers[self.get_name()].use_description_name_service
        self.api_version = ''
        self.auth_token = ''
        self._apply_api_version('')
        self.monitor_path = '/api_jsonrpc.php'

    def init_config(self):
        super().init_config()
        self.monitor_url = self.monitor_url.split(self.monitor_path)[0]
        self.monitor_cgi_url = f"{self.monitor_url}{self.monitor_path}"

    def init_http(self):
        """
        things to do if HTTP is not initialized
        Ensure a valid HTTP session exists before using it and handle re-auth flows.
        """
        # Let GenericServer manage refresh/session lifecycle
        super().init_http()

        # If refresh was requested, GenericServer cleared the session and returned False.
        # Create a fresh session explicitly so we can proceed with headers, version and auth checks.
        if self.session is None:
            self.session = self.create_session()

        # prepare for JSON
        if not hasattr(self.session, 'headers') or self.session.headers is None:
            # extremely defensive, but keeps AttributeError away
            self.session.headers = {}
        self.session.headers.update({'Accept': 'application/json',
                                     'Content-Type': 'application/json-rpc'})
        try:
            self.set_zabbix_version()
            if not self.api_version:
                raise RuntimeError('Failed to determine Zabbix API version. Please verify the server URL and API endpoint are correct. Also check your network connectivity and authentication credentials.')
            self.check_authentication()
            if self.refresh_authentication:
                self.login()
        except Exception:
            self.error(sys.exc_info())
            return

    def api_request(self, cgi_data, no_auth=False):
        """
            Make a request to the Zabbix API
            Returns the response as a dictionary
        """
        url = self.monitor_cgi_url
        started = time.perf_counter()
        try:
            result = self.fetch_url(url,
                                      headers=self.session.headers,
                                      cgi_data=cgi_data,
                                      giveback='json',
                                      no_auth=no_auth)
        finally:
            if conf.debug_mode is True:
                self.debug(server=self.get_name(),
                           debug=f"API {json.loads(cgi_data)['method']} took {time.perf_counter() - started:.2f}s "
                                 f"(timeout {self.timeout}s)")
        # Check if the result is a valid JSON response
        data = result.result
        error = result.error
        status_code = result.status_code
        if error:
            if status_code in (401, 403):
                error = f'{error} {PROXY_HINT}'
            raise ZabbixError(terminate=True, result=Result(result=False, error=error, status_code=status_code))
        return data

    def _apply_api_version(self, api_version):
        self.api_version = api_version
        self._version_checked_at = time.monotonic()
        try:
            major_minor = version.parse(api_version).release[:2]
        except (version.InvalidVersion, TypeError):
            major_minor = ()
        # empty or unparseable version is treated as the newest API
        modern = len(major_minor) < 2
        self.uses_bearer = modern or major_minor >= (6, 4)
        self.has_problem_suppressed = modern or major_minor >= (6, 2)

    def _unwrap(self, response):
        if isinstance(response, dict) and response.get('error'):
            error = response['error']
            message = f"{error.get('message', '')} {error.get('data', '')}".strip() if isinstance(error, dict) else str(error)
            if 'authori' in message.lower() or 'session terminated' in message.lower():
                message = f'{message} {PROXY_HINT}'
            raise RuntimeError(f'Zabbix API error: {message}')
        return response['result']

    def login(self):
        if conf.servers[self.get_name()].authentication == 'bearer':
            # In bearer mode the GUI stores the API token in the password field
            token = self.password
            if token:
                self.session.auth = BearerAuth(token)
                self.refresh_authentication = False
                return

        username_keyword = 'username' if self.uses_bearer else 'user'
        obj = self.generate_cgi_data('user.login', {username_keyword: self.username, 'password': self.password}, no_auth=True)
        self.auth_token = self._unwrap(self.api_request(obj))
        if self.uses_bearer:
            self.session.auth = BearerAuth(self.auth_token)
        self.refresh_authentication = False

    def check_authentication(self):
        # the bearer token is installed by login(), which needs no server round trip
        if conf.servers[self.get_name()].authentication == 'bearer':
            self.refresh_authentication = True
            return
        try:
            obj = self.generate_cgi_data('user.checkAuthentication',
                                         {'sessionid': self.auth_token, 'extend': False}, no_auth=True)
            result = self.api_request(obj, no_auth=True)

            # success returns the user object, failure returns an 'error'
            res = result.get('result') if isinstance(result, dict) and not result.get('error') else None
            self.refresh_authentication = not (isinstance(res, dict) and 'userid' in res)
        except ZabbixError:
            # Treat any transport/API error as needing re-authentication
            self.refresh_authentication = True
        except Exception as e:
            raise RuntimeError(f"Authentication check failed: {str(e)}")

    def generate_cgi_data(self, method, params=None, no_auth=False):
        """
            Generate data for Zabbix API requests
        """
        if params is None:
            params = {}
        data = {
            'jsonrpc': '2.0',
            'method': method,
            'params': params,
            'id': 1
        }
        # Only include auth parameter for Zabbix versions before 6.4
        if not no_auth and self.auth_token and not self.uses_bearer:
            data['auth'] = self.auth_token
        return json.dumps(data)

    def set_zabbix_version(self):
        """
            Set the Zabbix API version and other related attributes
        """
        try:
            obj = self.generate_cgi_data('apiinfo.version', no_auth=True)
            result = self.api_request(obj, no_auth=True)
            self._apply_api_version(result['result'])
        except Exception as e:
            raise RuntimeError(f"Failed to set Zabbix version: {str(e)}")

    def _refresh_api_version(self):
        # Zabbix can be upgraded while Nagstamon keeps running
        if time.monotonic() - self._version_checked_at < VERSION_RECHECK_SECONDS:
            return
        self._version_checked_at = time.monotonic()
        try:
            self.set_zabbix_version()
        except RuntimeError:
            pass

    def _get_status(self):
        """
            Get status from Zabbix Server
        """
        ret = Result()
        # create Nagios items dictionary with to lists for services and hosts
        # every list will contain a dictionary for every failed service/host
        # this dictionary is only temporarily

        # =========================================
        # Service
        # =========================================
        status_started = time.perf_counter()
        try:
            self._refresh_api_version()
            # no opdata: Zabbix expands it per problem and problem.get becomes minutes slow with many alerts
            problem_output = ['eventid', 'objectid', 'name', 'severity', 'acknowledged', 'clock']
            if self.has_problem_suppressed:
                problem_output.append('suppressed')
            chunk_size = 200
            # let Zabbix filter first: fetching every open problem downloads many that belong to unmonitored triggers
            trigger_ids = [trigger['triggerid'] for trigger in self._unwrap(self.api_request(
                self.generate_cgi_data('trigger.get',
                                       {
                                           'filter': {'value': 1},
                                           'skipDependent': True,
                                           'monitored': True,
                                           'active': True,
                                           'output': ['triggerid']
                                       })))]

            def fetch_chunk(chunk_ids):
                chunk_problems = self._unwrap(self.api_request(
                    self.generate_cgi_data('problem.get',
                                           {'recent': False, 'objectids': chunk_ids, 'output': problem_output})))
                chunk_triggers = self._unwrap(self.api_request(
                    self.generate_cgi_data('trigger.get',
                                           {
                                               'output': ['triggerid', 'description', 'lastchange', 'manual_close'],
                                               'triggerids': chunk_ids,
                                               'selectHosts': ['hostid', 'host', 'name', 'status',
                                                               'maintenance_status', 'maintenance_from'],
                                               'selectItems': ['name', 'lastvalue', 'state', 'lastclock']
                                           })))
                return chunk_problems, chunk_triggers

            chunks = [trigger_ids[i:i + chunk_size] for i in range(0, len(trigger_ids), chunk_size)]
            # selectItems makes trigger.get slow, so run the chunks side by side; map keeps order and re-raises errors
            with ThreadPoolExecutor(max_workers=PARALLEL_CHUNKS) as pool:
                chunk_results = list(pool.map(fetch_chunk, chunks))

            problem_by_trigger = {}
            services = []
            for chunk_problems, chunk_triggers in chunk_results:
                # one service per trigger, represented by its newest problem
                for problem in chunk_problems:
                    known = problem_by_trigger.get(problem['objectid'])
                    if known is None or int(problem['eventid']) > int(known['eventid']):
                        problem_by_trigger[problem['objectid']] = problem
                services.extend(chunk_triggers)

            for service in services:
                # the event can be missing, e.g. cleaned up by housekeeping, so keep the trigger as a placeholder
                problem = problem_by_trigger.get(service['triggerid']) or {
                    'name': 'Trigger without event: ' + service['description'], 'severity': '5',
                    'clock': service['lastchange'], 'acknowledged': '0', 'eventid': '0'}
                status_information = ", ".join(
                    [f"{item['name']}: {item['lastvalue']}" for item in service['items']])

                service_obj = GenericService()

                # lastclock can be 0 if the item has never been checked, so fall back to the trigger's last change
                last_check = max((int(item['lastclock']) for item in service['items']), default=0)
                last_check = last_check if last_check > 0 else int(service['lastchange'])

                service_obj.name = problem['name']
                service_obj.status = self.statemap.get(problem['severity'], problem['severity'])
                service_obj.last_check = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(last_check))
                service_obj.duration = human_readable_duration_from_timestamp(problem['clock'])
                service_obj.status_information = status_information
                service_obj.acknowledged = str(problem['acknowledged']) != '0'
                service_obj.suppressed = str(problem.get('suppressed', '0')) != '0'
                service_obj.triggerid = service['triggerid']
                service_obj.eventid = problem['eventid']
                service_obj.allow_manual_close = str(service['manual_close']) != '0'
                service_obj.scheduled_downtime = any(host['maintenance_status'] == '1' for host in service['hosts'])
                for host in service['hosts']:
                    if host['name'] not in self.new_hosts:
                        self.new_hosts[host['name']] = GenericHost()
                        self.new_hosts[host['name']].name = host['name']
                        self.new_hosts[host['name']].hostid = host['hostid']
                        self.new_hosts[host['name']].server = self.name
                        self.new_hosts[host['name']].status = 'UP'
                        self.new_hosts[host['name']].scheduled_downtime = host['maintenance_status'] == '1'
                    host_service = copy.copy(service_obj)
                    host_service.host = host['name']
                    host_service.hostid = host['hostid']
                    self.new_hosts[host['name']].services[service['triggerid']] = host_service
            if conf.debug_mode is True:
                self.debug(server=self.get_name(),
                           debug=f'Status fetch took {time.perf_counter() - status_started:.2f}s: '
                                 f'{len(trigger_ids)} trigger ids, {len(problem_by_trigger)} with problem event, '
                                 f'{len(services)} triggers fetched')
        except ZabbixError as e:
            return Result(result=e.result, error=e.result.error)
        except Exception:
            self.isChecking = False
            result, error = self.error(sys.exc_info())
            return Result(result=result, error=error)
        return ret

    def open_monitor(self, host, service_str=""):
        """
            open monitor from treeview context menu
        """
        try:
            host = self.hosts.get(host, None)
            triggerid = None
            for service_obj in host.services.values():
                if service_obj.name == service_str:
                    triggerid = service_obj.triggerid
                    break
            if triggerid is None:
                raise LookupError(f'no trigger found for service {service_str}')
            url = f'{self.monitor_url}/zabbix.php?action=problem.view&triggerids%5B%5D={triggerid}&filter_set=1&show_suppressed=1'
            webbrowser_open(url)
        except Exception as e:
            if conf.debug_mode is True:
                self.debug(server=self.get_name(),
                           debug=f'Error while opening monitor page: {e}')
            return

    # Disable set_recheck (nosense in Zabbix)
    def set_recheck(self, info_dict):
        pass

    def _set_acknowledge(self, host, service, author, comment, sticky, notify, persistent, all_services=None):
        if conf.debug_mode is True:
            self.debug(server=self.get_name(), debug=f'Set Acknowledge Host: {host} Service: {service} Sticky: {sticky} persistent: {persistent} All services: {all_services}')
        eventids = set()
        unclosable_events = set()
        all_services = [*(all_services or []), service]
        get_host = self.hosts[host]
        # Through all Services
        for s in all_services:
            # find Trigger ID
            for host_service in get_host.services.values():
                if host_service.name == s:
                    eventid = host_service.eventid
                    # https://github.com/HenriWahl/Nagstamon/issues/826 placeholder triggers have no event, '0' or -1
                    if str(eventid) in ('-1', '0'):
                        continue
                    eventids.add(eventid)
                    if not host_service.allow_manual_close:
                        unclosable_events.add(eventid)

        # If events pending of acknowledge, execute ack
        if len(eventids) > 0:
            # actions is a bitmask with values:
            # 1 - close problem
            # 2 - acknowledge event
            # 4 - add message
            # 8 - change severity
            # 16 - unacknowledge event
            # 32 - suppress event;
            # 64 - unsuppress event;
            # 128 - change event rank to cause;
            # 256 - change event rank to symptom.
            # sticky = close problem  # TODO: make visible in GUI
            actions = 2
            if comment:
                actions |= 4
            if conf.debug_mode:
                self.debug(server=self.get_name(),
                           debug="Events to acknowledge: " + str(eventids) + " Close: " + str(actions))
            # If some events are not closable, we need to make 2 requests, 1 for the closable and one for the not closable
            if sticky and unclosable_events:
                closable_actions = actions | 1
                closable_events = set(e for e in eventids if e not in unclosable_events)
                if closable_events:
                    self._unwrap(self.api_request(
                        self.generate_cgi_data('event.acknowledge',
                                               {
                                                   'eventids': list(closable_events),
                                                   'message': comment,
                                                   'action': closable_actions
                                               })))
                self._unwrap(self.api_request(
                    self.generate_cgi_data('event.acknowledge',
                                           {
                                               'eventids': list(unclosable_events),
                                               'message': comment,
                                               'action': actions
                                           })))
            else:
                if sticky:
                    actions |= 1
                try:
                    self._unwrap(self.api_request(
                        self.generate_cgi_data('event.acknowledge',
                                               {
                                                   'eventids': list(eventids),
                                                   'message': comment,
                                                   'action': actions
                                               })))
                except RuntimeError as e:
                    if "Incorrect user name or password or account is temporarily blocked" in str(e):
                        self.error(str(e))
                        return
                    else:
                        raise e

    def _set_downtime(self, hostname, service, author, comment, fixed, start_time, end_time, hours, minutes):
        # Check if there is an associated Application tag with this trigger/item
        triggerid = None
        for host_service in self.hosts[hostname].services:
            if self.hosts[hostname].services[host_service].name == service:
                triggerid = self.hosts[hostname].services[host_service].triggerid
                break
        host_obj = self.hosts[hostname]
        hostid = host_obj.hostid or next((s.hostid for s in host_obj.services.values() if s.hostid), '')
        if not hostid:
            self.error("Host ID is empty for " + hostname)
            return
        hostids = [hostid]

        if fixed == 1:
            start_date = datetime.datetime.strptime(start_time, "%Y-%m-%d %H:%M")
            end_date = datetime.datetime.strptime(end_time, "%Y-%m-%d %H:%M")
        else:
            start_date = datetime.datetime.now()
            end_date = start_date + datetime.timedelta(hours=hours, minutes=minutes)

        stime = int(time.mktime(start_date.timetuple()))
        etime = int(time.mktime(end_date.timetuple()))

        if conf.debug_mode is True:
            self.debug(server=self.get_name(), debug=f'Downtime for {hostname}[{hostids}] stime: {stime} etime: {etime}')
        body = {'hostids': hostids, 'name': comment, 'description': author, 'active_since': stime, 'active_till': etime,
                'maintenance_type': 0, "timeperiods": [
                        {"timeperiod_type": 0, "start_date": stime, "period": etime - stime}
                    ]
                }
        if triggerid:
            body['tags'] = [{'tag': 'triggerid', 'operator': 0, 'value': triggerid}]
            body['description'] = f"{body['description']}(Nagstamon): {comment}"
            body['name'] = f'{hostname}: {service}'
        try:
            self._unwrap(self.api_request(self.generate_cgi_data('maintenance.create', body)))
        except RuntimeError as e:
            if "already exists" in str(e).lower():
                self.debug(server=self.get_name(), debug=f"Maintanence with name {body['name']} already exists")
            else:
                raise e

    def get_start_end(self, host):
        return time.strftime("%Y-%m-%d %H:%M"), time.strftime("%Y-%m-%d %H:%M", time.localtime(time.time() + 7200))

    def get_host(self, host):
        """
            find out ip or hostname of given host to access hosts/devices which do not appear in DNS but
            have their ip saved in Nagios
        """

        # the fasted method is taking hostname as used in monitor
        if conf.connect_by_host is True:
            return Result(result=host)

        hostid = self.hosts[host].hostid if host in self.hosts else ''
        if not hostid:
            return Result(result=host)

        try:
            interfaces = self._unwrap(self.api_request(
                self.generate_cgi_data('hostinterface.get',
                                       {'hostids': [hostid], 'output': ['ip', 'dns', 'useip', 'main']})))
        except (ZabbixError, RuntimeError):
            result, error = self.error(sys.exc_info())
            return Result(result=result, error=error)

        main = next((i for i in interfaces if str(i.get('main')) == '1'), interfaces[0] if interfaces else None)
        if main is None:
            return Result(result=host)
        ip = main['ip'] if str(main.get('useip')) == '1' or not main.get('dns') else main['dns']
        if conf.debug_mode is True:
            self.debug(server=self.get_name(), host=host, debug=f'IP of {host}: {ip}')

        address = ip
        if conf.connect_by_dns is True:
            try:
                address = socket.gethostbyaddr(ip)[0]
            except (socket.herror, socket.gaierror):
                address = ip

        return Result(result=address)

    def nagiosify_service(self, service):
        """
            next dirty workaround to get Zabbix events to look Nagios-esque
        """
        if ' on ' in service or ' is ' in service:
            for separator in [' on ', ' is ']:
                service = service.split(separator)[0]
        return service
