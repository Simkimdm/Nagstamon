"""
Tests for the generic server creation in Nagstamon.servers
"""

import json
import unittest
from unittest import mock

from Nagstamon.config import Server, conf
from Nagstamon.objects import GenericHost, GenericService
from Nagstamon.servers import create_server


class test_create_server(unittest.TestCase):

    def make_config(self, **kwargs):
        server_conf = Server()
        server_conf.name = 'test'
        server_conf.type = 'Alertmanager'
        server_conf.enabled = True
        server_conf.monitor_url = 'http://localhost:9093'
        server_conf.authentication = 'basic'
        server_conf.username = 'someuser'
        server_conf.password = 'somepassword'
        server_conf.use_autologin = False
        for key, value in kwargs.items():
            setattr(server_conf, key, value)
        return server_conf

    def test_credentials_are_not_suppressed_without_saved_password(self):
        """
        issue #1212 - a server which does not save its password was created with
        refresh_authentication set, which makes fetch_url() send every request through a
        session without any credentials
        """
        server = create_server(self.make_config(save_password=False))
        self.assertFalse(server.refresh_authentication)

    def test_credentials_are_not_suppressed_with_saved_password(self):
        server = create_server(self.make_config(save_password=True))
        self.assertFalse(server.refresh_authentication)

    def test_session_carries_the_configured_credentials(self):
        server = create_server(self.make_config(save_password=False))
        session = server.create_session()
        self.assertEqual(session.auth, (b'someuser', b'somepassword'))

    def test_session_carries_a_bearer_token(self):
        server = create_server(self.make_config(save_password=False,
                                                authentication='bearer',
                                                password='sometoken'))
        session = server.create_session()
        self.assertEqual(session.auth.token, 'sometoken')


class test_create_zabbix_server(unittest.TestCase):
    """
    ZabbixServer.__init__() reads its configuration from conf.servers, so the
    configuration has to be registered there before the server is created
    """

    def setUp(self):
        server_conf = Server()
        server_conf.name = 'test-zabbix'
        server_conf.type = 'Zabbix'
        server_conf.enabled = True
        server_conf.monitor_url = 'http://localhost/zabbix'
        server_conf.authentication = 'basic'
        server_conf.username = 'someuser'
        server_conf.password = 'somepassword'
        server_conf.save_password = True
        server_conf.use_autologin = False
        self.server_conf = server_conf
        conf.servers[server_conf.name] = server_conf

    def tearDown(self):
        conf.servers.pop(self.server_conf.name, None)

    def test_credentials_are_not_suppressed(self):
        """
        a fresh Zabbix server used to set refresh_authentication in its constructor, which
        made fetch_url() drop the session and the GUI report an authentication problem
        before the first poll had even happened - init_http() calls check_authentication()
        on every poll and assigns the flag itself, so the constructor must not preset it
        """
        server = create_server(self.server_conf)
        self.assertFalse(server.refresh_authentication)


class test_zabbix_api(unittest.TestCase):

    def setUp(self):
        server_conf = Server()
        server_conf.name = 'test-zabbix-api'
        server_conf.type = 'Zabbix'
        server_conf.enabled = True
        server_conf.monitor_url = 'http://localhost/zabbix'
        server_conf.authentication = 'basic'
        server_conf.username = 'someuser'
        server_conf.password = 'somepassword'
        server_conf.save_password = True
        server_conf.use_autologin = False
        self.server_conf = server_conf
        conf.servers[server_conf.name] = server_conf
        self.server = create_server(server_conf)
        self.server.new_hosts = {}

    def tearDown(self):
        conf.servers.pop(self.server_conf.name, None)

    def use_version(self, api_version):
        self.server._apply_api_version(api_version)

    def sent(self, api_request):
        return [json.loads(call.args[0]) for call in api_request.call_args_list]

    def test_request_shape_per_version(self):
        for api_version, bearer in (('6.0.30', False), ('6.4.0', True), ('7.0.10', True),
                                    ('7.4.1', True), ('8.0.0', True)):
            with self.subTest(version=api_version):
                self.use_version(api_version)
                self.server.auth_token = 'tok'
                body = json.loads(self.server.generate_cgi_data('problem.get', {}))
                self.assertEqual('auth' in body, not bearer)

                with mock.patch.object(self.server, 'api_request', return_value={'result': 'newtoken'}) as api_request:
                    self.server.session = mock.Mock()
                    self.server.login()
                params = self.sent(api_request)[0]['params']
                self.assertEqual(params['username' if bearer else 'user'], 'someuser')
                self.assertNotIn('user' if bearer else 'username', params)

    def test_unparseable_version_is_modern(self):
        for api_version in ('', 'garbage'):
            self.use_version(api_version)
            self.assertTrue(self.server.uses_bearer)
            self.assertTrue(self.server.has_problem_suppressed)

    def test_suppressed_requested_from_6_2(self):
        for api_version, expected in (('6.0.30', False), ('6.2.0', True), ('7.0.10', True), ('8.0.0', True)):
            with self.subTest(version=api_version):
                api_request = self.get_status([self.problem('5', '1')], [self.trigger('1')], api_version)
                params = next(body['params'] for body in self.sent(api_request) if body['method'] == 'problem.get')
                self.assertEqual('suppressed' in params['output'], expected)
                self.assertNotIn('suppressed', params)
                self.assertNotIn('acknowledged', params)

    def check_auth(self, response):
        with mock.patch.object(self.server, 'api_request', return_value=response) as api_request:
            self.server.check_authentication()
        return self.sent(api_request)[0]['params']

    def test_check_authentication_user_object(self):
        self.use_version('7.0.10')
        params = self.check_auth({'result': {'userid': '1', 'username': 'someuser'}})
        self.assertFalse(self.server.refresh_authentication)
        self.assertIs(params['extend'], False)
        self.assertIn('sessionid', params)

    def test_check_authentication_error(self):
        self.use_version('7.0.10')
        self.check_auth({'error': {'code': -32602, 'message': 'Invalid params.', 'data': 'Session terminated'}})
        self.assertTrue(self.server.refresh_authentication)
        self.server.refresh_authentication = False
        self.check_auth({})
        self.assertTrue(self.server.refresh_authentication)

    def test_check_authentication_bearer(self):
        self.server_conf.authentication = 'bearer'
        self.use_version('7.0.10')
        with mock.patch.object(self.server, 'api_request') as api_request:
            self.server.check_authentication()
        api_request.assert_not_called()
        self.assertTrue(self.server.refresh_authentication)

    def get_status(self, problems, triggers, api_version='7.0.10'):
        self.use_version(api_version)

        def respond(cgi_data, no_auth=False):
            body = json.loads(cgi_data)
            params = body['params']
            if body['method'] == 'problem.get':
                return {'result': [p for p in problems if p['objectid'] in params['objectids']]}
            if 'triggerids' in params:
                return {'result': [t for t in triggers if t['triggerid'] in params['triggerids']]}
            return {'result': [{'triggerid': t['triggerid']} for t in triggers]}

        with mock.patch.object(self.server, 'api_request', side_effect=respond) as api_request:
            result = self.server._get_status()
        self.assertFalse(result.error)
        return api_request

    @staticmethod
    def problem(eventid, triggerid, **kwargs):
        data = {'eventid': eventid, 'objectid': triggerid, 'name': f'problem {eventid}', 'severity': '4',
                'acknowledged': '0', 'suppressed': '0', 'clock': '1700000000'}
        data.update(kwargs)
        return data

    @staticmethod
    def trigger(triggerid, **kwargs):
        data = {'triggerid': triggerid, 'description': 'desc', 'lastchange': '1700000500', 'manual_close': '1',
                'hosts': [{'hostid': '10', 'host': 'h1', 'name': 'Host 1', 'status': '0',
                           'maintenance_status': '0', 'maintenance_from': '0'}],
                'items': [{'name': 'cpu', 'lastvalue': '99', 'state': '0', 'lastclock': '1700000100'}]}
        data.update(kwargs)
        return data

    def test_status_mapping(self):
        self.get_status([self.problem('5', '1', acknowledged='1', suppressed='1')], [self.trigger('1')])
        service = self.server.new_hosts['Host 1'].services['1']
        self.assertEqual(service.name, 'problem 5')
        self.assertEqual(service.status, 'HIGH')
        self.assertTrue(service.acknowledged)
        self.assertTrue(service.suppressed)
        self.assertFalse(service.scheduled_downtime)
        self.assertTrue(service.allow_manual_close)
        self.assertEqual(service.eventid, '5')
        self.assertEqual(service.triggerid, '1')
        self.assertEqual(service.hostid, '10')
        self.assertEqual(service.status_information, 'cpu: 99')

    def test_opdata_is_not_requested(self):
        api_request = self.get_status([self.problem('5', '1')], [self.trigger('1')])
        problem_get = next(body for body in self.sent(api_request) if body['method'] == 'problem.get')
        self.assertNotIn('opdata', problem_get['params']['output'])

    def test_status_maintenance(self):
        host = {'hostid': '10', 'host': 'h1', 'name': 'Host 1', 'status': '0',
                'maintenance_status': '1', 'maintenance_from': '1700000000'}
        self.get_status([self.problem('5', '1')], [self.trigger('1', hosts=[host])])
        self.assertTrue(self.server.new_hosts['Host 1'].services['1'].scheduled_downtime)
        self.assertTrue(self.server.new_hosts['Host 1'].scheduled_downtime)

    def test_status_trigger_without_items(self):
        self.get_status([self.problem('5', '1')], [self.trigger('1', items=[])])
        service = self.server.new_hosts['Host 1'].services['1']
        self.assertEqual(service.status_information, '')
        self.assertNotEqual(service.last_check, '1970-01-01 00:00:00')

    def test_status_problem_without_trigger(self):
        self.get_status([self.problem('5', '1'), self.problem('6', '2')], [self.trigger('1')])
        self.assertEqual(list(self.server.new_hosts['Host 1'].services), ['1'])

    def test_status_newest_problem_per_trigger_and_chunking(self):
        problems = [self.problem('5', '1'), self.problem('9', '1')]
        self.get_status(problems, [self.trigger('1')])
        self.assertEqual(self.server.new_hosts['Host 1'].services['1'].eventid, '9')

        problems = [self.problem(str(n), str(n)) for n in range(1, 451)]
        triggers = [self.trigger(str(n)) for n in range(1, 451)]
        api_request = self.get_status(problems, triggers)
        methods = [body['method'] for body in self.sent(api_request)]
        self.assertEqual(methods[0], 'trigger.get')
        self.assertEqual(sorted(methods[1:]), ['problem.get'] * 3 + ['trigger.get'] * 3)
        chunks = [body['params']['triggerids'] for body in self.sent(api_request) if 'triggerids' in body['params']]
        self.assertEqual(sorted(len(chunk) for chunk in chunks), [50, 200, 200])
        self.assertEqual(len(self.server.new_hosts['Host 1'].services), 450)

    def test_trigger_ids_are_filtered_by_zabbix(self):
        api_request = self.get_status([self.problem('5', '1')], [self.trigger('1')])
        params = self.sent(api_request)[0]['params']
        self.assertEqual(params['filter'], {'value': 1})
        self.assertTrue(params['skipDependent'] and params['monitored'] and params['active'])
        self.assertEqual(params['output'], ['triggerid'])

    def test_status_trigger_without_event_is_kept(self):
        self.get_status([], [self.trigger('1', description='disk full')])
        service = self.server.new_hosts['Host 1'].services['1']
        self.assertEqual(service.name, 'Trigger without event: disk full')
        self.assertEqual(service.status, 'DISASTER')
        self.assertEqual(service.eventid, '0')

    def test_auth_error_hint(self):
        self.use_version('7.0.10')
        with mock.patch.object(self.server, 'api_request',
                               return_value={'error': {'code': -32602, 'message': 'Not authorized.', 'data': ''}}):
            self.server.session = mock.Mock()
            with self.assertRaises(RuntimeError) as raised:
                self.server.login()
        self.assertIn('Authorization header', str(raised.exception))

    def test_timing_is_logged_only_in_debug_mode(self):
        self.use_version('7.0.10')
        self.server.session = mock.Mock(headers={})
        body = json.dumps({'method': 'problem.get'})
        for debug_mode, expected_calls in ((True, 1), (False, 0)):
            with self.subTest(debug_mode=debug_mode), \
                    mock.patch.object(conf, 'debug_mode', debug_mode), \
                    mock.patch.object(self.server, 'fetch_url', return_value=mock.Mock(result={}, error='', status_code=200)), \
                    mock.patch.object(self.server, 'debug') as debug:
                self.server.api_request(body)
                self.assertEqual(debug.call_count, expected_calls)
                if debug_mode:
                    self.assertRegex(debug.call_args.kwargs['debug'], r'API problem\.get took \d+\.\d\ds')

    def add_service(self, name='svc', eventid='5', hostid='10', triggerid='1', manual_close=True, host_name='Host 1'):
        host = self.server.hosts.setdefault(host_name, GenericHost())
        host.name = host_name
        host.hostid = hostid
        service = GenericService()
        service.name = name
        service.eventid = eventid
        service.triggerid = triggerid
        service.hostid = hostid
        service.allow_manual_close = manual_close
        host.services[triggerid] = service

    def acknowledge(self, response=None, **kwargs):
        with mock.patch.object(self.server, 'api_request', return_value=response or {'result': {}}) as api_request:
            self.server._set_acknowledge('Host 1', 'svc', 'me', 'comment', kwargs.pop('sticky', False), False, False,
                                         **kwargs)
        return api_request

    def test_acknowledge_skips_placeholder_events(self):
        self.server.hosts = {}
        self.add_service(eventid='0')
        self.acknowledge().assert_not_called()

    def test_acknowledge_sticky_with_only_unclosable_events_sends_no_empty_request(self):
        self.server.hosts = {}
        self.add_service(manual_close=False)
        bodies = self.sent(self.acknowledge(sticky=True))
        self.assertEqual(len(bodies), 1)
        self.assertEqual(bodies[0]['params']['eventids'], ['5'])
        self.assertEqual(bodies[0]['params']['action'] & 1, 0)

    def test_acknowledge_api_error_is_raised(self):
        self.server.hosts = {}
        self.add_service()
        with self.assertRaises(RuntimeError):
            self.acknowledge({'error': {'code': -32500, 'message': 'Application error.', 'data': 'No permissions'}})

    def test_acknowledge_does_not_modify_the_callers_list(self):
        self.server.hosts = {}
        self.add_service()
        all_services = ['other']
        self.acknowledge(all_services=all_services)
        self.assertEqual(all_services, ['other'])

    def downtime(self, response=None):
        with mock.patch.object(self.server, 'api_request', return_value=response or {'result': {}}) as api_request:
            self.server._set_downtime('Host 1', 'svc', 'me', 'comment', 1, '2026-11-26 10:00', '2026-11-26 12:00', 0, 0)
        return api_request

    def test_downtime_uses_the_host_id(self):
        self.server.hosts = {}
        self.add_service(hostid='42')
        body = self.sent(self.downtime())[0]
        self.assertEqual(body['method'], 'maintenance.create')
        self.assertEqual(body['params']['hostids'], ['42'])

    def test_downtime_api_error_is_raised_but_existing_maintenance_is_tolerated(self):
        self.server.hosts = {}
        self.add_service()
        with self.assertRaises(RuntimeError):
            self.downtime({'error': {'code': -32500, 'message': 'Application error.', 'data': 'No permissions'}})
        self.downtime({'error': {'code': -32500, 'message': 'Application error.', 'data': 'Maintenance "x" already exists.'}})

    def test_get_host_resolves_main_interface(self):
        self.server.hosts = {}
        self.add_service(hostid='42')
        interfaces = [{'ip': '10.0.0.2', 'dns': '', 'useip': '1', 'main': '0'},
                      {'ip': '10.0.0.1', 'dns': 'h1.example', 'useip': '1', 'main': '1'}]
        with mock.patch.object(conf, 'connect_by_host', False), mock.patch.object(conf, 'connect_by_dns', False), \
                mock.patch.object(self.server, 'api_request', return_value={'result': interfaces}) as api_request:
            self.assertEqual(self.server.get_host('Host 1').result, '10.0.0.1')
            self.assertEqual(self.server.get_host('unknown').result, 'unknown')
        body = self.sent(api_request)[0]
        self.assertEqual(body['method'], 'hostinterface.get')
        self.assertEqual(body['params']['hostids'], ['42'])
        self.assertEqual(api_request.call_count, 1)

    def test_open_monitor_needs_a_matching_trigger(self):
        self.server.hosts = {}
        self.add_service()
        with mock.patch('Nagstamon.servers.Zabbix.webbrowser_open') as webbrowser_open:
            self.server.open_monitor('Host 1', 'unknown')
            webbrowser_open.assert_not_called()
            self.server.open_monitor('Host 1', 'svc')
            self.assertIn('triggerids%5B%5D=1', webbrowser_open.call_args.args[0])

    def test_api_version_is_rechecked_hourly(self):
        self.use_version('7.0.10')
        self.server._version_checked_at -= 4000
        with mock.patch.object(self.server, 'set_zabbix_version') as set_zabbix_version, \
                mock.patch.object(self.server, 'api_request', return_value={'result': []}):
            self.server._get_status()
            self.server._get_status()
        set_zabbix_version.assert_called_once()

    def test_trigger_with_several_hosts_gets_one_service_per_host(self):
        hosts = [{'hostid': '10', 'host': 'h1', 'name': 'Host 1', 'status': '0', 'maintenance_status': '0',
                  'maintenance_from': '0'},
                 {'hostid': '11', 'host': 'h2', 'name': 'Host 2', 'status': '0', 'maintenance_status': '1',
                  'maintenance_from': '1700000000'}]
        self.get_status([self.problem('5', '1')], [self.trigger('1', hosts=hosts)])
        first, second = self.server.new_hosts['Host 1'], self.server.new_hosts['Host 2']
        self.assertEqual((first.hostid, second.hostid), ('10', '11'))
        service_1, service_2 = first.services['1'], second.services['1']
        self.assertIsNot(service_1, service_2)
        self.assertEqual((service_1.host, service_1.hostid), ('Host 1', '10'))
        self.assertEqual((service_2.host, service_2.hostid), ('Host 2', '11'))
        self.assertTrue(service_1.scheduled_downtime and service_2.scheduled_downtime)


if __name__ == '__main__':
    unittest.main()
