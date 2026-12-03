#!/usr/bin/env python3
"""Exercise the built binary's CLI and real HTTP sockets, without root."""
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import time
import unittest

BINARY = str(Path(os.environ.get('MONITOR_BINARY', './iftop-webui')).resolve())


class RuntimeTests(unittest.TestCase):
    def test_cli_validation(self):
        result = subprocess.run([BINARY, '-h'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn('6620', result.stdout)
        for args in [[], ['-i', 'lo,lo'], ['-i', '../etc'], ['-i', 'lo,'],
                     ['-i', 'lo', '-p', '0'], ['-i', 'lo', '-p', '65536'],
                     ['-i', 'lo', '-p', '12junk'], ['-i', 'lo', '-b', 'hostname.invalid'],
                     ['-i', 'lo', 'extra']]:
            with self.subTest(args=args):
                result = subprocess.run([BINARY, *args], capture_output=True, timeout=3)
                self.assertNotEqual(result.returncode, 0)

    def setUp(self):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            self.port = sock.getsockname()[1]
        self.process = subprocess.Popen([BINARY, '-i', 'lo,not-created', '-b', '127.0.0.1',
                                         '-p', str(self.port)], stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, text=True)
        for _ in range(100):
            if self.process.poll() is not None:
                self.fail(self.process.communicate()[1])
            try:
                with socket.create_connection(('127.0.0.1', self.port), timeout=.1):
                    return
            except OSError:
                time.sleep(.02)
        self.fail('HTTP server did not start')

    def tearDown(self):
        self.process.terminate()
        self.process.communicate(timeout=4)
        self.assertEqual(self.process.returncode, 0)

    def request(self, path, method='GET', headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=3)
        connection.request(method, path, headers=headers or {})
        result = connection.getresponse()
        body = result.read()
        headers = dict(result.getheaders())
        status = result.status
        connection.close()
        return status, headers, body

    def test_embedded_assets_and_api(self):
        for path, mime in [('/', 'text/html'), ('/app.js', 'javascript'), ('/style.css', 'text/css')]:
            status, headers, body = self.request(path)
            self.assertEqual(status, 200)
            self.assertIn(mime, headers['Content-Type'])
            self.assertGreater(len(body), 100)
            self.assertIn('Content-Security-Policy', headers)
        status, headers, body = self.request('/api/stats')
        self.assertEqual(status, 200)
        first = json.loads(body)
        self.assertEqual([i['name'] for i in first['interfaces']], ['lo', 'not-created'])
        self.assertEqual(first['interfaces'][1]['status'], 'missing')
        self.assertEqual(first['clients'], [])
        time.sleep(1.1)
        status, _, body = self.request(f"/api/stats?since={first['sequence']}")
        delta = json.loads(body)
        self.assertGreater(delta['sequence'], first['sequence'])
        self.assertEqual(delta['history_start'], first['sequence'])
        self.assertFalse(delta['reset'])
        self.assertEqual(len(delta['interfaces'][0]['history']), delta['sequence'] - first['sequence'])
        self.assertIn('no-store', headers['Cache-Control'])

    def test_http_errors(self):
        self.assertEqual(self.request('/missing')[0], 404)
        self.assertEqual(self.request('/../../etc/passwd')[0], 404)
        self.assertEqual(self.request('/', 'POST')[0], 405)
        self.assertEqual(self.request('/api/stats?since=nope')[0], 400)
        self.assertEqual(self.request('/api/stats?since=18446744073709551616')[0], 400)
        with socket.create_connection(('127.0.0.1', self.port), timeout=2) as sock:
            sock.sendall(b'GET / HTTP/1.1\r\nX: ' + b'x' * 5000)
            self.assertIn(b'431', sock.recv(4096))

    def test_drop_reset_endpoint(self):
        first = json.loads(self.request('/api/stats')[2])
        self.assertEqual(self.request('/api/drops/reset')[0], 404)
        self.assertEqual(self.request('/api/drops/reset', 'POST')[0], 403)
        self.assertEqual(self.request('/api/drops/reset', 'OPTIONS')[0], 405)
        status, _, body = self.request('/api/drops/reset', 'POST', {'X-Requested-With':'iftop-webui'})
        self.assertEqual(status, 200)
        reset = json.loads(body)
        self.assertTrue(reset['reset'])
        self.assertEqual(reset['started'], first['started'])
        self.assertEqual([i['drops'] for i in reset['interfaces']], [0, 0])
        self.assertEqual(reset['interfaces'][1]['error'], first['interfaces'][1]['error'])
        after = json.loads(self.request('/api/stats')[2])
        self.assertEqual([i['drops'] for i in after['interfaces']], [0, 0])

    def test_slow_client_does_not_stall_sampling(self):
        with socket.create_connection(('127.0.0.1', self.port), timeout=2) as slow:
            slow.sendall(b'GET / HTTP/1.1\r\n')
            first = json.loads(self.request('/api/stats')[2])
            time.sleep(1.1)
            second = json.loads(self.request('/api/stats')[2])
            self.assertGreater(second['sequence'], first['sequence'])


if __name__ == '__main__':
    unittest.main()
