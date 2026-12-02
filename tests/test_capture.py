#!/usr/bin/env python3
"""Run ONLY under `unshare --user --map-root-user --net`.

All veth interfaces and addressing live in disposable namespaces.
"""
import http.client
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import threading
import time

root = Path(__file__).resolve().parent.parent
binary = str(Path(os.environ.get('MONITOR_BINARY', root / 'iftop-webui')).resolve())

def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True)

peer = subprocess.Popen(['unshare', '--net', 'sleep', '60'])
monitor = None
sockets = []
finished = threading.Event()
try:
    for _ in range(100):
        if Path(f'/proc/{peer.pid}/ns/net').readlink() != Path('/proc/self/ns/net').readlink():
            break
        time.sleep(.01)
    else:
        raise AssertionError('peer network namespace did not start')
    run('ip', 'link', 'set', 'lo', 'up')
    run('ip', 'link', 'add', 'br-main', 'type', 'veth', 'peer', 'name', 'client0')
    run('ip', 'link', 'set', 'client0', 'netns', str(peer.pid))
    run('ip', 'address', 'add', '192.0.2.1/24', 'dev', 'br-main')
    run('ip', '-6', 'address', 'add', 'fd00:1::1/64', 'dev', 'br-main', 'nodad')
    run('ip', 'link', 'set', 'br-main', 'up')
    prefix = ['nsenter', '-t', str(peer.pid), '-n']
    run(*prefix, 'ip', 'link', 'set', 'lo', 'up')
    run(*prefix, 'ip', 'address', 'add', '192.0.2.2/24', 'dev', 'client0')
    run(*prefix, 'ip', '-6', 'address', 'add', 'fd00:1::2/64', 'dev', 'client0', 'nodad')
    run(*prefix, 'ip', 'link', 'set', 'client0', 'up')
    # All WireGuard state stays inside these disposable namespaces.
    run('ip', 'link', 'add', 'wg0', 'type', 'wireguard')
    run(*prefix, 'ip', 'link', 'add', 'wg0', 'type', 'wireguard')
    run('python3', str(root / 'tests/wireguard_fixture.py'), '0')
    run(*prefix, 'python3', str(root / 'tests/wireguard_fixture.py'), '1')
    for command_prefix, suffix in [([], '1'), (prefix, '2')]:
        run(*command_prefix, 'ip', 'address', 'add', f'10.44.0.{suffix}/32', 'dev', 'wg0')
        run(*command_prefix, 'ip', '-6', 'address', 'add', f'fd00:44::{suffix}/128', 'dev', 'wg0', 'nodad')
        run(*command_prefix, 'ip', 'link', 'set', 'wg0', 'up')
        other = '2' if suffix == '1' else '1'
        run(*command_prefix, 'ip', 'route', 'add', f'10.44.0.{other}/32', 'dev', 'wg0')
        run(*command_prefix, 'ip', '-6', 'route', 'add', f'fd00:44::{other}/128', 'dev', 'wg0')
    for family, address in [(socket.AF_INET, '192.0.2.1'), (socket.AF_INET6, 'fd00:1::1'),
                            (socket.AF_INET, '10.44.0.1'), (socket.AF_INET6, 'fd00:44::1')]:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.bind((address, 43210))
        sockets.append(sock)
    def echo():
        while not finished.is_set():
            readable, _, _ = select.select(sockets, [], [], .1)
            for sock in readable:
                data, address = sock.recvfrom(4096)
                sock.sendto(data, address)
    thread = threading.Thread(target=echo, daemon=True)
    thread.start()
    monitor = subprocess.Popen([binary, '-i', 'br-main,wg0', '-b', '127.0.0.1',
                                '-p', '16621'], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True)
    def snapshot():
        connection = http.client.HTTPConnection('127.0.0.1', 16621, timeout=3)
        connection.request('GET', '/api/stats')
        result = json.loads(connection.getresponse().read())
        connection.close()
        return result
    for _ in range(100):
        if monitor.poll() is not None:
            raise AssertionError(monitor.communicate()[1])
        try:
            first = snapshot()
            break
        except OSError:
            time.sleep(.02)
    else:
        raise AssertionError('monitor failed to start')
    assert not first['interfaces'][0]['error'], first
    run(*prefix, 'python3', '-c', '''
import socket
for family, address in [(socket.AF_INET, '192.0.2.1'), (socket.AF_INET6, 'fd00:1::1'),
                        (socket.AF_INET, '10.44.0.1'), (socket.AF_INET6, 'fd00:44::1')]:
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        for _ in range(30):
            sock.sendto(b'x' * 1000, (address,43210))
            assert sock.recvfrom(2048)[0] == b'x' * 1000
''')
    for _ in range(40):
        result = snapshot()
        if result['clients'] and result['clients'][0]['peak_up'] > 0:
            break
        time.sleep(.1)
    assert len(result['clients']) == 2, result
    client = next(c for c in result['clients'] if c['id'].startswith('mac:'))
    assert {'192.0.2.2', 'fd00:1::2'} <= set(client['addresses']), client
    assert client['id'].startswith('mac:'), client
    assert client['interfaces'] == ['br-main'], client
    assert client['peak_up'] > 100000 and client['peak_down'] > 100000, client
    assert result['interfaces'][0]['peak_up'] > 0 and result['interfaces'][0]['peak_down'] > 0, result
    assert result['interfaces'][0]['drops'] == 0, result
    tunnel = next(c for c in result['clients'] if c['id'].startswith('wg:'))
    assert {'10.44.0.2', 'fd00:44::2'} <= set(tunnel['addresses']), tunnel
    assert tunnel['interfaces'] == ['wg0'], tunnel
    assert tunnel['peak_up'] > 100000 and tunnel['peak_down'] > 100000, tunnel
    def cpu_ticks():
        fields = Path(f'/proc/{monitor.pid}/stat').read_text().rsplit(')', 1)[1].split()
        return int(fields[11]) + int(fields[12])
    for interface in ['br-main', 'wg0']:
        run('ip', 'link', 'set', interface, 'down')
        for _ in range(40):
            if next(i for i in snapshot()['interfaces'] if i['name'] == interface)['status'] == 'down':
                break
            time.sleep(.1)
        start = cpu_ticks(); time.sleep(.6)
        assert cpu_ticks() - start < os.sysconf('SC_CLK_TCK') * .3, f'{interface}: capture error spins the CPU'
        run('ip', 'link', 'set', interface, 'up')
        for _ in range(40):
            item = next(i for i in snapshot()['interfaces'] if i['name'] == interface)
            if item['status'] == 'up' and not item['error']:
                break
            time.sleep(.1)
        else:
            raise AssertionError(f'{interface}: capture did not recover')
        start = cpu_ticks(); time.sleep(.6)
        assert cpu_ticks() - start < os.sysconf('SC_CLK_TCK') * .3, f'{interface}: capture still spins after recovery'
    print('capture: Ethernet/WireGuard dual-stack accounting and interface down/up recovery passed')
finally:
    finished.set()
    if 'thread' in locals():
        thread.join(timeout=1)
    for sock in sockets:
        sock.close()
    if monitor:
        monitor.terminate()
        output, error = monitor.communicate(timeout=4)
        assert monitor.returncode == 0, error
    peer.terminate()
    peer.wait(timeout=3)
