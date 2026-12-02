#!/usr/bin/env python3
"""Configure disposable test peers using only Python's standard library.

Keys are the PUBLICLY KNOWN RFC 7748 X25519 test vectors, never real keys.
"""
import socket
import struct
import sys

PRIVATE = ['77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a',
           '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb']
PUBLIC = ['8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
          'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f']


def attribute(kind, data):
    result = struct.pack('=HH', len(data) + 4, kind) + data
    return result + b'\0' * (-len(result) % 4)


def configure(side):
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16) as sock:
        sock.settimeout(2)
        def request(family, command, data, ack=False):
            payload = struct.pack('=BBH', command, 1, 0) + data
            sock.sendto(struct.pack('=IHHII', 16+len(payload), family, 5 if ack else 1, 1, 0) + payload, (0, 0))
            reply = sock.recv(65536)
            if struct.unpack_from('=H', reply, 4)[0] == 2:
                error = struct.unpack_from('=i', reply, 16)[0]
                if error:
                    raise OSError(-error, 'generic-netlink rejected test configuration')
            return reply
        response = request(16, 3, attribute(2, b'wireguard\0'))
        offset, family = 20, None
        while offset + 4 <= len(response):
            length, kind = struct.unpack_from('=HH', response, offset)
            if length < 4:
                break
            if kind == 1:
                family = struct.unpack_from('=H', response, offset + 4)[0]
            offset += (length + 3) & ~3
        assert family is not None
        allowed = b''
        for ip in [f'10.44.0.{2 if side == 0 else 1}', f'fd00:44::{2 if side == 0 else 1}']:
            version = socket.AF_INET6 if ':' in ip else socket.AF_INET
            item = attribute(1, struct.pack('=H', version))
            item += attribute(2, socket.inet_pton(version, ip))
            item += attribute(3, bytes([128 if version == socket.AF_INET6 else 32]))
            allowed += attribute(0x8000, item)
        endpoint = struct.pack('=H', socket.AF_INET) + struct.pack('!H', 51820)
        endpoint += socket.inet_aton(f'192.0.2.{2 if side == 0 else 1}') + bytes(8)
        peer = attribute(1, bytes.fromhex(PUBLIC[1-side])) + attribute(4, endpoint)
        peer += attribute(0x8000 | 9, allowed)
        payload = attribute(1, struct.pack('=I', socket.if_nametoindex('wg0')))
        payload += attribute(3, bytes.fromhex(PRIVATE[side])) + attribute(6, struct.pack('=H', 51820))
        payload += attribute(0x8000 | 8, attribute(0x8000, peer))
        request(family, 1, payload, True)


if __name__ == '__main__':
    configure(int(sys.argv[1]))
