import socket
import threading
import unittest

from pocsuite3.lib.core.data import kb
from pocsuite3.lib.core.datatype import AttribDict

if not hasattr(kb, 'registered_pocs'):
    kb.registered_pocs = AttribDict()

from pocsuite3.pocs.telnet_burst import TelnetClient, telnet_login  # noqa: E402


def _start_server(handler):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(('127.0.0.1', 0))
    server.listen(5)
    server.settimeout(5)
    port = server.getsockname()[1]
    thread = threading.Thread(target=handler, args=(server,), daemon=True)
    thread.start()
    return server, port, thread


def _recv_until(conn, expected):
    data = b''
    while expected not in data:
        chunk = conn.recv(100)
        if not chunk:
            break
        data += chunk
    return data


class TestTelnetClient(unittest.TestCase):
    def test_iac_negotiation_is_handled(self):
        received = []

        def handler(server):
            try:
                conn, _ = server.accept()
                with conn:
                    conn.settimeout(5)
                    conn.sendall(b'\xff\xfd\x18\xff\xfb\x01\xff\xfa\x18\x00xterm\xff\xf0login: ')
                    received.append(_recv_until(conn, b'user\n'))
            except Exception:
                pass

        server, port, thread = _start_server(handler)
        client = TelnetClient()
        try:
            client.open('127.0.0.1', port)
            self.assertEqual(client.read_until(b'login: ', timeout=3), b'login: ')
            client.write(b'user\n')
        finally:
            client.close()
            server.close()
        thread.join(5)
        self.assertEqual(len(received), 1)
        self.assertIn(b'\xff\xfc\x18', received[0])  # IAC WONT TTYPE
        self.assertIn(b'\xff\xfe\x01', received[0])  # IAC DONT ECHO
        self.assertTrue(received[0].endswith(b'user\n'))

    def test_data_after_match_is_buffered(self):
        def handler(server):
            try:
                conn, _ = server.accept()
                with conn:
                    conn.sendall(b'login: # ')
                    conn.settimeout(1)
                    try:
                        conn.recv(10)
                    except socket.timeout:
                        pass
            except Exception:
                pass

        server, port, thread = _start_server(handler)
        client = TelnetClient()
        try:
            client.open('127.0.0.1', port)
            self.assertEqual(client.read_until(b'login: ', timeout=3), b'login: ')
            index, pattern, text = client.expect([b'>', b'#'], timeout=3)
            self.assertEqual(index, 1)
            self.assertEqual(pattern, b'#')
            self.assertEqual(text, b'#')
        finally:
            client.close()
            server.close()
        thread.join(5)

    def test_write_escapes_iac(self):
        received = []

        def handler(server):
            try:
                conn, _ = server.accept()
                with conn:
                    conn.settimeout(5)
                    data = b''
                    while len(data) < 4:
                        chunk = conn.recv(10)
                        if not chunk:
                            break
                        data += chunk
                    received.append(data)
            except Exception:
                pass

        server, port, thread = _start_server(handler)
        client = TelnetClient()
        try:
            client.open('127.0.0.1', port)
            client.write(b'a\xffb')
        finally:
            client.close()
            server.close()
        thread.join(5)
        self.assertEqual(received, [b'a\xff\xffb'])

    def test_telnet_login(self):
        def handler(server):
            try:
                conn, _ = server.accept()
                with conn:
                    conn.settimeout(5)
                    conn.sendall(b'\xff\xfd\x18login: ')
                    _recv_until(conn, b'\n')
                    conn.sendall(b'password: ')
                    _recv_until(conn, b'\n')
                    conn.sendall(b'\r\n> ')
                    try:
                        conn.recv(10)
                    except socket.timeout:
                        pass
            except Exception:
                pass

        server, port, thread = _start_server(handler)
        try:
            self.assertTrue(telnet_login('127.0.0.1', port, 'admin', 'secret'))
        finally:
            server.close()
        thread.join(5)


if __name__ == '__main__':
    unittest.main()
