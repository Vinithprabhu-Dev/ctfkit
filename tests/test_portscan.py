import socket
import threading
import time
import unittest

from ctfkit import portscan


class ParsePortsTests(unittest.TestCase):
    def test_list_and_range(self):
        self.assertEqual(portscan.parse_ports("80,22,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_duplicates_removed(self):
        self.assertEqual(portscan.parse_ports("80,80,79-80"), [79, 80])

    def test_reversed_range(self):
        with self.assertRaises(ValueError):
            portscan.parse_ports("90-80")

    def test_out_of_range(self):
        with self.assertRaises(ValueError):
            portscan.parse_ports("70000")

    def test_empty(self):
        with self.assertRaises(ValueError):
            portscan.parse_ports(" , ")


class ScanTests(unittest.TestCase):
    def test_finds_local_listener(self):
        server = socket.socket()
        self.addCleanup(server.close)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        closed_port = closed.getsockname()[1]
        closed.close()
        found = portscan.scan("127.0.0.1", [port, closed_port], timeout=0.5)
        self.assertEqual(found, [port])


class BannerTests(unittest.TestCase):
    def _server(self, handler):
        server = socket.socket()
        self.addCleanup(server.close)
        server.bind(("127.0.0.1", 0))
        server.listen(1)

        def serve():
            conn, _ = server.accept()
            with conn:
                handler(conn)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        return server.getsockname()[1]

    def test_reads_greeting(self):
        port = self._server(lambda c: c.sendall(b"SSH-2.0-TestServer\r\n"))
        self.assertEqual(portscan.grab_banner("127.0.0.1", port), "SSH-2.0-TestServer")

    def test_probe_is_sent(self):
        def echo(conn):
            conn.sendall(conn.recv(64).upper())
        port = self._server(echo)
        self.assertEqual(portscan.grab_banner("127.0.0.1", port, probe=b"hello"), "HELLO")

    def test_silent_service_returns_empty(self):
        port = self._server(lambda c: time.sleep(1))
        self.assertEqual(portscan.grab_banner("127.0.0.1", port, timeout=0.3), "")

    def test_closed_port_returns_empty(self):
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        self.assertEqual(portscan.grab_banner("127.0.0.1", port, timeout=0.3), "")


if __name__ == "__main__":
    unittest.main()
