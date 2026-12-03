import socket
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


if __name__ == "__main__":
    unittest.main()
