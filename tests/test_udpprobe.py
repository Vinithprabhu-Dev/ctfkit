import socket
import threading
import unittest

from ctfkit import portscan


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class ProbeUdpTests(unittest.TestCase):
    def test_reply_means_open(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]

        def echo():
            data, addr = server.recvfrom(64)
            server.sendto(data, addr)

        thread = threading.Thread(target=echo)
        thread.start()
        try:
            self.assertEqual(portscan.probe_udp("127.0.0.1", port, timeout=2), "open")
        finally:
            thread.join()
            server.close()

    def test_silent_listener_is_filtered(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        try:
            state = portscan.probe_udp("127.0.0.1", server.getsockname()[1], timeout=0.3)
            self.assertEqual(state, "open|filtered")
        finally:
            server.close()

    def test_nothing_listening_is_closed(self):
        self.assertEqual(portscan.probe_udp("127.0.0.1", free_udp_port(), timeout=1), "closed")


if __name__ == "__main__":
    unittest.main()
