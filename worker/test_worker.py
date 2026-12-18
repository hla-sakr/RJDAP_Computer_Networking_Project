"""
Unit tests for the RJDAP worker.

Place this file beside worker.py inside the worker/ folder.
Run from that folder:

    python -m unittest -v test_worker.py

The tests use local UDP sockets; no dispatcher server is required.
"""

import socket
import threading
import time
import unittest
import sys
from pathlib import Path
from unittest.mock import patch

# The protocol module is in the sibling ../protocol folder.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "protocol"))

import protocol
import worker


class WorkerSocketTests(unittest.TestCase):
    def setUp(self):
        self.worker_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.worker_sock.bind(("127.0.0.1", 0))
        self.worker_sock.settimeout(0.5)

        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.server_sock.bind(("127.0.0.1", 0))
        self.server_sock.settimeout(1.0)

        self.server_address = self.server_sock.getsockname()

        # Each test starts with clean worker-side buffers/reassembly state.
        worker.pending_task_packets.queue.clear()
        worker.reassembler = protocol.FragmentReassembler()

    def tearDown(self):
        self.worker_sock.close()
        self.server_sock.close()
        worker.pending_task_packets.queue.clear()

    def make_dispatch_packets(
        self, task_id=10, worker_id=1, attempt_num=1,
        start=100, end=200, target=150
    ):
        task_payload = protocol.encode_task_dispatch(start, end, target)
        return protocol.encode_task_dispatch_data_packets(
            task_payload, task_id, worker_id, attempt_num
        )

    def make_ack_packet(self, task_id=10, worker_id=1, attempt_num=1):
        return protocol.encode_message(
            message_type=protocol.ACK_RESULT,
            task_id=task_id,
            worker_id=worker_id,
            attempt_num=attempt_num,
        )

    def test_create_worker_socket(self):
        sock = worker.create_worker_socket()
        try:
            self.assertIsInstance(sock, socket.socket)
            self.assertEqual(sock.type & socket.SOCK_DGRAM, socket.SOCK_DGRAM)
        finally:
            sock.close()

    def test_receive_task_from_udp(self):
        packets = self.make_dispatch_packets()
        self.assertEqual(len(packets), 1)

        self.server_sock.sendto(packets[0], self.worker_sock.getsockname())
        task = worker.receive_task(self.worker_sock)

        self.assertIsNotNone(task)
        self.assertEqual(task["task_id"], 10)
        self.assertEqual(task["worker_id"], 1)
        self.assertEqual(task["attempt_num"], 1)
        self.assertEqual(task["start"], 100)
        self.assertEqual(task["end"], 200)
        self.assertEqual(task["target"], 150)

    def test_execute_task_success(self):
        task = {"start": 100, "end": 200, "target": 150}
        status, result = worker.execute_task(task)
        self.assertEqual(status, protocol.SUCCESS)
        self.assertEqual(result, 150)

    def test_execute_task_not_found(self):
        task = {"start": 100, "end": 200, "target": 250}
        status, result = worker.execute_task(task)
        self.assertEqual(status, protocol.NOT_FOUND)
        self.assertEqual(result, 0)

    def test_send_task_result_packet(self):
        task = {"task_id": 10, "worker_id": 1, "attempt_num": 1}

        worker.send_task_result(
            self.worker_sock,
            self.server_address,
            task,
            protocol.SUCCESS,
            150,
        )

        packet, sender = self.server_sock.recvfrom(protocol.MAX_PACKET_SIZE)
        message = protocol.decode_message(packet)

        self.assertEqual(message["message_type"], protocol.TASK_RESULT)
        self.assertEqual(message["task_id"], 10)
        self.assertEqual(message["worker_id"], 1)
        self.assertEqual(message["attempt_num"], 1)

        decoded_result = protocol.decode_task_result(message["payload"])
        self.assertEqual(decoded_result["status"], protocol.SUCCESS)
        self.assertEqual(decoded_result["result"], 150)

    def test_wait_for_valid_ack(self):
        task = {"task_id": 10, "worker_id": 1, "attempt_num": 1}

        def send_ack():
            time.sleep(0.05)
            self.server_sock.sendto(
                self.make_ack_packet(), self.worker_sock.getsockname()
            )

        thread = threading.Thread(target=send_ack, daemon=True)
        thread.start()

        with patch.object(worker, "ACK_TIMEOUT", 0.5):
            acknowledged = worker.wait_for_ack(self.worker_sock, task)

        thread.join(timeout=1)
        self.assertTrue(acknowledged)

    def test_wait_for_ack_rejects_wrong_task(self):
        task = {"task_id": 10, "worker_id": 1, "attempt_num": 1}

        def send_wrong_ack():
            time.sleep(0.05)
            self.server_sock.sendto(
                self.make_ack_packet(task_id=999),
                self.worker_sock.getsockname(),
            )

        thread = threading.Thread(target=send_wrong_ack, daemon=True)
        thread.start()

        with patch.object(worker, "ACK_TIMEOUT", 0.15):
            acknowledged = worker.wait_for_ack(self.worker_sock, task)

        thread.join(timeout=1)
        self.assertFalse(acknowledged)

    def test_task_dispatch_received_during_ack_wait_is_preserved(self):
        task = {"task_id": 10, "worker_id": 1, "attempt_num": 1}
        next_packets = self.make_dispatch_packets(
            task_id=11,
            worker_id=1,
            attempt_num=1,
            start=300,
            end=400,
            target=350,
        )

        def send_dispatch_then_ack():
            time.sleep(0.03)
            self.server_sock.sendto(
                next_packets[0], self.worker_sock.getsockname()
            )
            time.sleep(0.03)
            self.server_sock.sendto(
                self.make_ack_packet(), self.worker_sock.getsockname()
            )

        thread = threading.Thread(
            target=send_dispatch_then_ack, daemon=True
        )
        thread.start()

        with patch.object(worker, "ACK_TIMEOUT", 0.5):
            acknowledged = worker.wait_for_ack(self.worker_sock, task)

        thread.join(timeout=1)
        self.assertTrue(acknowledged)

        saved_task = worker.receive_task(self.worker_sock)
        self.assertIsNotNone(saved_task)
        self.assertEqual(saved_task["task_id"], 11)
        self.assertEqual(saved_task["target"], 350)

    def test_shutdown_closes_socket(self):
        stop_event = threading.Event()
        worker.shutdown_worker(self.worker_sock, stop_event, None)
        self.assertEqual(self.worker_sock.fileno(), -1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
