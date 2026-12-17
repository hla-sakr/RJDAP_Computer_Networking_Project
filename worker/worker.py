import socket
import threading
import time
import sys
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parent.parent / "protocol")
)

import protocol
reassembler = protocol.FragmentReassembler()
SOCKET_TIMEOUT = 1
ACK_TIMEOUT = 0.3
MAX_RETRANSMISSIONS = 3
def create_worker_socket():
    worker_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_DGRAM
    )
    worker_socket.settimeout(SOCKET_TIMEOUT)
    return worker_socket
def register_worker(worker_socket, server_address):
    join_packet = protocol.encode_message(
        message_type=protocol.WORKER_JOIN
    )
    worker_socket.sendto(join_packet, server_address)
    print("WORKER_JOIN sent.")
    packet, server_address = worker_socket.recvfrom(512)
    message = protocol.decode_message(packet)
    if message["message_type"] != protocol.WORKER_ACCEPT:
        raise ValueError("Expected WORKER_ACCEPT.")
    worker_id = message["worker_id"]
    print("WORKER_ACCEPT received!")
    print("Assigned Worker ID:", worker_id)
    return worker_id
def send_heartbeat(worker_socket, server_address, worker_id):
    heartbeat_packet = protocol.encode_message(
        message_type=protocol.HEARTBEAT,
        worker_id=worker_id
    )
    worker_socket.sendto(heartbeat_packet, server_address)
    print("Heartbeat sent.")
def heartbeat_loop(worker_socket, server_address, worker_id, stop_event):
    while not stop_event.is_set():
        send_heartbeat(
            worker_socket,
            server_address,
            worker_id
        )
        time.sleep(2)

def receive_task(worker_socket):
    try:
        packet, server_address = worker_socket.recvfrom(512)
        message = protocol.decode_message(packet)
        if message["message_type"] != protocol.TASK_DISPATCH:
            print("Received an unexpected message.")
            return None
        task_payload = reassembler.add(message)
        if task_payload is None:
            return None
        task_data = protocol.decode_task_dispatch(task_payload)

        task = {
            "task_id": message["task_id"],
            "worker_id": message["worker_id"],
            "attempt_num": message["attempt_num"],
            "start": task_data["start"],
            "end": task_data["end"],
            "target": task_data["target"]
        }

        print("Complete task received:", task["task_id"])
        return task

    except socket.timeout:
        return None

    except (ValueError, TypeError, KeyError) as error:
        print("Invalid task message:", error)
        return None
def execute_task(task_data):
    start = task_data["start"]
    end = task_data["end"]
    target = task_data["target"]
    if start <= target < end:
        print("Target found:", target)
        return protocol.SUCCESS, target
    else:
        print("Target not found.")
        return protocol.NOT_FOUND, 0
def send_task_result(
    worker_socket,
    server_address,
    task,
    status,
    result
):
    result_payload = protocol.encode_task_result(
        status,
        result
    )
    result_packet = protocol.encode_message(
        message_type=protocol.TASK_RESULT,
        task_id=task["task_id"],
        worker_id=task["worker_id"],
        attempt_num=task["attempt_num"],
        payload=result_payload
    )
    worker_socket.sendto(
        result_packet,
        server_address
    )
    print("Task result sent to server.")
def wait_for_ack(worker_socket, task):
    original_timeout = worker_socket.gettimeout()
    deadline = time.monotonic() + ACK_TIMEOUT
    try:
        while True:
            remaining_time = deadline - time.monotonic()
            if remaining_time <= 0:
                print("ACK timeout.")
                return False
            worker_socket.settimeout(remaining_time)
            try:
                packet, server_address = worker_socket.recvfrom(512)
                message = protocol.decode_message(packet)
                if message.get("message_type") != protocol.ACK_RESULT:
                    continue
                if (
                    message.get("task_id") == task["task_id"]
                    and message.get("worker_id") == task["worker_id"]
                    and message.get("attempt_num") == task["attempt_num"]
                ):
                    print("ACK received for task:", task["task_id"])
                    return True
                print("ACK does not match our task.")
            except socket.timeout:
                print("ACK timeout.")
                return False
            except (ValueError, TypeError, KeyError) as error:
                print("Invalid ACK:", error)
    finally:
        worker_socket.settimeout(original_timeout)
def retransmit_result(
    worker_socket,
    server_address,
    task,
    status,
    result
):
    for attempt in range(MAX_RETRANSMISSIONS + 1):
        send_task_result(
            worker_socket,
            server_address,
            task,
            status,
            result
        )
        if wait_for_ack(worker_socket, task):
            print("Result successfully acknowledged.")
            return True
        if attempt < MAX_RETRANSMISSIONS:
            print("No valid ACK. Retransmitting...")
    print("Maximum retransmissions reached.")
    return False
def worker_loop(worker_socket, server_address, worker_id, stop_event):
    while not stop_event.is_set():
        task = receive_task(worker_socket)
        if task is None:
            continue
        if task["worker_id"] != worker_id:
            print("Task assigned to another worker.")
            continue
        status, result = execute_task(task)
        success = retransmit_result(
            worker_socket,
            server_address,
            task,
            status,
            result
        )
        if not success:
            print("Could not deliver task result.")
def shutdown_worker(worker_socket, stop_event, heartbeat_thread):
    print("Shutting down worker")
    stop_event.set()
    heartbeat_thread.join()
    worker_socket.close()
    print("Worker shut down successfully")
