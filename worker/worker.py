
import socket
import threading
import time
import sys
import queue
from pathlib import Path
import os

# Find the protocol module in the sibling protocol folder.
sys.path.insert(
    0,
    str(Path(__file__).resolve().parent.parent / "protocol")
)

import protocol


# ============================================================
# CONFIGURATION
# ============================================================

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 2006

SOCKET_TIMEOUT = 1
JOIN_TIMEOUT = 1
MAX_JOIN_RETRIES = 3

ACK_TIMEOUT = 0.3
MAX_RETRANSMISSIONS = 3

HEARTBEAT_INTERVAL = 2

#for worker crash testing
TASK_PROCESSING_DELAY = float(
    os.getenv("RJDAP_TASK_DELAY_SECONDS", "0")
)


# ============================================================
# SHARED WORKER DATA
# ============================================================

# One reassembler is kept throughout the worker's lifetime.
reassembler = protocol.FragmentReassembler()

# Stores incoming task packets received while waiting for ACK.
pending_task_packets = queue.Queue()


# ============================================================
# SOCKET CREATION
# ============================================================

def create_worker_socket():
    worker_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_DGRAM
    )

    worker_socket.settimeout(SOCKET_TIMEOUT)

    return worker_socket


# ============================================================
# WORKER REGISTRATION
# ============================================================

def register_worker(worker_socket, server_address):

    join_packet = protocol.encode_message(
        message_type=protocol.WORKER_JOIN
    )

    # Initial attempt + 3 retries.
    for attempt in range(MAX_JOIN_RETRIES + 1):

        worker_socket.sendto(join_packet, server_address)

        print(
            f"WORKER_JOIN sent. "
            f"Attempt {attempt + 1}/{MAX_JOIN_RETRIES + 1}"
        )

        deadline = time.monotonic() + JOIN_TIMEOUT

        while True:

            remaining_time = deadline - time.monotonic()

            if remaining_time <= 0:
                break

            worker_socket.settimeout(remaining_time)

            try:
                packet, address = worker_socket.recvfrom(512)

                message = protocol.decode_message(packet)

                if message["message_type"] != protocol.WORKER_ACCEPT:
                    print("Unexpected message during registration.")
                    continue

                worker_id = message["worker_id"]

                print("WORKER_ACCEPT received!")
                print("Assigned Worker ID:", worker_id)

                worker_socket.settimeout(SOCKET_TIMEOUT)

                return worker_id

            except socket.timeout:
                break

            except (ValueError, TypeError, KeyError) as error:
                print("Invalid registration response:", error)

        print("No WORKER_ACCEPT received. Retrying...")

    worker_socket.settimeout(SOCKET_TIMEOUT)

    raise TimeoutError(
        "Worker registration failed after maximum retries."
    )


# ============================================================
# HEARTBEAT
# ============================================================

def send_heartbeat(worker_socket, server_address, worker_id):

    heartbeat_packet = protocol.encode_message(
        message_type=protocol.HEARTBEAT,
        worker_id=worker_id
    )

    worker_socket.sendto(
        heartbeat_packet,
        server_address
    )

    print("Heartbeat sent.")


def heartbeat_loop(
    worker_socket,
    server_address,
    worker_id,
    stop_event
):

    while not stop_event.is_set():

        try:
            send_heartbeat(
                worker_socket,
                server_address,
                worker_id
            )

        except OSError as error:
            if not stop_event.is_set():
                print("Heartbeat error:", error)
            break

        stop_event.wait(HEARTBEAT_INTERVAL)


# ============================================================
# TASK RECEPTION
# ============================================================

def receive_task(worker_socket):

    try:

        # First check whether a task was saved during ACK waiting.
        try:
            packet, server_address = (
                pending_task_packets.get_nowait()
            )

        except queue.Empty:

            # No saved task: receive a new UDP packet.
            packet, server_address = worker_socket.recvfrom(512)

        message = protocol.decode_message(packet)

        if message["message_type"] != protocol.TASK_DISPATCH:
            print("Received an unexpected message.")
            return None

        # Reassemble the task if it contains multiple fragments.
        task_payload = reassembler.add(message)

        if task_payload is None:
            return None

        task_data = protocol.decode_task_dispatch(
            task_payload
        )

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


# ============================================================
# TASK EXECUTION
# ============================================================

# def execute_task(task_data):

#     start = task_data["start"]
#     end = task_data["end"]
#     target = task_data["target"]

#     if start <= target < end:

#         print("Target found:", target)

#         return protocol.SUCCESS, target

#     else:

#         print("Target not found.")

#         return protocol.NOT_FOUND, 0
def execute_task(task_data):

    # Simulate a controlled task-processing workload.
    if TASK_PROCESSING_DELAY > 0:
        time.sleep(TASK_PROCESSING_DELAY)

    start = task_data["start"]
    end = task_data["end"]
    target = task_data["target"]

    if start <= target < end:

        print("Target found:", target)

        return protocol.SUCCESS, target

    else:

        print("Target not found.")

        return protocol.NOT_FOUND, 0


# ============================================================
# RESULT TRANSMISSION
# ============================================================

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


# ============================================================
# ACK RECEPTION AND VALIDATION
# ============================================================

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

                message_type = message.get("message_type")

                # Save incoming tasks instead of discarding them.
                if message_type == protocol.TASK_DISPATCH:

                    pending_task_packets.put(
                        (packet, server_address)
                    )

                    print(
                        "New task received while waiting for ACK. "
                        "Saved for later processing."
                    )

                    continue

                # Ignore messages that are not ACK_RESULT.
                if message_type != protocol.ACK_RESULT:
                    continue

                # Validate that the ACK belongs to our result.
                if (
                    message.get("task_id") == task["task_id"]
                    and message.get("worker_id") == task["worker_id"]
                    and message.get("attempt_num") == task["attempt_num"]
                ):

                    print(
                        "ACK received for task:",
                        task["task_id"]
                    )

                    return True

                print("ACK does not match our task.")

            except socket.timeout:
                print("ACK timeout.")
                return False

            except (ValueError, TypeError, KeyError) as error:
                print("Invalid ACK:", error)

    finally:

        worker_socket.settimeout(original_timeout)


# ============================================================
# RESULT RETRANSMISSION
# ============================================================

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


# ============================================================
# MAIN WORKER LOOP
# ============================================================

def worker_loop(
    worker_socket,
    server_address,
    worker_id,
    stop_event
):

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


# ============================================================
# SHUTDOWN
# ============================================================

def shutdown_worker(
    worker_socket,
    stop_event,
    heartbeat_thread
):

    print("Shutting down worker...")

    stop_event.set()

    if heartbeat_thread is not None:
        heartbeat_thread.join()

    worker_socket.close()

    print("Worker shut down successfully.")


# ============================================================
# MAIN FUNCTION
# ============================================================

def main():

    server_address = (SERVER_HOST, SERVER_PORT)

    worker_socket = create_worker_socket()

    stop_event = threading.Event()

    heartbeat_thread = None

    try:

        # Register before starting the worker.
        worker_id = register_worker(
            worker_socket,
            server_address
        )

        # Start heartbeat in a separate thread.
        heartbeat_thread = threading.Thread(
            target=heartbeat_loop,
            args=(
                worker_socket,
                server_address,
                worker_id,
                stop_event
            ),
            daemon=True
        )

        heartbeat_thread.start()

        print("Worker is running.")

        # Start receiving and processing tasks.
        worker_loop(
            worker_socket,
            server_address,
            worker_id,
            stop_event
        )

    except KeyboardInterrupt:

        print("\nWorker interrupted by user.")

    except (OSError, TimeoutError) as error:

        print("Worker error:", error)

    finally:

        shutdown_worker(
            worker_socket,
            stop_event,
            heartbeat_thread
        )


if __name__ == "__main__":
    main()
