# This file is responsible for UDP communication
# and coordinating the server-side modules.

import socket
import sys
import os


# Help Python locate the project modules.
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

sys.path.append(PROJECT_ROOT)
sys.path.append(os.path.join(PROJECT_ROOT, "protocol"))

import protocol

from worker_manager import WorkerManager
from task_manager import TaskManager
from result_manager import process_result


# Server configuration
SERVER_IP = "127.0.0.1"
SERVER_PORT = 2006

BUFFER_SIZE = protocol.MAX_PACKET_SIZE

# Total number of tasks for the experiment.
TOTAL_TASKS = 1000


# Server components
worker_manager = None
task_manager = None
server_socket = None


# Start the UDP server.
def start_server():

    global worker_manager, task_manager, server_socket

    # Create UDP socket.
    server_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_DGRAM
    )

    # Bind socket to IP address and port.
    server_socket.bind((SERVER_IP, SERVER_PORT))

    # Set timeout so the server periodically checks worker status.
    server_socket.settimeout(1)

    # Create instances of the server-side managers.
    worker_manager = WorkerManager()
    task_manager = TaskManager()

    # Initialize the task queue.
    task_manager.initialize_tasks(TOTAL_TASKS)

    print("RJDAP Server started.")
    print(f"Listening on {SERVER_IP}:{SERVER_PORT}")

    try:

        while True:

            try:

                # Receive packet from a worker.
                packet, worker_address = server_socket.recvfrom(
                    BUFFER_SIZE
                )

                # Decode and validate the received packet.
                message = protocol.decode_message(packet)

                message_type = message["message_type"]

                # Route the message to the correct handler.
                if message_type == protocol.WORKER_JOIN:

                    handle_worker_join(
                        worker_address
                    )

                elif message_type == protocol.HEARTBEAT:

                    handle_heartbeat(
                        message,
                        worker_address
                    )

                elif message_type == protocol.TASK_RESULT:

                    handle_task_result(
                        message,
                        worker_address
                    )

                else:

                    print(
                        f"Unexpected message type {message_type} "
                        f"from {worker_address}"
                    )

            except socket.timeout:
                pass

            except (ValueError, TypeError, KeyError) as error:

                print(f"Invalid packet received: {error}")

            # Check worker status and request task reassignment.
            check_worker_status()

            # Dispatch pending tasks to active workers.
            dispatch_tasks()

    except KeyboardInterrupt:

        print("\nServer shutting down.")

    finally:

        server_socket.close()


# STEP 1: Handle WORKER_JOIN.
def handle_worker_join(worker_address):

    print(f"\nWORKER_JOIN received from {worker_address}")

    # Register the worker and obtain its ID.
    worker_id = worker_manager.register_worker(worker_address)

    # Construct WORKER_ACCEPT packet.
    response = protocol.encode_message(
        message_type=protocol.WORKER_ACCEPT,
        task_id=0,
        worker_id=worker_id,
        attempt_num=0,
        payload=b""
    )

    # Send registration confirmation.
    server_socket.sendto(response, worker_address)

    print(f"WORKER_ACCEPT sent. Assigned Worker ID: {worker_id}")


# STEP 2: Handle HEARTBEAT.
def handle_heartbeat(message, worker_address):

    worker_id = message["worker_id"]

    success = worker_manager.update_heartbeat(
        worker_id,
        worker_address
    )

    if success:

        print(f"Heartbeat received from Worker {worker_id}")

    else:

        print(
            f"Heartbeat rejected: unknown worker or "
            f"address mismatch ({worker_address})"
        )


# STEP 3: Handle TASK_RESULT and send ACK_RESULT.
def handle_task_result(message, worker_address):

    worker_id = message["worker_id"]

    print(f"\nTASK_RESULT received from Worker {worker_id}")

    # Ask Member 5 to validate and process the result.
    result_response = process_result(
        message,
        worker_address,
        worker_manager,
        task_manager
    )

    # Display the processing result.
    print(f"Result processing: {result_response['reason']}")

    # Get ACK information prepared by Member 5.
    ack_info = result_response["ack"]

    # Send an ACK only when Member 5 requests it.
    if ack_info is None:

        print("No ACK sent.")

        return

    # Construct ACK_RESULT packet.
    ack_packet = protocol.encode_message(
        message_type=ack_info["message_type"],
        task_id=ack_info["task_id"],
        worker_id=ack_info["worker_id"],
        attempt_num=ack_info["attempt_num"],
        payload=ack_info["payload"]
    )

    # Send acknowledgement to the worker.
    server_socket.sendto(
        ack_packet,
        worker_address
    )

    print(f"ACK_RESULT sent to Worker {worker_id}")


# STEP 4: Dispatch pending tasks to active workers.
def dispatch_tasks():

    # Get all currently active workers.
    active_workers = worker_manager.get_active_workers()

    # Check each active worker.
    for worker_id, worker in active_workers.items():

        # Check whether this worker already has unfinished tasks.
        worker_tasks = task_manager.get_worker_tasks(worker_id)

        if worker_tasks:
            continue

        # Get the next pending task.
        task = task_manager.get_pending_task()

        if task is None:
            break

        task_id = task["task_id"]

        # Assign the task to the selected worker.
        # The function returns the current attempt number.
        attempt_num = task_manager.assign_task(
            task_id,
            worker_id
        )

        # Encode task information using Member 1's function.
        task_payload = protocol.encode_task_dispatch(
            start=task["start"],
            end=task["end"],
            target=task["target"]
        )

        # Construct TASK_DISPATCH packet.
        task_packet = protocol.encode_message(
            message_type=protocol.TASK_DISPATCH,
            task_id=task_id,
            worker_id=worker_id,
            attempt_num=attempt_num,
            payload=task_payload
        )

        # Send task to the worker.
        server_socket.sendto(
            task_packet,
            worker["address"]
        )

        print(
            f"TASK_DISPATCH sent to Worker {worker_id}. "
            f"Task ID: {task_id}, Attempt: {attempt_num}"
        )


# STEP 5: Detect inactive workers and request task reassignment.
def check_worker_status():

    # Get IDs of workers that have just become inactive.
    inactive_workers = worker_manager.check_inactive_workers()

    # Handle each newly inactive worker.
    for worker_id in inactive_workers:

        print(
            f"Requesting task reassignment for Worker {worker_id}"
        )

        # Member 3 handles the actual reassignment.
        task_manager.reassign_worker_tasks(worker_id)


if __name__ == "__main__":

    start_server()