# This file is responsible for UDP communication
# and coordinating the server-side modules.

import argparse
import logging
import os
import socket
import sys
import time

SERVER_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SERVER_DIR)
sys.path.append(os.path.join(PROJECT_ROOT, "protocol"))

import protocol
import result_storage
import rjdap_statistics as statistics
from worker_manager import WorkerManager
from task_manager import TaskManager, COMPLETED, PENDING
from result_manager import process_result


SERVER_IP = "127.0.0.1"
SERVER_PORT = 2006
RECEIVE_BUFFER = 2048       # larger than 512 so oversized packets are rejected cleanly
LOOP_TIMEOUT = 0.05         # how often timers are checked when no packet arrives
LINGER_SECONDS = 3          # keep re-sending ACKs after the last result

worker_manager = None
task_manager = None
server_socket = None
free_since = {}             # worker_id -> time the worker became free
dispatched_to = {}          # task_id -> worker that got the latest attempt
missed_timeouts = {}        # worker_id -> task timeouts since last heard from
MAX_MISSED = 2              # stop sending work after this many in a row

log = logging.getLogger("packets")


def log_packet(direction, address, message, size):
    log.info(
        "%s peer=%s:%s type=%s task=%s worker=%s attempt=%s bytes=%s",
        direction, address[0], address[1], message["message_type"],
        message["task_id"], message["worker_id"], message["attempt_num"], size,
    )


# Encode, send and log one packet. Returns False if the send failed.
def send_packet(address, message_type, task_id=0, worker_id=0,
                attempt_num=0, payload=b""):
    packet = protocol.encode_message(
        message_type=message_type, task_id=task_id, worker_id=worker_id,
        attempt_num=attempt_num, payload=payload,
    )
    try:
        server_socket.sendto(packet, address)
    except OSError as error:
        log.warning("SEND_FAILED peer=%s error=%s", address, error)
        return False
    log_packet("SEND", address, {
        "message_type": message_type, "task_id": task_id,
        "worker_id": worker_id, "attempt_num": attempt_num,
    }, len(packet))
    return True


# Split the task data with Member 1's fragmentation function and send
# every fragment to the assigned worker.
def send_task_fragments(address, task_id, worker_id, attempt_num, task_data):
    packets = protocol.encode_task_dispatch_data_packets(
        task_data, task_id, worker_id, attempt_num)

    for index, packet in enumerate(packets):
        try:
            server_socket.sendto(packet, address)
        except OSError as error:
            log.warning("SEND_FAILED peer=%s error=%s", address, error)
            continue
        log_packet("SEND", address, {
            "message_type": protocol.TASK_DISPATCH, "task_id": task_id,
            "worker_id": worker_id, "attempt_num": attempt_num,
        }, len(packet))
        log.info("FRAGMENT task=%s attempt=%s fragment=%s/%s",
                 task_id, attempt_num, index + 1, len(packets))


def handle_worker_join(address):
    worker_id = worker_manager.register_worker(address)
    free_since.setdefault(worker_id, time.monotonic())
    send_packet(address, protocol.WORKER_ACCEPT, worker_id=worker_id)


def handle_heartbeat(message, address):
    if not worker_manager.update_heartbeat(message["worker_id"], address):
        print(f"Heartbeat rejected from {address}")
    else:
        missed_timeouts.pop(message["worker_id"], None)


def handle_task_result(message, address):
    task_id = message["task_id"]
    worker_id = message["worker_id"]

    response = process_result(message, address, worker_manager, task_manager)

    # Member 5 decides; Member 3 owns the state change.
    if response["ack"] is not None:
        missed_timeouts.pop(worker_id, None)

    if response["accepted"]:
        task_manager.update_task_state(task_id, COMPLETED)
        free_since[worker_id] = time.monotonic()

        completed = result_storage.get_completed_count()
        print(f"Progress: {completed}/1000 tasks completed")
    elif response.get("retry_task"):
        task_manager.update_task_state(task_id, PENDING)
        free_since[worker_id] = time.monotonic()
    else:
        log.info("RESULT_IGNORED task=%s worker=%s reason=%s",
                 task_id, worker_id, response["reason"])

    ack = response["ack"]
    if ack is not None and send_packet(address, **ack):
        statistics.record_ack_sent(task_id=task_id, worker_id=worker_id)


def process_packet(packet, address):
    try:
        message = protocol.decode_message(packet)
    except (ValueError, TypeError) as error:
        log.warning("INVALID peer=%s bytes=%s error=%s",
                    address, len(packet), error)
        return

    log_packet("RECV", address, message, len(packet))
    message_type = message["message_type"]

    if message_type == protocol.WORKER_JOIN:
        handle_worker_join(address)
    elif message_type == protocol.HEARTBEAT:
        handle_heartbeat(message, address)
    elif message_type == protocol.TASK_RESULT:
        handle_task_result(message, address)
    else:
        log.warning("UNEXPECTED type=%s peer=%s", message_type, address)


# Return timed-out tasks and tasks of dead workers to the queue.
def check_timers():
    # Count timeouts so a dead worker stops receiving work early.
    for task_id in task_manager.check_task_timeouts():
        worker_id = dispatched_to[task_id]
        missed_timeouts[worker_id] = missed_timeouts.get(worker_id, 0) + 1

    for worker_id in worker_manager.check_inactive_workers():
        free_since.pop(worker_id, None)
        task_manager.reassign_worker_tasks(worker_id)


def dispatch_tasks(run_started_at):
    for worker_id, worker in worker_manager.get_active_workers().items():

        # One unfinished task per worker.
        if missed_timeouts.get(worker_id, 0) >= MAX_MISSED or task_manager.get_worker_tasks(worker_id):
            continue

        task = task_manager.get_pending_task()
        if task is None:
            break

        task_id = task["task_id"]
        attempt_num = task_manager.assign_task(task_id, worker_id)
        task_data = protocol.encode_task_dispatch(
            task["start"], task["end"], task["target"])

        dispatched_to[task_id] = worker_id
        statistics.record_task_dispatch(task_id)
        send_task_fragments(worker["address"], task_id, worker_id,
                            attempt_num, task_data)

        # Idle time as seen by the server.
        became_free = free_since.pop(worker_id, None)
        if became_free is not None:
            idle = time.monotonic() - max(became_free, run_started_at)
            statistics.record_worker_idle_time(worker_id, max(idle, 0) * 1000)


def setup_logging(output_dir):
    os.makedirs(output_dir, exist_ok=True)
    handler = logging.FileHandler(
        os.path.join(output_dir, "server_packets.log"), mode="w")
    handler.setFormatter(logging.Formatter("%(asctime)s.%(msecs)03d %(message)s",
                                           "%Y-%m-%dT%H:%M:%S"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)


def start_server(args):
    global worker_manager, task_manager, server_socket

    setup_logging(args.outdir)

    # Reset everything left from an earlier run.
    statistics.reset_statistics()
    result_storage.reset_results()
    free_since.clear()
    dispatched_to.clear()
    missed_timeouts.clear()

    worker_manager = WorkerManager()
    task_manager = TaskManager()
    task_manager.initialize_tasks(args.tasks)

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_socket.bind((args.host, args.port))
    server_socket.settimeout(LOOP_TIMEOUT)

    print(f"RJDAP Server listening on {args.host}:{args.port}")
    print(f"Waiting for {args.workers} workers...")

    run_started_at = None
    finished_at = None

    try:
        while finished_at is None or time.monotonic() - finished_at < LINGER_SECONDS:

            try:
                packet, address = server_socket.recvfrom(RECEIVE_BUFFER)
                process_packet(packet, address)
            except socket.timeout:
                pass
            except ConnectionResetError:
                # Windows raises this after sending to a killed worker.
                pass

            if finished_at is not None:
                continue

            check_timers()

            if (run_started_at is None
                    and len(worker_manager.get_active_workers()) >= args.workers):
                run_started_at = time.monotonic()
                statistics.start_run_timer()
                print("Dispatch started.")

            if run_started_at is None:
                continue

            if result_storage.get_completed_count() >= args.tasks:
                finished_at = time.monotonic()
                elapsed = statistics.finish_run_timer()
                print(f"All {args.tasks} tasks completed in {elapsed:.0f} ms")
            else:
                dispatch_tasks(run_started_at)

    except KeyboardInterrupt:
        print("\nServer shutting down.")

    finally:
        server_socket.close()
        path = statistics.export_measurements_csv(
            os.path.join(args.outdir, "measurements.csv"))
        summary = statistics.get_statistics()
        for key in ("accepted_results", "reassigned_task_count",
                    "duplicate_results_dropped", "rejected_results",
                    "ack_sent_count", "total_worker_idle_time_ms"):
            print(f"{key}: {summary[key]}")
        print(f"Measurements saved to {path}")


def parse_args():
    parser = argparse.ArgumentParser(description="RJDAP server")
    parser.add_argument("--host", default=SERVER_IP)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--workers", type=int, default=4,
                        help="workers required before dispatch starts")
    parser.add_argument("--tasks", type=int, default=1000)
    parser.add_argument("--outdir", default="results")
    return parser.parse_args()


if __name__ == "__main__":
    start_server(parse_args())