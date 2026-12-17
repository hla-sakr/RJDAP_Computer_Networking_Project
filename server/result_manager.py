"""Result validation and exactly-once acceptance for RJDAP.

Member 5 decides whether a result is accepted, duplicated, late, or
rejected, and prepares ACK information. Member 2 sends the ACK.
Member 3 owns task state; if this module returns retry_task=True,
the server/task manager must make the task available again.
"""

import protocol
import result_storage
import rjdap_statistics as statistics


def check_duplicate(task_id):
    """Return True if a result was already accepted for this task."""
    return result_storage.is_task_completed(task_id)


def validate_result(message, address, worker_manager, task_manager,
                    check_assignment=True):
    """Validate a TASK_RESULT message.

    Returns (True, "Valid result") or (False, reason).
    """
    if not isinstance(message, dict):
        return False, "Message is not a decoded dictionary"

    if message.get("message_type") != protocol.TASK_RESULT:
        return False, "Incorrect message type"

    for field in ("task_id", "worker_id", "attempt_num", "payload"):
        if field not in message:
            return False, f"Missing field: {field}"

    try:
        protocol.decode_task_result(message["payload"])
    except (ValueError, TypeError, KeyError) as error:
        return False, f"Invalid result payload: {error}"

    worker_id = message["worker_id"]
    worker = worker_manager.get_worker(worker_id)
    if worker is None:
        return False, "Worker is not registered"
    if worker.get("address") != address:
        return False, "Worker address mismatch"

    if check_assignment:
        task_id = message["task_id"]
        assignment = task_manager.get_task_assignment(task_id)
        if assignment is None:
            return False, "Task has no current assignment"
        if assignment.get("worker_id") != worker_id:
            return False, "Worker is not assigned to this task"
        if assignment.get("attempt_num") != message["attempt_num"]:
            return False, "Attempt number mismatch"

    return True, "Valid result"


def accept_result(message):
    """Store a new valid result and record acceptance once.

    Returns True only if this call stored the result. If another result
    was stored first, returns False and records nothing as accepted.
    """
    task_id = message["task_id"]
    worker_id = message["worker_id"]
    attempt_num = message["attempt_num"]
    result_data = protocol.decode_task_result(message["payload"])

    stored = result_storage.store_result(
        task_id,
        worker_id,
        attempt_num,
        result_data,
    )
    if not stored:
        return False

    statistics.record_result_accepted(
        task_id=task_id,
        worker_id=worker_id,
    )
    statistics.record_task_completion(task_id)
    return True


def prepare_ack(message):
    """Return the header fields Member 2 needs to encode an ACK."""
    return {
        "message_type": protocol.ACK_RESULT,
        "task_id": message["task_id"],
        "worker_id": message["worker_id"],
        "attempt_num": message["attempt_num"],
        "payload": b"",
    }


def _already_completed_response(message):
    """Build the response for a duplicate or late result.

    Same worker and attempt means retransmission of the accepted
    result. Different worker or attempt means a late result after
    reassignment. Both are ACKed so the sender stops retransmitting,
    neither overwrites the stored result, and only the retransmission
    is counted as a duplicate.
    """
    task_id = message["task_id"]
    worker_id = message["worker_id"]
    attempt_num = message["attempt_num"]
    stored_result = result_storage.get_result(task_id)

    if (stored_result is not None
            and stored_result["worker_id"] == worker_id
            and stored_result["attempt_num"] == attempt_num):
        statistics.record_duplicate_result(
            task_id=task_id,
            worker_id=worker_id,
        )
        reason = "Duplicate result"
    else:
        statistics.record_rejected_result(
            task_id=task_id,
            worker_id=worker_id,
        )
        reason = "Task already completed by another worker or attempt"

    return {
        "accepted": False,
        "ack": prepare_ack(message),
        "reason": reason,
        "retry_task": False,
    }


def process_result(message, address, worker_manager, task_manager):
    """Coordinate validation, duplicate handling, and acceptance."""
    task_id = message.get("task_id") if isinstance(message, dict) else None
    worker_id = message.get("worker_id") if isinstance(message, dict) else None
    statistics.record_result_received(
        task_id=task_id,
        worker_id=worker_id,
    )

    already_completed = (
        task_id is not None and check_duplicate(task_id)
    )

    is_valid, reason = validate_result(
        message,
        address,
        worker_manager,
        task_manager,
        check_assignment=not already_completed,
    )
    if not is_valid:
        statistics.record_rejected_result(
            task_id=task_id,
            worker_id=worker_id,
        )
        return {
            "accepted": False,
            "ack": None,
            "reason": reason,
            "retry_task": False,
        }

    if already_completed:
        return _already_completed_response(message)

    result_data = protocol.decode_task_result(message["payload"])

    # An ERROR outcome is not a completed computation. ACK it so this
    # worker stops retransmitting, but tell the server/task manager to
    # make the task available again instead of counting it complete.
    # SUCCESS and NOT_FOUND are both valid completed outcomes.
    if result_data.get("status") == protocol.ERROR:
        statistics.record_rejected_result(
            task_id=task_id,
            worker_id=worker_id,
        )
        return {
            "accepted": False,
            "ack": prepare_ack(message),
            "reason": "Worker reported ERROR; task must be retried",
            "retry_task": True,
        }

    if not accept_result(message):
        # Another result was stored first, for example if result
        # handling later becomes multi-threaded.
        return _already_completed_response(message)

    return {
        "accepted": True,
        "ack": prepare_ack(message),
        "reason": "Result accepted",
        "retry_task": False,
    }
