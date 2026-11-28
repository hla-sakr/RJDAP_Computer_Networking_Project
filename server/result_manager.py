import protocol
import result_storage
import statistics



def check_duplicate(task_id):
    return result_storage.is_task_completed(task_id)

def validate_result(message, address, worker_manager, task_manager,
                    check_assignment=True):

    # 1. Check message type
    if message.get("message_type") != protocol.TASK_RESULT:
        return False, "Incorrect message type"

    # 2. Decode and validate the payload
    try:
        result_data = protocol.decode_task_result(message["payload"])
    except (ValueError, TypeError, KeyError) as error:
        return False, f"Invalid result payload: {error}"

    # 3. Check whether the worker is registered
    worker_id = message["worker_id"]
    worker = worker_manager.get_worker(worker_id)

    if worker is None:
        return False, "Worker is not registered"

    # 4. Verify the source address
    if worker["address"] != address:
        return False, "Worker address mismatch"

    # 5. Check task assignment only when required
    if check_assignment:

        task_id = message["task_id"]
        assignment = task_manager.get_task_assignment(task_id)

        if assignment is None:
            return False, "Task has no current assignment"

        if assignment["worker_id"] != worker_id:
            return False, "Worker is not assigned to this task"

        if assignment["attempt_num"] != message["attempt_num"]:
            return False, "Attempt number mismatch"

    return True, "Valid result"

def accept_result(message):
#    Store the result and update statistics.

    # 1. Extract message header information
    task_id = message["task_id"]
    worker_id = message["worker_id"]
    attempt_num = message["attempt_num"]

    # 2. Decode the result payload
    result_data = protocol.decode_task_result(message["payload"])

    # 3. Store the result
    result_storage.store_result(
        task_id,
        worker_id,
        attempt_num,
        result_data
    )

    # 4. Record result acceptance
    statistics.record_result_accepted()

    return True



def prepare_ack(message):
    """Return the header fields Member 2 needs to encode an ACK."""
    return {
        "message_type": protocol.ACK_RESULT,
        "task_id": message["task_id"],
        "worker_id": message["worker_id"],
        "attempt_num": message["attempt_num"],
        "payload": b""
    }

#if another worker has already completed the task, the server must still acknowledge the late result. 
# It must not overwrite the original result, and it must not count that late result as a duplicate.



def process_result(message, address, worker_manager, task_manager):

    # 1. Record received result
    statistics.record_result_received()

    task_id = message["task_id"]
    worker_id = message["worker_id"]
    attempt_num = message["attempt_num"]

    # 2. Check whether task is already completed
    already_completed = check_duplicate(task_id)

    # 3. Validate the result
    # If completed, skip assignment validation.
    is_valid, reason = validate_result(
        message,
        address,
        worker_manager,
        task_manager,
        check_assignment=not already_completed
    )

    if not is_valid:
        statistics.record_rejected_result()

        return {
            "accepted": False,
            "ack": None,
            "reason": reason
        }

    # 4. Handle an already-completed task
    if already_completed:

        stored_result = result_storage.get_result(task_id)

        # Same worker and attempt = retransmission
        if (stored_result["worker_id"] == worker_id and
                stored_result["attempt_num"] == attempt_num):

            statistics.record_duplicate_result()

            return {
                "accepted": False,
                "ack": prepare_ack(message),
                "reason": "Duplicate result"
            }

        # Different worker or attempt = late result
        statistics.record_rejected_result()

        return {
            "accepted": False,
            "ack": prepare_ack(message),
            "reason": "Task already completed by another worker or attempt"
        }

    # 5. Accept and store a new valid result
    accept_result(message)

    # 6. Prepare ACK for Member 2
    return {
        "accepted": True,
        "ack": prepare_ack(message),
        "reason": "Result accepted"
    }


