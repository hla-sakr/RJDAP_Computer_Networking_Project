"""Storage for accepted RJDAP results.

Exactly-once rule: the first accepted result for a task is stored.
Later attempts to store the same task do not overwrite it.
"""

from threading import Lock

_results = {}
_lock = Lock()


def _copy_result(record):
    """Return a copy so callers cannot mutate stored state."""
    copied = record.copy()
    if isinstance(copied.get("result"), dict):
        copied["result"] = copied["result"].copy()
    return copied


def store_result(task_id, worker_id, attempt_num, result):
    """Store an accepted result if this task has none yet.

    Returns True if stored, False if a result already exists for the
    task. The existing result is never overwritten.
    """
    with _lock:
        if task_id in _results:
            return False
        _results[task_id] = {
            "task_id": task_id,
            "worker_id": worker_id,
            "attempt_num": attempt_num,
            "result": result.copy() if isinstance(result, dict) else result,
        }
        return True


def get_result(task_id):
    """Return a copy of the stored result, or None if not stored."""
    with _lock:
        record = _results.get(task_id)
        return _copy_result(record) if record is not None else None


def get_all_results():
    """Return copies of all stored results."""
    with _lock:
        return [_copy_result(record) for record in _results.values()]


def is_task_completed(task_id):
    """Return True if a result has already been accepted for this task."""
    with _lock:
        return task_id in _results


def get_completed_count():
    """Return the number of tasks with accepted results."""
    with _lock:
        return len(_results)


def get_completed_task_ids():
    """Return the set of task IDs with accepted results."""
    with _lock:
        return set(_results)


def get_worker_result_counts():
    """Return how many accepted results each worker produced."""
    counts = {}
    with _lock:
        for record in _results.values():
            worker_id = record["worker_id"]
            counts[worker_id] = counts.get(worker_id, 0) + 1
    return counts


def reset_results():
    """Clear all stored results for a new run."""
    with _lock:
        _results.clear()
