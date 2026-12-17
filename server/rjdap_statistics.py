"""Server-side statistics for RJDAP.

Definitions used by the test report:
- total_completion_time_ms: wall-clock time for the whole task queue,
  from start_run_timer() to finish_run_timer().
- sum_task_completion_time_ms: sum of individual per-task durations.
  With parallel workers this is NOT the queue completion time.
- worker idle time: each call to record_worker_idle_time() records one
  waiting interval. get_statistics() totals the intervals per worker and
  averages those per-worker totals across the workers that reported.
"""

import csv
import math
import os
import time
from datetime import datetime, timezone
from threading import Lock

_statistics = {
    "total_results_received": 0,
    "accepted_results": 0,
    "duplicate_results_dropped": 0,
    "rejected_results": 0,
    "ack_sent_count": 0,
    "reassigned_task_count": 0,
}

_worker_idle_measurements = []
_completion_measurements = []
_event_log = []

_run_started_at = None
_run_finished_at = None
_task_dispatch_times = {}
_completed_task_ids = set()

_lock = Lock()


def _get_timestamp():
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


def _validate_duration(duration_ms):
    """Check that a duration is a finite, non-negative number."""
    if isinstance(duration_ms, bool):
        raise ValueError("Duration must be a non-negative number")
    if not isinstance(duration_ms, (int, float)):
        raise ValueError("Duration must be a number")
    if not math.isfinite(duration_ms):
        raise ValueError("Duration must be finite")
    if duration_ms < 0:
        raise ValueError("Duration cannot be negative")


def _append_event(metric, value, unit, identifier=None,
                  task_id=None, worker_id=None):
    """Append one event. The caller must already hold _lock."""
    _event_log.append({
        "timestamp": _get_timestamp(),
        "metric": metric,
        "identifier": identifier,
        "task_id": task_id,
        "worker_id": worker_id,
        "value": value,
        "unit": unit,
    })


def _record_counter_event(metric, task_id=None, worker_id=None):
    """Record a counter event. The caller must already hold _lock."""
    _append_event(
        metric,
        value=1,
        unit="count",
        identifier=task_id if task_id is not None else worker_id,
        task_id=task_id,
        worker_id=worker_id,
    )


def reset_statistics():
    """Clear every counter, measurement, event, and timer for a new run."""
    global _run_started_at, _run_finished_at

    with _lock:
        for key in _statistics:
            _statistics[key] = 0
        _worker_idle_measurements.clear()
        _completion_measurements.clear()
        _event_log.clear()
        _task_dispatch_times.clear()
        _completed_task_ids.clear()
        _run_started_at = None
        _run_finished_at = None


def start_run_timer():
    """Start the wall-clock timer for the whole task queue.

    Call this when dispatching the queue begins, for example when the
    fourth worker has joined and the server starts assigning tasks.
    Returns True if the timer was started by this call.
    """
    global _run_started_at, _run_finished_at

    with _lock:
        if _run_started_at is not None and _run_finished_at is None:
            return False
        _run_started_at = time.perf_counter()
        _run_finished_at = None
        _append_event("run_started", value=1, unit="count")
        return True


def finish_run_timer():
    """Stop the wall-clock timer and return elapsed milliseconds.

    Call this when the last unique task result is accepted. Calling it
    again returns the same elapsed time instead of extending the run.
    """
    global _run_finished_at

    with _lock:
        if _run_started_at is None:
            raise RuntimeError("start_run_timer() was not called")
        if _run_finished_at is None:
            _run_finished_at = time.perf_counter()
            elapsed_ms = (_run_finished_at - _run_started_at) * 1000
            _append_event(
                "run_finished",
                value=elapsed_ms,
                unit="ms",
            )
        return (_run_finished_at - _run_started_at) * 1000


def _wall_clock_ms_locked():
    """Elapsed queue time in ms, or None before the timer starts."""
    if _run_started_at is None:
        return None
    end = _run_finished_at
    if end is None:
        end = time.perf_counter()
    return (end - _run_started_at) * 1000


def record_result_received(task_id=None, worker_id=None):
    """Count received TASK_RESULT messages."""
    with _lock:
        _statistics["total_results_received"] += 1
        _record_counter_event("result_received", task_id, worker_id)


def record_result_accepted(task_id=None, worker_id=None):
    """Count successfully accepted results."""
    with _lock:
        _statistics["accepted_results"] += 1
        _record_counter_event("result_accepted", task_id, worker_id)


def record_duplicate_result(task_id=None, worker_id=None):
    """Count duplicate result retransmissions."""
    with _lock:
        _statistics["duplicate_results_dropped"] += 1
        _record_counter_event("duplicate_result", task_id, worker_id)


def record_rejected_result(task_id=None, worker_id=None):
    """Count rejected results."""
    with _lock:
        _statistics["rejected_results"] += 1
        _record_counter_event("result_rejected", task_id, worker_id)


def record_ack_sent(task_id=None, worker_id=None):
    """Count successfully sent ACK_RESULT messages.

    Member 2 calls this after the server actually sends the ACK.
    """
    with _lock:
        _statistics["ack_sent_count"] += 1
        _record_counter_event("ack_sent", task_id, worker_id)


def record_task_reassignment(task_id=None, worker_id=None):
    """Count one task reassigned to another worker.

    Call once per reassigned task, not once per batch. worker_id is the
    new worker if it is known at reassignment time.
    """
    with _lock:
        _statistics["reassigned_task_count"] += 1
        _record_counter_event("task_reassigned", task_id, worker_id)


def record_worker_idle_time(worker_id, idle_time_ms):
    """Record one worker waiting interval, in milliseconds.

    Each call is one interval, not a cumulative total. For example, if
    Worker 1 waits 100 ms, works, then waits 300 ms, call this twice;
    get_statistics() reports Worker 1's total as 400 ms.
    """
    _validate_duration(idle_time_ms)

    measurement = {
        "timestamp": _get_timestamp(),
        "worker_id": worker_id,
        "idle_time_ms": idle_time_ms,
    }

    with _lock:
        _worker_idle_measurements.append(measurement)
        _append_event(
            "worker_idle_time",
            value=idle_time_ms,
            unit="ms",
            identifier=worker_id,
            worker_id=worker_id,
        )


def record_task_dispatch(task_id):
    """Remember the first dispatch time of a task.

    Later attempts do not overwrite it, so per-task completion time is
    measured from the first dispatch to acceptance of the result.
    """
    with _lock:
        _task_dispatch_times.setdefault(task_id, time.perf_counter())


def record_task_completion(task_id):
    """Record per-task completion time from first dispatch to acceptance.

    Returns the duration in milliseconds, or None if this task was
    already recorded or its dispatch was never recorded.
    """
    with _lock:
        if task_id in _completed_task_ids:
            return None
        dispatched_at = _task_dispatch_times.get(task_id)
        if dispatched_at is None:
            return None

        duration_ms = (time.perf_counter() - dispatched_at) * 1000
        _completed_task_ids.add(task_id)
        measurement = {
            "timestamp": _get_timestamp(),
            "task_id": task_id,
            "completion_time_ms": duration_ms,
        }
        _completion_measurements.append(measurement)
        _append_event(
            "task_completion_time",
            value=duration_ms,
            unit="ms",
            identifier=task_id,
            task_id=task_id,
        )
        return duration_ms


def record_completion_time(task_id, completion_time_ms):
    """Record a manually measured per-task completion duration.

    Kept for compatibility with the original interface and unit tests.
    A task is recorded only once; returns True if this call recorded it.
    """
    _validate_duration(completion_time_ms)

    measurement = {
        "timestamp": _get_timestamp(),
        "task_id": task_id,
        "completion_time_ms": completion_time_ms,
    }

    with _lock:
        if task_id in _completed_task_ids:
            return False
        _completed_task_ids.add(task_id)
        _completion_measurements.append(measurement)
        _append_event(
            "task_completion_time",
            value=completion_time_ms,
            unit="ms",
            identifier=task_id,
            task_id=task_id,
        )
        return True


def get_statistics():
    """Return a snapshot of all collected statistics."""
    with _lock:
        result = _statistics.copy()

        idle_totals_by_worker = {}
        for item in _worker_idle_measurements:
            worker_id = item["worker_id"]
            idle_totals_by_worker[worker_id] = (
                idle_totals_by_worker.get(worker_id, 0)
                + item["idle_time_ms"]
            )

        total_idle_ms = sum(idle_totals_by_worker.values())
        result["worker_idle_totals_ms"] = idle_totals_by_worker
        result["total_worker_idle_time_ms"] = total_idle_ms
        # Mean of the per-worker totals: this is the report definition.
        result["average_worker_idle_time_ms"] = (
            total_idle_ms / len(idle_totals_by_worker)
            if idle_totals_by_worker else 0
        )
        # Mean length of one waiting interval, kept under its own name.
        result["average_worker_idle_interval_ms"] = (
            total_idle_ms / len(_worker_idle_measurements)
            if _worker_idle_measurements else 0
        )

        completion_values = [
            item["completion_time_ms"]
            for item in _completion_measurements
        ]
        sum_task_ms = sum(completion_values)
        result["completion_measurement_count"] = len(completion_values)
        result["sum_task_completion_time_ms"] = sum_task_ms
        result["average_task_completion_time_ms"] = (
            sum_task_ms / len(completion_values)
            if completion_values else 0
        )
        # Backward-compatible alias for the per-task average.
        result["average_completion_time_ms"] = (
            result["average_task_completion_time_ms"]
        )

        # Required report metric: wall-clock time for the whole queue.
        result["total_completion_time_ms"] = _wall_clock_ms_locked()
        result["run_timer_started"] = _run_started_at is not None
        result["run_finished"] = _run_finished_at is not None

        result["worker_idle_measurements"] = [
            item.copy() for item in _worker_idle_measurements
        ]
        result["completion_time_measurements"] = [
            item.copy() for item in _completion_measurements
        ]
        return result


def export_measurements_csv(filename="measurements.csv"):
    """Export all recorded events to a CSV file.

    Pass a per-run path such as
    "results/severe_loss/run3/measurements.csv"; parent folders are
    created if they do not exist. Returns the filename written.
    """
    with _lock:
        events = [event.copy() for event in _event_log]

    directory = os.path.dirname(os.path.abspath(filename))
    os.makedirs(directory, exist_ok=True)

    fieldnames = [
        "timestamp",
        "metric",
        "identifier",
        "task_id",
        "worker_id",
        "value",
        "unit",
    ]

    with open(filename, "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(events)

    return filename
