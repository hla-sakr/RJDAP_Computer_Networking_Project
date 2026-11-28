
import csv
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
# Store events for CSV export.
_event_log = []

# Protect shared statistics if multiple threads access them.
_lock = Lock()
def _get_timestamp():
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


def _validate_duration(duration_ms):
    """Check that a duration is a valid non-negative number."""

    if isinstance(duration_ms, bool):
        raise ValueError("Duration must be a non-negative number")

    if not isinstance(duration_ms, (int, float)):
        raise ValueError("Duration must be a number")

    if duration_ms < 0:
        raise ValueError("Duration cannot be negative")


def _record_counter_event(metric, identifier=None):
    """Record a counter event in the CSV event log."""

    _event_log.append({
        "timestamp": _get_timestamp(),
        "metric": metric,
        "identifier": identifier,
        "value": 1,
        "unit": "count"
    })


def record_result_received():
    """Count received TASK_RESULT messages."""

    with _lock:
        _statistics["total_results_received"] += 1

        _record_counter_event("result_received")


def record_result_accepted():
    """Count successfully accepted results."""

    with _lock:
        _statistics["accepted_results"] += 1

        _record_counter_event("result_accepted")


def record_duplicate_result():
    """Count duplicate result retransmissions."""

    with _lock:
        _statistics["duplicate_results_dropped"] += 1

        _record_counter_event("duplicate_result")


def record_rejected_result():
    """Count rejected results."""

    with _lock:
        _statistics["rejected_results"] += 1

        _record_counter_event("result_rejected")


def record_ack_sent():
    """Count successfully sent ACK_RESULT messages."""

    with _lock:
        _statistics["ack_sent_count"] += 1

        _record_counter_event("ack_sent")


def record_task_reassignment(task_id=None):
    """Count tasks reassigned to another worker."""

    with _lock:
        _statistics["reassigned_task_count"] += 1

        _record_counter_event(
            "task_reassigned",
            identifier=task_id
        )


def record_worker_idle_time(worker_id, idle_time_ms):
    """
    Record how long a worker spent waiting for a task.

    Parameters:
        worker_id: ID of the worker.
        idle_time_ms: Measured idle duration in milliseconds.
    """

    _validate_duration(idle_time_ms)

    measurement = {
        "timestamp": _get_timestamp(),
        "worker_id": worker_id,
        "idle_time_ms": idle_time_ms
    }

    with _lock:
        _worker_idle_measurements.append(measurement)

        _event_log.append({
            "timestamp": measurement["timestamp"],
            "metric": "worker_idle_time",
            "identifier": worker_id,
            "value": idle_time_ms,
            "unit": "ms"
        })

def record_completion_time(task_id, completion_time_ms):
    """
    Record how long a task took to complete.

    Parameters:
        task_id: ID of the completed task.
        completion_time_ms: Measured duration in milliseconds.
    """

    _validate_duration(completion_time_ms)

    measurement = {
        "timestamp": _get_timestamp(),
        "task_id": task_id,
        "completion_time_ms": completion_time_ms
    }

    with _lock:
        _completion_measurements.append(measurement)

        _event_log.append({
            "timestamp": measurement["timestamp"],
            "metric": "task_completion_time",
            "identifier": task_id,
            "value": completion_time_ms,
            "unit": "ms"
        })



def get_statistics():
    """
    Return a snapshot of all collected statistics,
    including totals and averages for time measurements.
    """

    with _lock:
        result = _statistics.copy()

        idle_values = [
            item["idle_time_ms"]
            for item in _worker_idle_measurements
        ]

        completion_values = [
            item["completion_time_ms"]
            for item in _completion_measurements
        ]

        result["total_worker_idle_time_ms"] = sum(idle_values)

        result["average_worker_idle_time_ms"] = (
            sum(idle_values) / len(idle_values)
            if idle_values else 0
        )

        result["total_completion_time_ms"] = sum(completion_values)

        result["average_completion_time_ms"] = (
            sum(completion_values) / len(completion_values)
            if completion_values else 0
        )

        result["worker_idle_measurements"] = [
            item.copy() for item in _worker_idle_measurements
        ]

        result["completion_time_measurements"] = [
            item.copy() for item in _completion_measurements
        ]

        return result


def export_measurements_csv(filename="measurements.csv"):
    """
    Export all recorded events and time measurements to a CSV file.

    Parameters:
        filename: Destination CSV file name.

    Returns:
        The filename that was written.
    """

    with _lock:
        events = [event.copy() for event in _event_log]

    fieldnames = [
        "timestamp",
        "metric",
        "identifier",
        "value",
        "unit"
    ]

    with open(filename, "w", newline="", encoding="utf-8") as csv_file:

        writer = csv.DictWriter(
            csv_file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(events)

    return filename
