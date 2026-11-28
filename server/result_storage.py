# result_storage.py

_results = {}

#Store the accepted result for a task.
def store_result(task_id, worker_id, attempt_num, result):
    _results[task_id] = {
        "task_id": task_id,
        "worker_id": worker_id,
        "attempt_num": attempt_num,
        "result": result,
    }

#Return the stored result, or None if it has not been stored.
def get_result(task_id):
    return _results.get(task_id)

#Return all stored results.
def get_all_results():
    return list(_results.values())

#Return True if a result has been stored for this task.
def is_task_completed(task_id):
    return task_id in _results

#Return the number of tasks with stored results.
def get_completed_count():
    return len(_results)