
import result_storage


# Store one accepted result
result_storage.store_result(
    task_id=17,
    worker_id=3,
    attempt_num=2,
    result={"status": 1, "result": 123},
)


# Test retrieving one result
print("One result:", result_storage.get_result(17))

# Test retrieving all results
print("All results:", result_storage.get_all_results())

# Test whether tasks are completed
print("Task 17 completed:", result_storage.is_task_completed(17))
print("Task 99 completed:", result_storage.is_task_completed(99))

# Test the number of completed tasks
print("Completed count:", result_storage.get_completed_count())  
