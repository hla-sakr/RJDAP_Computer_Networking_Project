
#(Task Management & Scheduling)

import random  
import time    
import rjdap_statistics as statistics

PENDING = "PENDING"
RUNNING = "RUNNING"
COMPLETED = "COMPLETED"
RANGE_SIZE = 1000  
TASK_SEED = 42      
TASK_TIMEOUT = 2


class TaskManager:

    def __init__(self):
        self.tasks = {}
        self.next_task_id = 1
       
    def create_task(self, task_data):
        task_id = self.next_task_id
        self.next_task_id += 1
        self.tasks[task_id] = {
            "task_id": task_id,
            "start": task_data["start"],
            "end": task_data["end"],
            "target": task_data["target"],
            "state": PENDING,        # Not sent to any worker yet.
            "worker_id": None,       # No worker owns it yet.
            "attempt_num": 0,        # 0 = never dispatched; first dispatch makes it 1.
            "assigned_time": None,   # Set by assign_task(), used by the timeout check.
            "last_worker_id": None   # Worker that got the latest dispatch. Never cleared
        }

        return task_id

    
    # Create all tasks for the experiment
    def initialize_tasks(self, total_tasks, seed=TASK_SEED):
        generator = random.Random(seed)
        for task_number in range(1, total_tasks + 1):
            start = (task_number - 1) * RANGE_SIZE
            end = task_number * RANGE_SIZE
            target = generator.randint(start, start + 2 * RANGE_SIZE - 1)

            self.create_task({
                "start": start,
                "end": end,
                "target": target
            })

        print(f"{total_tasks} tasks created.")

    def get_task(self, task_id):

        return self.tasks.get(task_id)
    
    def get_pending_task(self):

        for task in self.tasks.values():

            if task["state"] == PENDING:
                return task

        return None
    
    def assign_task(self, task_id, worker_id):

        task = self.get_task(task_id)

        # Only an existing, PENDING task can be assigned.
        if task is None:
            print(f"Cannot assign Task {task_id}: task does not exist.")
            return None

        if task["state"] != PENDING:
            print(f"Cannot assign Task {task_id}: state is {task['state']}.")
            return None

        #task["state"] = RUNNING
        #task["worker_id"] = worker_id
        if task["last_worker_id"] is not None and task["last_worker_id"] != worker_id:
            statistics.record_task_reassignment(task_id)

        task["state"] = RUNNING
        task["worker_id"] = worker_id
        task["last_worker_id"] = worker_id 

        task["attempt_num"] += 1                  # Every dispatch is a new attempt
        task["assigned_time"] = time.monotonic()  # Start the timeout clock

        return task["attempt_num"]
    
    # Return a list of this worker's unfinished (RUNNING) tasks.
    # An empty list means the worker is free.
    def get_worker_tasks(self, worker_id):

        worker_tasks = []

        for task in self.tasks.values():

            if task["worker_id"] == worker_id and task["state"] == RUNNING:
                worker_tasks.append(task)

        return worker_tasks

    # Only a RUNNING task has a current assignment. Otherwise returns None.
    def get_task_assignment(self, task_id):

        task = self.get_task(task_id)

        if task is None or task["state"] != RUNNING:
            return None

        return {
            "worker_id": task["worker_id"],
            "attempt_num": task["attempt_num"]
        }
    

    # Returns True if the state changed, False if the change was refused.
    def update_task_state(self, task_id, state):

        task = self.get_task(task_id)

        if task is None:
            print(f"Cannot update Task {task_id}: task does not exist.")
            return False

        if state not in (PENDING, RUNNING, COMPLETED):
            print(f"Cannot update Task {task_id}: unknown state {state}.")
            return False

        if task["state"] == COMPLETED:
            print(f"Cannot update Task {task_id}: it is already COMPLETED.")
            return False
        
        if state == COMPLETED and task["state"] != RUNNING:
            print(f"Cannot complete Task {task_id}: it is not RUNNING.")
            return False

        if state == RUNNING:
            print(f"Cannot set Task {task_id} to RUNNING here: use assign_task().")
            return False

        task["state"] = state

        if state == PENDING:
            task["worker_id"] = None
            task["assigned_time"] = None

        return True
    
    # Called by the server when a worker becomes inactive (no heartbeat for 6 s).
    # Returns that worker's unfinished tasks to PENDING so other workers can take them.
    # Returns the list of reassigned Task IDs.
    def reassign_worker_tasks(self, worker_id):

        reassigned_ids = []

        for task in self.get_worker_tasks(worker_id):

            task_id = task["task_id"]

            if self.update_task_state(task_id, PENDING):
                reassigned_ids.append(task_id)
                #statistics.record_task_reassignment(task_id)

        if reassigned_ids:
            print(f"Worker {worker_id} inactive: tasks {reassigned_ids} returned to PENDING.")

        return reassigned_ids
    
    # return tasks that have been RUNNING too long to PENDING.
    # Catches a lost TASK_DISPATCH while the worker is still alive.
    # The server calls this once per loop. Returns the list of timed-out Task IDs.
    def check_task_timeouts(self):

        current_time = time.monotonic()
        timed_out_ids = []

        for task in self.tasks.values():

            # Only tasks that are out with a worker can time out.
            if task["state"] != RUNNING:
                continue

            elapsed = current_time - task["assigned_time"]

            if elapsed >= TASK_TIMEOUT:

                task_id = task["task_id"]

                if self.update_task_state(task_id, PENDING):
                    timed_out_ids.append(task_id)
                    #statistics.record_task_reassignment(task_id)

        if timed_out_ids:
            print(f"Task timeout: tasks {timed_out_ids} returned to PENDING.")

        return timed_out_ids
    
    # Return a list of all PENDING tasks (waiting to be dispatched).
    def get_pending_tasks(self):

        pending_tasks = []

        for task in self.tasks.values():
            if task["state"] == PENDING:
                pending_tasks.append(task)

        return pending_tasks

    # Return a list of all COMPLETED tasks.
    def get_completed_tasks(self):

        completed_tasks = []

        for task in self.tasks.values():
            if task["state"] == COMPLETED:
                completed_tasks.append(task)

        return completed_tasks

    # Count tasks in each state, plus the total.
    # Example: {"PENDING": 950, "RUNNING": 4, "COMPLETED": 46, "TOTAL": 1000}
    def get_task_count(self):

        counts = {
            PENDING: 0,
            RUNNING: 0,
            COMPLETED: 0
        }

        for task in self.tasks.values():
            counts[task["state"]] += 1

        counts["TOTAL"] = len(self.tasks)

        return counts

    