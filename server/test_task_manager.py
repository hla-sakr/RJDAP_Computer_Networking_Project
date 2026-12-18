# Tests for task_manager.py (Member 3).
# Run from the server folder:   python test_task_manager.py -v

import unittest
import random

import rjdap_statistics as statistics
from task_manager import TaskManager, PENDING, RUNNING, COMPLETED, RANGE_SIZE


class TestTaskManager(unittest.TestCase):

    # Runs before EVERY test: each test gets a fresh TaskManager with 1000 tasks.
    def setUp(self):
        self.tm = TaskManager()
        self.tm.initialize_tasks(1000)

    # Test 1: tasks are created correctly (Decision 2).
    def test_initialize_creates_1000_pending_tasks(self):

        self.assertEqual(len(self.tm.tasks), 1000)
        self.assertEqual(sorted(self.tm.tasks.keys()), list(range(1, 1001)))

        for task_id, task in self.tm.tasks.items():
            self.assertEqual(task["state"], PENDING)
            self.assertEqual(task["attempt_num"], 0)
            self.assertIsNone(task["worker_id"])
            self.assertEqual(task["start"], (task_id - 1) * RANGE_SIZE)
            self.assertEqual(task["end"], task_id * RANGE_SIZE)
            self.assertTrue(task["start"] <= task["target"] <= task["start"] + 2 * RANGE_SIZE - 1)

    # Test 2: the same seed always gives the same tasks (reproducible experiments).
    def test_same_seed_gives_same_tasks(self):

        other = TaskManager()
        other.initialize_tasks(1000)

        for task_id in self.tm.tasks:
            self.assertEqual(self.tm.tasks[task_id]["target"], other.tasks[task_id]["target"])

    # Test 3: the next pending task is the lowest PENDING Task ID, or None if none are left.
    def test_get_pending_task_order_and_none(self):

        self.assertEqual(self.tm.get_pending_task()["task_id"], 1)

        self.tm.assign_task(1, 1)
        self.assertEqual(self.tm.get_pending_task()["task_id"], 2)

        for task_id in range(2, 1001):
            self.tm.assign_task(task_id, 1)
        self.assertIsNone(self.tm.get_pending_task())

    # Test 4: assign gives attempt 1 and RUNNING; a second assign is refused.
    def test_assign_task(self):

        self.assertEqual(self.tm.assign_task(1, 2), 1)
        self.assertEqual(self.tm.get_task(1)["state"], RUNNING)
        self.assertEqual(self.tm.get_task(1)["worker_id"], 2)

        self.assertIsNone(self.tm.assign_task(1, 3))      # Already RUNNING: refused.
        self.assertIsNone(self.tm.assign_task(5000, 3))   # Does not exist: refused.

    # Test 5: a worker is busy while it has a RUNNING task, free otherwise.
    def test_get_worker_tasks(self):

        self.assertEqual(self.tm.get_worker_tasks(2), [])
        self.tm.assign_task(1, 2)
        self.assertEqual([t["task_id"] for t in self.tm.get_worker_tasks(2)], [1])
        self.tm.update_task_state(1, COMPLETED)
        self.assertEqual(self.tm.get_worker_tasks(2), [])

    # Test 6: an assignment exists only while the task is RUNNING.
    def test_get_task_assignment_only_while_running(self):

        self.assertIsNone(self.tm.get_task_assignment(1))
        self.tm.assign_task(1, 2)
        self.assertEqual(self.tm.get_task_assignment(1), {"worker_id": 2, "attempt_num": 1})
        self.tm.update_task_state(1, COMPLETED)
        self.assertIsNone(self.tm.get_task_assignment(1))
        self.assertIsNone(self.tm.get_task_assignment(5000))

    # Test 7: COMPLETED is final and illegal changes are refused (Decision 6).
    def test_completed_is_final_and_illegal_changes_refused(self):

        self.assertFalse(self.tm.update_task_state(1, COMPLETED))  # Not RUNNING yet.
        self.tm.assign_task(1, 2)
        self.assertFalse(self.tm.update_task_state(1, RUNNING))    # Only assign_task() may.
        self.assertFalse(self.tm.update_task_state(1, "DONE"))     # Unknown state.
        self.assertTrue(self.tm.update_task_state(1, COMPLETED))
        self.assertFalse(self.tm.update_task_state(1, COMPLETED))  # Never twice.
        self.assertFalse(self.tm.update_task_state(1, PENDING))    # Never reopened.
        self.assertEqual(self.tm.get_task(1)["state"], COMPLETED)

    # Test 8: a dead worker's tasks return to PENDING and are counted (Decisions 5 and 7).
    def test_reassign_worker_tasks(self):

        before = statistics.get_statistics()["reassigned_task_count"]

        self.tm.assign_task(1, 7)
        self.tm.assign_task(2, 8)
        self.assertEqual(self.tm.reassign_worker_tasks(7), [1])
        self.assertEqual(self.tm.get_task(1)["state"], PENDING)
        #self.assertIsNone(self.tm.get_task(1)["worker_id"])
        self.assertEqual(statistics.get_statistics()["reassigned_task_count"] - before, 0)  # Not counted until re-sent.
        self.assertEqual(self.tm.get_task(2)["state"], RUNNING)    # Other worker untouched.
        self.assertEqual(self.tm.assign_task(1, 9), 2)             # Re-dispatch = attempt 2.
        self.assertEqual(self.tm.reassign_worker_tasks(99), [])    # Worker with no tasks.

        after = statistics.get_statistics()["reassigned_task_count"]
        self.assertEqual(after - before, 1)

    # Test 9: after reassignment, an old result (Worker 7, attempt 1) no longer matches.
    def test_stale_result_does_not_match(self):

        self.tm.assign_task(1, 7)
        self.tm.reassign_worker_tasks(7)
        self.assertIsNone(self.tm.get_task_assignment(1))          # PENDING: nothing to match.
        self.tm.assign_task(1, 8)
        self.assertEqual(self.tm.get_task_assignment(1), {"worker_id": 8, "attempt_num": 2})

    # Test 10: a task RUNNING too long returns to PENDING (Decision 4).
    def test_check_task_timeouts(self):

        self.tm.assign_task(1, 2)
        self.tm.assign_task(2, 3)
        self.assertEqual(self.tm.check_task_timeouts(), [])

        self.tm.get_task(1)["assigned_time"] -= 3                  # Pretend: assigned 3 s ago.
        self.assertEqual(self.tm.check_task_timeouts(), [1])
        self.assertEqual(self.tm.get_task(1)["state"], PENDING)
        self.assertEqual(self.tm.get_task(2)["state"], RUNNING)    # Fresh task untouched.
        self.assertEqual(self.tm.assign_task(1, 2), 2)

    # Test 11: full simulation with 4 fake workers, lost dispatches and crashes.
    # Every task must end COMPLETED exactly once.
    def test_simulation_all_tasks_completed_exactly_once(self):

        generator = random.Random(7)
        workers = [1, 2, 3, 4]
        completed_ids = []
        rounds = 0

        while self.tm.get_task_count()[COMPLETED] < 1000 and rounds < 100000:
            rounds += 1

            # Like Hla's dispatch_tasks(): give each free worker the next pending task.
            for worker_id in workers:
                if self.tm.get_worker_tasks(worker_id):
                    continue
                task = self.tm.get_pending_task()
                if task is None:
                    break
                self.tm.assign_task(task["task_id"], worker_id)

            # Each busy worker: 10% lost dispatch, 2% crash, otherwise success.
            for worker_id in workers:
                for task in self.tm.get_worker_tasks(worker_id):
                    chance = generator.random()
                    if chance < 0.10:
                        task["assigned_time"] -= 3                  # Lost: will time out.
                    elif chance < 0.12:
                        self.tm.reassign_worker_tasks(worker_id)    # Worker died.
                    else:
                        self.assertTrue(self.tm.update_task_state(task["task_id"], COMPLETED))
                        completed_ids.append(task["task_id"])
                        # A duplicate result must never complete it again.
                        self.assertFalse(self.tm.update_task_state(task["task_id"], COMPLETED))

            self.tm.check_task_timeouts()

        counts = self.tm.get_task_count()
        self.assertEqual(counts[COMPLETED], 1000)
        self.assertEqual(counts[PENDING], 0)
        self.assertEqual(counts[RUNNING], 0)
        self.assertEqual(sorted(completed_ids), list(range(1, 1001)))  # Each ID exactly once.
    # Test 12: a reassignment is counted only when the task goes to a DIFFERENT worker (option B).
    def test_reassignment_counted_only_for_different_worker(self):

        before = statistics.get_statistics()["reassigned_task_count"]

        # Timeout, then the SAME worker gets it again: not counted.
        self.tm.assign_task(1, 2)
        self.tm.get_task(1)["assigned_time"] -= 3
        self.tm.check_task_timeouts()
        self.tm.assign_task(1, 2)
        self.assertEqual(statistics.get_statistics()["reassigned_task_count"] - before, 0)

        # Timeout again, then a DIFFERENT worker gets it: counted once.
        self.tm.get_task(1)["assigned_time"] -= 3
        self.tm.check_task_timeouts()
        self.tm.assign_task(1, 4)
        self.assertEqual(statistics.get_statistics()["reassigned_task_count"] - before, 1)

if __name__ == "__main__":
    unittest.main()