# Manages worker registration, IDs, heartbeats, and worker status.

import time #measure how much time has passed since the last heartbeat.


# Worker configuration
HEARTBEAT_INTERVAL = 2 #Expected time between heartbeats.
HEARTBEAT_TIMEOUT = 6 #Maximum time without a heartbeat before marking a worker inactive.


class WorkerManager: #the object will manage the registered workers.

    def __init__(self):

        # Stores information about all registered workers.
        self.workers = {}

        # Generates a unique ID for each new worker.
        self.next_worker_id = 1

    # Register a new worker or return its existing ID.
    #This function receives the worker's network address.
    #For UDP, the address is a tuple: (IP address, port number).
    def register_worker(self, address):

        # Check whether this worker has already registered.
        for worker_id, worker in self.workers.items():

            # Compare the worker's IP address and UDP port.
            if worker["address"] == address:

                # Update the last time we heard from this worker.
                worker["last_heartbeat"] = time.monotonic()

                # Make the worker active again.
                worker["status"] = "ACTIVE"

                print(f"Worker {worker_id} already registered.")

                return worker_id

        # If the loop finishes without finding the address
        # Assign a new ID to a worker that has not registered before.
        worker_id = self.next_worker_id

        # Prepare the next unique ID.
        self.next_worker_id += 1

        # Store the new worker's information.
        self.workers[worker_id] = {
            "address": address,
            "status": "ACTIVE",
            "last_heartbeat": time.monotonic()
        }

        print(f"Worker {worker_id} registered.")

        return worker_id

    # Update the heartbeat of a registered worker.
    def update_heartbeat(self, worker_id, address):

        # Check whether the Worker ID exists.
        if worker_id not in self.workers:
            return False

        # Verify that the packet came from the registered address.
        if self.workers[worker_id]["address"] != address:
            return False

        # Update the last heartbeat reception time.
        self.workers[worker_id]["last_heartbeat"] = time.monotonic()

        # Mark the worker as active.
        self.workers[worker_id]["status"] = "ACTIVE"

        return True

    # Detect workers that have stopped sending heartbeats.
    def check_inactive_workers(self):

        # Get the current monotonic time.
        current_time = time.monotonic()

        # Store IDs of workers that have just become inactive.
        newly_inactive_workers = []

        # Check every registered worker.
        for worker_id, worker in self.workers.items():

            # Calculate the time since the last heartbeat.
            elapsed = current_time - worker["last_heartbeat"]

            # Check whether the heartbeat timeout has expired.
            if elapsed >= HEARTBEAT_TIMEOUT:

                # Avoid reporting the same inactive worker repeatedly.
                if worker["status"] != "INACTIVE":

                    # Change the worker's status.
                    worker["status"] = "INACTIVE"

                    # Add its ID to the returned list.
                    newly_inactive_workers.append(worker_id)

                    print(f"Worker {worker_id} is now INACTIVE.")

        # Return only workers that became inactive during this check.
        return newly_inactive_workers

    # Return information about a specific worker.
    def get_worker(self, worker_id):

        return self.workers.get(worker_id)

    # Return all registered workers.
    def get_workers(self):

        return self.workers

    # Return only workers whose status is ACTIVE.
    def get_active_workers(self):

        active_workers = {}

        for worker_id, worker in self.workers.items():

            if worker["status"] == "ACTIVE":

                active_workers[worker_id] = worker

        return active_workers

    # Manually mark a registered worker as inactive.
    def mark_worker_inactive(self, worker_id):

        if worker_id not in self.workers:
            return False

        self.workers[worker_id]["status"] = "INACTIVE"

        return True