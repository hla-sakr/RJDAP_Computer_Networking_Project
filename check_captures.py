"""
summarize_results.py  -  RJDAP Team 8, test plan section 11

Reads the 20 official runs in results/<scenario>/run1 ... run5 and makes:
  1. results/summary.csv            one row per run (20 rows, test plan columns)
  2. results/summary_minmedmax.csv  min / median / max per scenario
  3. results/plots/*.png            the plots asked for in section 11
It also prints the pass/fail check of every run and the Worker Crash kill point.

Run it from the project root:
    python analysis/summarize_results.py

Only the Python standard library and matplotlib are used
(install matplotlib once with:  python -m pip install matplotlib).
"""

import csv
import os
from datetime import datetime

import matplotlib
matplotlib.use("Agg")          # draw straight to PNG files, no window needed
import matplotlib.pyplot as plt


# ------------------------------------------------------------------
# Settings
# ------------------------------------------------------------------

RESULTS_DIR = "results"
PLOTS_DIR = os.path.join(RESULTS_DIR, "plots")
TASKS_TOTAL = 1000
RUNS = [1, 2, 3, 4, 5]

# Folder name, name used in tables, and the impairment written in summary.csv
SCENARIOS = [
    ("baseline", "Baseline", "None (Clumsy stopped)"),
    ("delayed_acks", "Delayed ACKs",
     "Clumsy Lag 150 ms; outbound only; filter: outbound and loopback and udp and udp.SrcPort == 2006"),
    ("severe_loss", "Severe Loss",
     "Clumsy Drop 10%; outbound only; filter: outbound and loopback and udp and udp.SrcPort == 2006"),
    ("worker_crash", "Worker Crash",
     "Hard kill of Worker 1 during the run (workers ran with RJDAP_TASK_DELAY_SECONDS=0.2)"),
]

# Short labels for the x axis of the plots (scenario + impairment)
PLOT_LABELS = {
    "baseline": "Baseline\nno impairment",
    "delayed_acks": "Delayed ACKs\nLag 150 ms, server-out",
    "severe_loss": "Severe Loss\nDrop 10%, server-out",
    "worker_crash": "Worker Crash\nkill Worker 1, 0.2 s/task",
}

# RJDAP message type numbers (from protocol/protocol.py)
TASK_DISPATCH = 3
TASK_RESULT = 4
ACK_RESULT = 5

# Columns of summary.csv, in the order the test plan asks for
SUMMARY_COLUMNS = [
    "scenario", "run", "tasks_total", "tasks_completed_unique",
    "duplicate_results_counted", "total_completion_time_ms",
    "reassigned_task_count", "duplicate_results_dropped", "rejected_results",
    "acks_sent", "worker_idle_time_ms_mean", "impairment", "pcap_file",
    "passed", "notes",
]

# Plot colors: one blue for the run points, dark grey for the median mark
POINT_COLOR = "#257de0"
MEDIAN_COLOR = "#191919"


# ------------------------------------------------------------------
# Step 1: read measurements.csv (the server's event log)
# ------------------------------------------------------------------

def read_measurements(run_folder):
    """Count the events in measurements.csv the same way rjdap_statistics.py does."""
    path = os.path.join(run_folder, "measurements.csv")

    accepted_task_ids = []       # one entry per result_accepted event
    completion_time_ms = None    # value of the run_finished event
    reassigned = 0
    duplicates_dropped = 0
    rejected = 0
    acks_sent = 0
    idle_total_per_worker = {}   # worker id -> sum of its idle intervals (ms)

    with open(path, newline="", encoding="utf-8") as csv_file:
        for row in csv.DictReader(csv_file):
            metric = row["metric"]

            if metric == "result_accepted":
                accepted_task_ids.append(int(row["task_id"]))
            elif metric == "run_finished":
                completion_time_ms = float(row["value"])
            elif metric == "task_reassigned":
                reassigned = reassigned + 1
            elif metric == "duplicate_result":
                duplicates_dropped = duplicates_dropped + 1
            elif metric == "result_rejected":
                rejected = rejected + 1
            elif metric == "ack_sent":
                acks_sent = acks_sent + 1
            elif metric == "worker_idle_time":
                worker = row["worker_id"]
                old_total = idle_total_per_worker.get(worker, 0.0)
                idle_total_per_worker[worker] = old_total + float(row["value"])

    # Unique accepted tasks, and how many results were accepted more than once
    unique_tasks = set(accepted_task_ids)
    duplicates_counted = len(accepted_task_ids) - len(unique_tasks)

    # Idle time: same definition as get_statistics() in rjdap_statistics.py:
    # total idle per worker, then the mean of those totals over the workers
    # that reported idle time.
    if len(idle_total_per_worker) > 0:
        idle_mean = sum(idle_total_per_worker.values()) / len(idle_total_per_worker)
    else:
        idle_mean = 0.0

    return {
        "unique_accepted": len(unique_tasks),
        "all_ids_present": unique_tasks == set(range(1, TASKS_TOTAL + 1)),
        "duplicates_counted": duplicates_counted,
        "completion_time_ms": completion_time_ms,
        "reassigned": reassigned,
        "duplicates_dropped": duplicates_dropped,
        "rejected": rejected,
        "acks_sent": acks_sent,
        "idle_mean_ms": idle_mean,
    }


# ------------------------------------------------------------------
# Step 2: read server_packets.log (one line per packet, with time)
# ------------------------------------------------------------------

def read_packet_log(run_folder):
    """Return a list of packets. Each packet is a dictionary."""
    path = os.path.join(run_folder, "server_packets.log")
    packets = []

    with open(path, encoding="utf-8", errors="replace") as log_file:
        for line in log_file:
            parts = line.split()
            # Packet lines look like:
            # 2026-12-19T20:01:55.488 SEND peer=127.0.0.1:50123 type=3 task=1 worker=1 attempt=1 bytes=32
            if len(parts) < 8 or parts[1] not in ("SEND", "RECV"):
                continue   # skip FRAGMENT and RESULT_IGNORED lines

            fields = {}
            for part in parts[2:]:
                name, value = part.split("=", 1)
                fields[name] = value

            packets.append({
                "time": datetime.strptime(parts[0], "%Y-%m-%dT%H:%M:%S.%f"),
                "direction": parts[1],
                "type": int(fields["type"]),
                "task": int(fields["task"]),
                "worker": int(fields["worker"]),
                "attempt": int(fields["attempt"]),
            })

    return packets


def count_packets(packets, direction, message_type):
    """Count packets with this direction (SEND/RECV) and message type."""
    count = 0
    for packet in packets:
        if packet["direction"] == direction and packet["type"] == message_type:
            count = count + 1
    return count


# ------------------------------------------------------------------
# Step 3: Worker Crash - find when Worker 1 died, from the packet log
# ------------------------------------------------------------------

def find_kill_point(packets):
    """Worker 1's last packet = the last sign of life before the kill."""
    last_packet_from_worker1 = None
    first_dispatch_time = None

    for packet in packets:
        if packet["direction"] == "SEND" and packet["type"] == TASK_DISPATCH:
            if first_dispatch_time is None:
                first_dispatch_time = packet["time"]
        if packet["direction"] == "RECV" and packet["worker"] == 1:
            last_packet_from_worker1 = packet

    kill_time = last_packet_from_worker1["time"]

    # Tasks completed before the kill = ACKs the server sent up to that moment
    completed_before_kill = 0
    for packet in packets:
        if packet["time"] > kill_time:
            break
        if packet["direction"] == "SEND" and packet["type"] == ACK_RESULT:
            completed_before_kill = completed_before_kill + 1

    # The task Worker 1 was holding = the last task dispatched to Worker 1
    held_task = None
    for packet in packets:
        if (packet["direction"] == "SEND" and packet["type"] == TASK_DISPATCH
                and packet["worker"] == 1):
            held_task = packet["task"]

    # Who finally finished that task, and with which attempt number
    finished_by = None
    finished_attempt = None
    recovered_after_s = None
    for packet in packets:
        if (packet["direction"] == "RECV" and packet["type"] == TASK_RESULT
                and packet["task"] == held_task):
            finished_by = packet["worker"]
            finished_attempt = packet["attempt"]
        if (packet["direction"] == "SEND" and packet["type"] == TASK_DISPATCH
                and packet["task"] == held_task and packet["worker"] != 1):
            recovered_after_s = (packet["time"] - kill_time).total_seconds()

    return {
        "kill_after_s": (kill_time - first_dispatch_time).total_seconds(),
        "completed_before_kill": completed_before_kill,
        "held_task": held_task,
        "finished_by": finished_by,
        "finished_attempt": finished_attempt,
        "recovered_after_s": recovered_after_s,
    }


# ------------------------------------------------------------------
# Step 4: build one summary row per run and check the pass rule
# ------------------------------------------------------------------

def make_row(folder, scenario_name, impairment, run):
    run_folder = os.path.join(RESULTS_DIR, folder, "run" + str(run))
    m = read_measurements(run_folder)
    packets = read_packet_log(run_folder)

    # Is there a capture file in this run folder?
    has_pcap = os.path.exists(os.path.join(run_folder, "capture.pcapng"))
    pcap_file = "capture.pcapng" if has_pcap else "none"

    # Pass rule from the test plan (the parts the files can show)
    problems = []
    if m["unique_accepted"] != TASKS_TOTAL or not m["all_ids_present"]:
        problems.append("unique accepted is not 1000")
    if m["duplicates_counted"] != 0:
        problems.append("a result was counted twice")
    if m["completion_time_ms"] is None:
        problems.append("run did not finish (no run_finished event)")
    for needed in ("measurements.csv", "server_packets.log", "server.log"):
        if not os.path.exists(os.path.join(run_folder, needed)):
            problems.append(needed + " missing")
    if run in (1, 2) and not has_pcap:
        problems.append("pcap missing (needed on runs 1-2)")
    passed = "yes" if len(problems) == 0 else "no"

    # Notes: facts from the packet log that explain this run
    dispatches_sent = count_packets(packets, "SEND", TASK_DISPATCH)
    results_received = count_packets(packets, "RECV", TASK_RESULT)
    notes = ("dispatches sent %d; results received %d"
             % (dispatches_sent, results_received))
    if folder == "worker_crash":
        k = find_kill_point(packets)
        notes = notes + ("; Worker 1 killed after %d tasks done (%.1f s after first dispatch); "
                         "its task %d finished by Worker %d (attempt %d)"
                         % (k["completed_before_kill"], k["kill_after_s"], k["held_task"],
                            k["finished_by"], k["finished_attempt"]))
    if len(problems) > 0:
        notes = notes + "; FAIL: " + ", ".join(problems)

    return {
        "scenario": scenario_name,
        "run": run,
        "tasks_total": TASKS_TOTAL,
        "tasks_completed_unique": m["unique_accepted"],
        "duplicate_results_counted": m["duplicates_counted"],
        "total_completion_time_ms": round(m["completion_time_ms"], 1),
        "reassigned_task_count": m["reassigned"],
        "duplicate_results_dropped": m["duplicates_dropped"],
        "rejected_results": m["rejected"],
        "acks_sent": m["acks_sent"],
        "worker_idle_time_ms_mean": round(m["idle_mean_ms"], 1),
        "impairment": impairment,
        "pcap_file": pcap_file,
        "passed": passed,
        "notes": notes,
    }


# ------------------------------------------------------------------
# Step 5: min / median / max
# ------------------------------------------------------------------

def min_median_max(values):
    """Median of 5 values = the 3rd value after sorting."""
    ordered = sorted(values)
    middle = len(ordered) // 2
    return ordered[0], ordered[middle], ordered[-1]


# ------------------------------------------------------------------
# Step 6: plots
# ------------------------------------------------------------------

def dot_plot(axis, rows, column, divide_by, y_label):
    """Draw every run as a dot, plus a short dark line at the median."""
    positions = []
    labels = []
    for index, (folder, scenario_name, _) in enumerate(SCENARIOS):
        values = []
        for row in rows:
            if row["scenario"] == scenario_name:
                values.append(row[column] / divide_by)

        x = index + 1
        positions.append(x)
        labels.append(PLOT_LABELS[folder])

        # Spread the 5 dots a little sideways so equal values stay visible
        offsets = [-0.12, -0.06, 0.0, 0.06, 0.12]
        xs = [x + offsets[i] for i in range(len(values))]
        axis.scatter(xs, values, s=40, color=POINT_COLOR, zorder=3,
                     edgecolors="white", linewidths=1)

        # Median mark and its value written next to it
        median = min_median_max(values)[1]
        axis.plot([x - 0.22, x + 0.22], [median, median], color=MEDIAN_COLOR, linewidth=2)
        axis.annotate("median %s" % format_number(median), (x + 0.25, median),
                      va="center", fontsize=8, color="#666666")

    axis.set_xticks(positions)
    axis.set_xticklabels(labels, fontsize=8)
    axis.set_xlim(0.5, len(SCENARIOS) + 0.9)
    axis.set_ylabel(y_label)
    axis.grid(axis="y", color="#e5e5e5")
    axis.set_axisbelow(True)
    for side in ("top", "right"):
        axis.spines[side].set_visible(False)


def format_number(value):
    if value == int(value):
        return str(int(value))
    return "%.1f" % value


def make_plots(rows):
    os.makedirs(PLOTS_DIR, exist_ok=True)

    # Plot 1: completion time of every run, all scenarios on one axis
    figure, axis = plt.subplots(figsize=(9, 5))
    dot_plot(axis, rows, "total_completion_time_ms", 1000, "Total completion time (s)")
    axis.set_ylim(bottom=0)
    axis.set_title("Total completion time of 1,000 tasks with 4 workers, 5 runs per scenario\n"
                   "(Clumsy filter: outbound and loopback and udp and udp.SrcPort == 2006)",
                   fontsize=10)
    figure.tight_layout()
    figure.savefig(os.path.join(PLOTS_DIR, "completion_time.png"), dpi=200)
    plt.close(figure)

    # Plot 2: the same data, one small panel per scenario, so the
    # run-to-run spread inside each scenario is visible
    figure, axes = plt.subplots(1, 4, figsize=(11, 3.8))
    for index, (folder, scenario_name, _) in enumerate(SCENARIOS):
        axis = axes[index]
        values = []
        for row in rows:
            if row["scenario"] == scenario_name:
                values.append(row["total_completion_time_ms"] / 1000)
        axis.scatter(RUNS, values, s=40, color=POINT_COLOR, zorder=3)
        median = min_median_max(values)[1]
        axis.axhline(median, color=MEDIAN_COLOR, linewidth=1.5)
        axis.set_title(PLOT_LABELS[folder], fontsize=9)
        axis.set_xticks(RUNS)
        axis.set_xlabel("Run number")
        axis.set_ylabel("Completion time (s)")
        axis.grid(axis="y", color="#e5e5e5")
        axis.set_axisbelow(True)
        # Keep some room above and below the points
        spread = max(values) - min(values)
        axis.set_ylim(min(values) - spread * 0.6 - 0.01, max(values) + spread * 0.6 + 0.01)
        for side in ("top", "right"):
            axis.spines[side].set_visible(False)
    figure.suptitle("Completion time per run (each panel has its own scale; line = median)",
                    fontsize=10)
    figure.tight_layout()
    figure.savefig(os.path.join(PLOTS_DIR, "completion_time_per_scenario.png"), dpi=200)
    plt.close(figure)

    # Plot 3: duplicates dropped and reassigned tasks, two separate panels
    figure, axes = plt.subplots(2, 1, figsize=(9, 9))
    dot_plot(axes[0], rows, "duplicate_results_dropped", 1, "Duplicate results dropped (count)")
    axes[0].set_ylim(bottom=-5)
    axes[0].set_title("Duplicate results dropped per run", fontsize=10)
    dot_plot(axes[1], rows, "reassigned_task_count", 1, "Tasks reassigned to another worker (count)")
    axes[1].set_ylim(bottom=-1)
    axes[1].set_title("Tasks reassigned to a different worker per run", fontsize=10)
    figure.suptitle("1,000 tasks, 4 workers, 5 runs per scenario", fontsize=10)
    figure.tight_layout()
    figure.savefig(os.path.join(PLOTS_DIR, "duplicates_and_reassignments.png"), dpi=200)
    plt.close(figure)


# ------------------------------------------------------------------
# Main program
# ------------------------------------------------------------------

def main():
    # 1. One row per run
    rows = []
    for folder, scenario_name, impairment in SCENARIOS:
        for run in RUNS:
            rows.append(make_row(folder, scenario_name, impairment, run))

    # 2. Save summary.csv
    summary_path = os.path.join(RESULTS_DIR, "summary.csv")
    with open(summary_path, "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=SUMMARY_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    print("Saved", summary_path, "with", len(rows), "rows")
    print()

    # 3. Pass / fail of every run
    print("Pass / fail per run")
    for row in rows:
        print("  %-13s run%d  unique=%d  counted twice=%d  passed=%s"
              % (row["scenario"], row["run"], row["tasks_completed_unique"],
                 row["duplicate_results_counted"], row["passed"]))
    print()

    # 4. Worker Crash kill points
    print("Worker Crash kill points (from server_packets.log)")
    for run in RUNS:
        packets = read_packet_log(os.path.join(RESULTS_DIR, "worker_crash", "run" + str(run)))
        k = find_kill_point(packets)
        print("  run%d  killed after %d tasks done, %.1f s after first dispatch; "
              "task %d sent to Worker %d %.1f s after the kill (attempt %d)"
              % (run, k["completed_before_kill"], k["kill_after_s"], k["held_task"],
                 k["finished_by"], k["recovered_after_s"], k["finished_attempt"]))
    print()

    # 5. Min / median / max table
    table_columns = [
        ("total_completion_time_ms", "Completion (ms)"),
        ("reassigned_task_count", "Reassigned"),
        ("duplicate_results_dropped", "Dup. dropped"),
        ("worker_idle_time_ms_mean", "Idle mean (ms)"),
    ]
    table_rows = []
    print("Min / median / max per scenario")
    print("  %-13s %-28s %-12s %-14s %s" % ("Scenario", "Completion ms", "Reassigned",
                                            "Dup. dropped", "Idle mean ms"))
    for folder, scenario_name, _ in SCENARIOS:
        out = {"scenario": scenario_name}
        printed = []
        for column, _title in table_columns:
            values = []
            for row in rows:
                if row["scenario"] == scenario_name:
                    values.append(row[column])
            low, mid, high = min_median_max(values)
            out[column + "_min"] = low
            out[column + "_median"] = mid
            out[column + "_max"] = high
            printed.append("%s / %s / %s" % (format_number(low), format_number(mid),
                                             format_number(high)))
        table_rows.append(out)
        print("  %-13s %-28s %-12s %-14s %s" % (scenario_name, printed[0], printed[1],
                                                printed[2], printed[3]))

    table_path = os.path.join(RESULTS_DIR, "summary_minmedmax.csv")
    with open(table_path, "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=list(table_rows[0].keys()))
        writer.writeheader()
        writer.writerows(table_rows)
    print()
    print("Saved", table_path)

    # 6. Plots
    make_plots(rows)
    print("Saved 3 plots in", PLOTS_DIR)


if __name__ == "__main__":
    main()
