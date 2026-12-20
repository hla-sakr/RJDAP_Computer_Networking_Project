# RJDAP: Reliable Job Dispatch & Aggregation Protocol

**Computer Networks Major Task — Fall 2026**
**Project 2 — Distributed Fleet Defense**

RJDAP is a custom application-layer protocol over UDP for dispatching stateless computational tasks from one central server to a pool of workers and aggregating exactly one accepted result per task. The implementation also handles worker heartbeats, task reassignment, result retransmission, acknowledgments, and duplicate suppression.

The repository implements and evaluates a numeric-search workload: the server divides a deterministic range of 1,000 tasks, sends each task to an active worker, and the worker searches `[start, end)` for `target`. A result is `SUCCESS` when found, `NOT_FOUND` when absent, or `ERROR` when computation fails.

## Main Objectives

- Distribute 1,000 stateless numeric-search tasks among at least four workers.
- Detect failed or inactive workers and reassign unfinished tasks.
- Reclaim tasks whose dispatch or execution is too slow.
- Retransmit unacknowledged results and avoid counting duplicate results twice.
- Preserve progress under lost, delayed, or reordered UDP datagrams.
- Record packet-level logs, per-run measurements, PCAP evidence, summaries, and plots.

## System Architecture

```mermaid
flowchart LR
    S[Server<br/>Task queue and state]
    P[protocol.py<br/>Packet encoding and validation]
    W1[Worker 1]
    W2[Worker 2]
    W3[Worker 3]
    W4[Worker 4]

    S --- P
    P <-->|UDP :2006| W1
    P <-->|UDP :2006| W2
    P <-->|UDP :2006| W3
    P <-->|UDP :2006| W4
```

### Server responsibilities

The server binds a UDP socket, registers workers, starts the run after the required worker count is reached, dispatches one task at a time to each free worker, and monitors timers and heartbeats.

- `server/worker_manager.py` assigns unique Worker IDs, verifies source addresses, stores heartbeats, and marks workers inactive after six seconds.
- `server/task_manager.py` keeps tasks in `PENDING`, `RUNNING`, or `COMPLETED` state and creates deterministic task ranges.
- `server/result_manager.py` validates results, rejects stale or invalid results, and coordinates exactly-once acceptance.
- `server/result_storage.py` stores the first accepted result for each task and prevents overwriting it.
- `server/rjdap_statistics.py` collects completion, reassignment, duplicate, ACK, rejection, and worker idle metrics and exports `measurements.csv`.

### Worker responsibilities

The worker registers once, sends a heartbeat every two seconds, receives and reassembles task fragments, executes the numeric search, sends `TASK_RESULT`, and retransmits while waiting for a matching `ACK_RESULT`.

Incoming `TASK_DISPATCH` packets received while waiting for an ACK are preserved in a queue rather than discarded, allowing the worker to process the next task after the ACK wait completes.

### Protocol module

`protocol/protocol.py` is shared by server and worker code. It encodes and decodes the fixed header, validates message semantics and checksums, encodes task and result payloads, and implements task-fragment reassembly.

## How the Protocol Works

1. **Registration:** The worker sends `WORKER_JOIN` from its UDP source address. The server assigns a Worker ID and replies with `WORKER_ACCEPT`. Re-registration from the same source address returns the existing Worker ID.
2. **Liveness:** The worker sends `HEARTBEAT` every two seconds. A worker is marked inactive after six seconds without a heartbeat.
3. **Dispatch:** When enough active workers exist and a worker is free, the server creates or increments the task attempt, assigns it to that worker, and sends `TASK_DISPATCH`.
4. **Execution:** The worker reassembles all dispatch fragments for `(Task ID, Worker ID, Attempt Number)`, validates the task range, and computes a `SUCCESS`, `NOT_FOUND`, or `ERROR` result.
5. **Result and ACK:** The worker sends `TASK_RESULT` with the same Task ID, Worker ID, and attempt number as the dispatch. The server validates the source, assignment, attempt, and result payload, then sends a matching `ACK_RESULT`.
6. **Retransmission:** If no matching ACK is received, the worker waits 300 ms and retransmits the result. The implementation allows one initial transmission plus three retransmissions.
7. **Timeout and reassignment:** A task assigned for two seconds is returned to `PENDING` when `check_task_timeouts()` runs. A task owned by an inactive worker is also returned to `PENDING`. The next free worker increments the attempt number. Reassignment is counted only when a task is sent to a different worker.
8. **Duplicate handling:** The server stores at most one result per task. A retransmission from the same worker and attempt is counted as a duplicate. An old result from another worker or attempt is rejected but acknowledged, so the stale worker stops retransmitting. Accepted `SUCCESS` and `NOT_FOUND` outcomes complete a task; `ERROR` is acknowledged but retried.

### Fragmentation and Reassembly

Each complete task dispatch payload is currently only 12 bytes, so the normal implementation sends it as one fragment. The protocol nevertheless supports larger data:

- Fragment payload: 2-byte fragment index + 2-byte total fragment count + fragment data.
- Maximum fragment data size: 492 bytes.
- Maximum application packet size: 512 bytes.
- Reassembly key: `(Task ID, Worker ID, Attempt Number)`.
- The reassembler supports out-of-order fragments, identical duplicate fragments, conflict detection, incomplete-assembly expiration after five seconds, a 16 MiB task-size limit, and 128 concurrent assemblies.
- A reassembled attempt is remembered for 60 seconds so duplicate dispatch packets do not execute the same task again.

These fragment limits are protocol implementation support; the repository's generated numeric task data does not require fragmentation.

## Protocol Message Format

Every datagram is big-endian and uses the Python `struct` format `!BBIHHHI`.

| Field | Size | Offset | Description |
|---|---:|---:|---|
| Version | 1 byte | 0 | Protocol version; implemented value is `1` |
| Message Type | 1 byte | 1 | One of the six message types below |
| Task ID | 4 bytes | 2–5 | Task identifier; `0` for task-independent messages |
| Worker ID | 2 bytes | 6–7 | Worker identifier; `0` before registration |
| Attempt Number | 2 bytes | 8–9 | Dispatch attempt, starting at `1` |
| Payload Length | 2 bytes | 10–11 | Exact payload size |
| Payload Checksum | 4 bytes | 12–15 | CRC32 of payload bytes only |
| Payload | 0–496 bytes | 16+ | Message-specific data |

The complete datagram is at most 512 bytes. Receivers reject truncated or oversized datagrams, unsupported versions or message types, field/rule violations, payload-length mismatches, and checksum mismatches.

### Message Types

| Code | Name | Direction | Required Header | Payload |
|---:|---|---|---|---|
| 1 | `WORKER_JOIN` | Worker → Server | Task `0`, Worker `0`, Attempt `0` | Empty |
| 2 | `HEARTBEAT` | Worker → Server | Task `0`, assigned Worker ID, Attempt `0` | Empty |
| 3 | `TASK_DISPATCH` | Server → Worker | Task ID, Worker ID, Attempt ≥ `1` | Fragment payload |
| 4 | `TASK_RESULT` | Worker → Server | Task ID, Worker ID, copied Attempt | 5 bytes |
| 5 | `ACK_RESULT` | Server → Worker | Copied Task/Worker/Attempt values | Empty |
| 6 | `WORKER_ACCEPT` | Server → Worker | Task `0`, assigned Worker ID, Attempt `0` | Empty |

`WORKER_ACCEPT` is an implementation extension that completes worker registration.

### Payload Formats

**TASK_DISPATCH fragment**

| Field | Format | Size |
|---|---|---:|
| Fragment index | unsigned 16-bit, big-endian | 2 bytes |
| Total fragments | unsigned 16-bit, big-endian | 2 bytes |
| Fragment data | bytes | remainder |

After reassembly, task data is 12 bytes encoded as `!III`:

| Field | Type | Meaning |
|---|---|---|
| Start | uint32 | Inclusive range start |
| End | uint32 | Exclusive range end |
| Target | uint32 | Numeric target |

**TASK_RESULT**

| Field | Type | Value |
|---|---|---|
| Status | uint8 | `1` SUCCESS, `2` NOT_FOUND, `3` ERROR |
| Result | uint32 | Found value for SUCCESS; `0` for NOT_FOUND; application-defined code for ERROR |

The result payload uses `!BI`, for a total of five bytes.

## Implemented Features

### Complete

- Shared binary protocol encoding and decoding.
- Header, payload, checksum, version, and message-field validation.
- UDP worker registration and unique Worker IDs.
- Two-second heartbeats and six-second inactivity detection.
- Deterministic queue generation for 1,000 tasks.
- Task assignment and timeout-based reassignment.
- Worker crash detection and reassignment.
- Task fragmentation and reassembly infrastructure.
- Out-of-order fragment handling and duplicate-fragment suppression.
- Worker-side result retransmission and matching ACK validation.
- Server-side accepted-result storage and duplicate suppression.
- ACK generation for duplicate and stale results.
- Packet, server, and worker logs.
- Per-run CSV measurements and four-scenario summaries.
- Unit tests for protocol, fragmentation, task management, result storage, and worker behavior.

### Partial or Scope-Limited

- Worker recovery after the retry limit is limited to logging; the worker does not return to a robust `DISCONNECTED` recovery state.
- No authentication, encryption, persistence, or worker ID recovery after server restart.
- ACK retransmission at the server is **not** performed continuously; the worker handles lost ACKs by retransmitting the result. The server keeps the LINGER period for run shutdown, but no dedicated ACK retransmission loop is implemented.
- The task timeout is two seconds and heartbeats are fixed, rather than adaptive RTT-based timers.
- No automated cross-host discovery or configuration: localhost and UDP port `2006` are the repository defaults.
- The repository's four experiments were manually/Windows-Clumsy oriented; it does not contain a `run_experiments.sh` or Linux `tc netem` automation script.

## Repository Structure

```text
RJDAP_Computer_Networking_Project/
├── protocol/
│   ├── protocol.py              # Header, payload, checksum, and fragmentation implementation
│   ├── test_protocol.py         # Protocol encoding/decoding and validation tests
│   └── test_fragmentation.py    # Reassembly and duplicate-fragment tests
├── server/
│   ├── server.py                # UDP server and main event loop
│   ├── worker_manager.py        # Registration, address verification, and heartbeat state
│   ├── task_manager.py          # PENDING/RUNNING/COMPLETED task state and scheduling
│   ├── result_manager.py        # Validation and exactly-once acceptance logic
│   ├── result_storage.py        # First-result-wins storage
│   ├── rjdap_statistics.py      # Counters, timers, idle metrics, and CSV export
│   ├── test_task_manager.py
│   └── test_result_storage.py
├── worker/
│   ├── worker.py                # Full worker loop
│   ├── test_worker.py
│   └── RJDAP Worker PH2.pdf     # Phase 2 worker report/record
├── documentation/
│   ├── Team(8)_Mini-RFC Draft.docx
│   ├── NetworksProposalPhase1.pdf
│   └── Assumptions git.txt
├── results/
│   ├── baseline/
│   ├── worker_crash/
│   ├── severe_loss/
│   ├── delayed_acks/
│   ├── plots/
│   ├── summary.csv
│   ├── summary_minmedmax.csv
│   └── script_output.txt
├── summarize_results.py         # Summarizes runs and generates plots
├── check_captures.py            # Capture-validation utility duplicated from the analysis output
└── README.md
```

## Requirements and Installation

- Python 3.8 or newer; the repository reports Python 3.12 for development/testing.
- Server, worker, and protocol code use only the Python standard library.
- `matplotlib` is required only for regenerating plots with `summarize_results.py`.
- PCAPNG files were captured on Windows using packet-capture tooling; packet impairment used Clumsy for the recorded experiments.
- Linux `tc netem`, Wireshark/tcpdump, and Windows Clumsy are optional external tools, not Python dependencies.

Clone and enter the repository:

```bash
git clone https://github.com/hla-sakr/RJDAP_Computer_Networking_Project.git
cd RJDAP_Computer_Networking_Project
```

The server and worker require no package installation. On a machine with no `matplotlib`, install it only when generating plots:

```bash
python -m pip install matplotlib
```

Use `python3` instead of `python` on systems where it is the Python launcher.

## Running the Project

All commands are run from the repository root.

### Start the server

```bash
python server/server.py --host 127.0.0.1 --port 2006 --workers 4 --tasks 1000 --outdir results/manual_run
```

The server creates tasks, waits for four active workers, starts the timer, and exports `results/manual_run/measurements.csv` when all tasks are complete.

### Start four workers

Open four terminals and run:

```bash
python worker/worker.py
```

Repeat in the other three terminals. Each process registers with `127.0.0.1:2006`, so the default setup is suitable for one machine only.

For a worker crash experiment, set the processing delay before launching:

```bash
# Linux/macOS
RJDAP_TASK_DELAY_SECONDS=0.2 python worker/worker.py

# Windows PowerShell
$env:RJDAP_TASK_DELAY_SECONDS="0.2"
python worker/worker.py
```

The `RJDAP_TASK_DELAY_SECONDS` environment variable is optional and defaults to `0`. To crash one worker, stop or kill the process associated with the first registered Worker ID.

### Summarize recorded experiments

```bash
python summarize_results.py
```

This reads the 20 run folders under `results/`, regenerates `summary.csv`, `summary_minmedmax.csv`, and the PNG plots. The source script also references `analysis/summarize_results.py`, but the actual file in this repository is at the project root.

### Run unit tests

```bash
python -m unittest discover -s protocol -p "test_*.py" -v
python -m unittest discover -s server -p "test_*.py" -v
python -m unittest discover -s worker -p "test_*.py" -v
```

## Testing and Experimental Evidence

The repository contains five runs for each of four scenarios: baseline, worker crash, 10% severe loss, and 150 ms delayed ACKs. Baseline and worker-crash worker PCAPs are present for runs 1–2 in the respective folders; most other runs have no PCAP but retain server/worker logs and measurement CSVs. All 20 recorded rows are marked passed in `results/summary.csv`.

| Scenario | Repository setup | Evidence |
|---|---|---|
| Baseline | No Clumsy impairment | 1,000 unique results in 5 runs; no duplicate or reassignment |
| Worker crash | Worker 1 hard-killed during execution; 0.2-second processing delay | 1 reassignment per run; all 1,000 tasks completed |
| Severe loss | 10% drop, outbound/loopback UDP packets to source port 2006 | 1,000 unique results in all runs; retransmissions caused duplicate suppression |
| Delayed ACKs | 150 ms lag on outbound server ACK traffic | 1,000 unique results in all runs; no duplicate ACK handling failures observed |

The recorded severe-loss median produced 118 duplicate results dropped and 10 reassigned tasks. The recorded worker-crash median was about 61.13 seconds, with 1 reassignment and zero duplicate results.

### Recorded Min / Median / Max Results

| Scenario | Completion time (ms) | Reassigned tasks | Duplicate results dropped | Mean worker idle (ms) |
|---|---:|---:|---:|---:|
| Baseline | 976.0 / 1012.5 / 1069.9 | 0 / 0 / 0 | 0 / 0 / 0 | 159.6 / 168.0 / 176.7 |
| Delayed ACKs | 46491.6 / 46560.8 / 46770.3 | 0 / 0 / 0 | 0 / 0 / 0 | 129.9 / 146.5 / 166.9 |
| Severe Loss | 78661.4 / 81802.1 / 85278.8 | 7 / 10 / 13 | 110 / 118 / 125 | 495.4 / 652.8 / 680.9 |
| Worker Crash | 60667.0 / 61131.6 / 61392.9 | 1 / 1 / 1 | 0 / 0 / 0 | 497.9 / 589.6 / 633.5 |

These values are taken from `results/summary_minmedmax.csv`. They demonstrate that the available runs completed 1,000 unique tasks, but they do not prove a general acceptance claim beyond the recorded environment.

## Limitations and Future Improvements

- Exactly-once acceptance is first-result-wins within in-memory server storage; server restart loses completed-result state.
- Duplicate suppression does not survive restart or persist across processes.
- The server is not authenticated and checks worker addresses only by IP/UDP tuple.
- The server does not retransmit ACK packets itself.
- Worker liveness and task timeout intervals are fixed; they are not derived from measured RTT.
- Task reassignment may occur after a worker timeout and may send a task to a worker repeatedly if timeouts continue.
- The worker's shutdown and retry behavior is basic: `DISCONNECTED` recovery is not fully implemented.
- Packet logging and measurement export exist, but automated Linux impairment setup and PCAP capture are not included in scripts.
- Future work could add adaptive retransmission timers, persistent result storage, ACK deduplication state, heartbeats with sequence numbers, authentication, and automatic experiment runners.

## Team Contributions

Team 8 — Computer Networks Major Task, Fall 2026.

The repository records the following contributor identities:

- Doaa Elhofy
- Fatema Alzahraa Mohamed
- Hla Mohamed Shebl Sakr
- Nour Melegy
- Malak Moustafa

Repository comments identify role ownership as:

- Protocol and fragment implementation
- ACK/result delivery and retransmission
- Task state and scheduling
- Result validation and exactly-once storage

The repository does not include a complete role-to-name contribution matrix, so individual responsibilities should not be inferred beyond these documented labels.

## References and Documentation

- [Mini-RFC Draft](documentation/Team%288%29_Mini-RFC%20Draft.docx)
- [Phase 1 Proposal](documentation/NetworksProposalPhase1.pdf)
- [Phase 2 Worker Report](worker/RJDAP%20Worker%20PH2.pdf)
- [Assumptions and Configuration Notes](documentation/Assumptions%20git.txt)
- [Summary of 20 Recorded Runs](results/summary.csv)
- [Min/Median/Max Results](results/summary_minmedmax.csv)

## Project Result

The repository demonstrates a complete local implementation and an evidence-backed evaluation of 1,000-task runs across baseline, worker-crash, 10% loss, and delayed-ACK conditions. Protocol specification goals that are not implemented or empirically proven are not represented as completed features in this README.
