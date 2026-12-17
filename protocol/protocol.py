"""
RJDAP Protocol Module
Reliable Job Dispatch & Aggregation Protocol

Responsibilities:
- Binary packet encoding and decoding
- Header validation
- CRC32 payload checksums
- TASK_DISPATCH and TASK_RESULT payload encoding/decoding
- TASK_DISPATCH fragmentation and reassembly

UDP packet format:
    Version          : 1 byte
    Message_Type     : 1 byte
    Task_ID          : 4 bytes
    Worker_ID        : 2 bytes
    Attempt_Num      : 2 bytes
    Payload_Length   : 2 bytes
    Payload_Checksum : 4 bytes

Total header size: 16 bytes
Maximum UDP application packet size: 512 bytes
Maximum packet payload: 496 bytes

Fragmentation:
    Fragment_Index   : 2 bytes
    Total_Fragments  : 2 bytes
    Fragment_Data    : remaining bytes

Maximum fragment data: 492 bytes
Fragment indexes are zero-based.
"""

import struct
import time
import zlib
from collections import OrderedDict


# ============================================================
# Protocol constants
# ============================================================

PROTOCOL_VERSION = 1

HEADER_FORMAT = "!BBIHHHI"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

MAX_PACKET_SIZE = 512
MAX_PAYLOAD_SIZE = MAX_PACKET_SIZE - HEADER_SIZE

FRAGMENT_HEADER_FORMAT = "!HH"
FRAGMENT_HEADER_SIZE = struct.calcsize(FRAGMENT_HEADER_FORMAT)

MAX_FRAGMENT_DATA_SIZE = MAX_PAYLOAD_SIZE - FRAGMENT_HEADER_SIZE
MAX_FRAGMENT_COUNT = 65535

DEFAULT_REASSEMBLY_TIMEOUT = 5.0
DEFAULT_MAX_TASK_SIZE = 16 * 1024 * 1024
DEFAULT_MAX_ASSEMBLIES = 128

# Completed-assembly memory (used to ignore duplicated dispatch packets)
DEFAULT_COMPLETED_TTL = 60.0
DEFAULT_MAX_COMPLETED = 1024


# ============================================================
# Message types
# ============================================================

WORKER_JOIN = 1
HEARTBEAT = 2
TASK_DISPATCH = 3
TASK_RESULT = 4
ACK_RESULT = 5
WORKER_ACCEPT = 6


MESSAGE_TYPES = {
    WORKER_JOIN,
    HEARTBEAT,
    TASK_DISPATCH,
    TASK_RESULT,
    ACK_RESULT,
    WORKER_ACCEPT,
}

# Human-readable names, useful for packet logging by other modules.
MESSAGE_NAMES = {
    WORKER_JOIN: "WORKER_JOIN",
    HEARTBEAT: "HEARTBEAT",
    TASK_DISPATCH: "TASK_DISPATCH",
    TASK_RESULT: "TASK_RESULT",
    ACK_RESULT: "ACK_RESULT",
    WORKER_ACCEPT: "WORKER_ACCEPT",
}


def message_name(message_type):
    """Return the name of a message type code (for logs)."""

    return MESSAGE_NAMES.get(message_type, f"UNKNOWN({message_type})")


# ============================================================
# Task result statuses
# ============================================================

SUCCESS = 1
NOT_FOUND = 2
ERROR = 3

RESULT_STATUSES = {
    SUCCESS,
    NOT_FOUND,
    ERROR,
}


# ============================================================
# Checksum functions
# ============================================================

def calculate_checksum(payload):
    """
    Calculate CRC32 checksum of the payload.

    The checksum covers the payload only, not the header.
    """

    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes")

    return zlib.crc32(payload) & 0xFFFFFFFF


def verify_checksum(payload, expected_checksum):
    """
    Verify the CRC32 checksum of a payload.

    Returns True if the checksum matches, otherwise False.
    """

    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes")

    if not isinstance(expected_checksum, int):
        raise TypeError("Expected checksum must be an integer")

    return calculate_checksum(payload) == expected_checksum


# ============================================================
# Header validation
# ============================================================

def validate_header_fields(
    message_type,
    task_id,
    worker_id,
    attempt_num,
):
    """
    Validate message type and semantic header fields.
    """

    for value in (message_type, task_id, worker_id, attempt_num):
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError("Header fields must be integers")

    if message_type not in MESSAGE_TYPES:
        raise ValueError("Unknown message type")

    if not 0 <= task_id <= 0xFFFFFFFF:
        raise ValueError("Task_ID must fit in 4 bytes")

    if not 0 <= worker_id <= 0xFFFF:
        raise ValueError("Worker_ID must fit in 2 bytes")

    if not 0 <= attempt_num <= 0xFFFF:
        raise ValueError("Attempt_Num must fit in 2 bytes")

    if message_type == WORKER_JOIN:
        if task_id != 0 or worker_id != 0 or attempt_num != 0:
            raise ValueError(
                "WORKER_JOIN requires Task_ID=0, "
                "Worker_ID=0, Attempt_Num=0"
            )

    elif message_type == HEARTBEAT:
        if task_id != 0 or worker_id == 0 or attempt_num != 0:
            raise ValueError(
                "HEARTBEAT requires Task_ID=0, "
                "Worker_ID>0, Attempt_Num=0"
            )

    elif message_type in (
        TASK_DISPATCH,
        TASK_RESULT,
        ACK_RESULT,
    ):
        if task_id == 0 or worker_id == 0 or attempt_num < 1:
            raise ValueError(
                "Task messages require Task_ID>0, "
                "Worker_ID>0, Attempt_Num>=1"
            )

    elif message_type == WORKER_ACCEPT:
        if task_id != 0 or worker_id == 0 or attempt_num != 0:
            raise ValueError(
                "WORKER_ACCEPT requires Task_ID=0, "
                "Worker_ID>0, Attempt_Num=0"
            )


def validate_header(
    message_type,
    task_id,
    worker_id,
    attempt_num,
):
    """
    Public header validation wrapper.

    Kept as a separate function so other project modules
    can call validate_header() directly.
    """

    return validate_header_fields(
        message_type,
        task_id,
        worker_id,
        attempt_num,
    )


# ============================================================
# Fragment encoding and decoding
# ============================================================

def encode_fragment(
    fragment_index,
    total_fragments,
    fragment_data,
):
    """
    Encode one fragment.

    Payload format:
        Fragment_Index  : 2 bytes
        Total_Fragments : 2 bytes
        Fragment_Data   : remaining bytes
    """

    if not isinstance(fragment_data, bytes):
        raise TypeError("Fragment data must be bytes")

    if not 1 <= total_fragments <= MAX_FRAGMENT_COUNT:
        raise ValueError("Invalid total fragment count")

    if not 0 <= fragment_index < total_fragments:
        raise ValueError("Invalid fragment index")

    if not 1 <= len(fragment_data) <= MAX_FRAGMENT_DATA_SIZE:
        raise ValueError("Invalid fragment data size")

    if (
        fragment_index < total_fragments - 1
        and len(fragment_data) != MAX_FRAGMENT_DATA_SIZE
    ):
        raise ValueError(
            "Non-final fragment must contain "
            f"{MAX_FRAGMENT_DATA_SIZE} bytes"
        )

    fragment_header = struct.pack(
        FRAGMENT_HEADER_FORMAT,
        fragment_index,
        total_fragments,
    )

    return fragment_header + fragment_data


def decode_fragment(payload):
    """
    Decode a fragment payload.

    Returns a dictionary containing:
        fragment_index
        total_fragments
        fragment_data
    """

    if not isinstance(payload, bytes):
        raise TypeError("Fragment payload must be bytes")

    if len(payload) <= FRAGMENT_HEADER_SIZE:
        raise ValueError("Fragment payload is too short")

    fragment_index, total_fragments = struct.unpack(
        FRAGMENT_HEADER_FORMAT,
        payload[:FRAGMENT_HEADER_SIZE],
    )

    fragment_data = payload[FRAGMENT_HEADER_SIZE:]

    if total_fragments == 0:
        raise ValueError("Total fragments cannot be zero")

    if fragment_index >= total_fragments:
        raise ValueError("Invalid fragment index")

    if total_fragments > MAX_FRAGMENT_COUNT:
        raise ValueError("Too many fragments")

    if not 1 <= len(fragment_data) <= MAX_FRAGMENT_DATA_SIZE:
        raise ValueError("Invalid fragment data size")

    # All fragments except the final fragment must be full-sized.
    if (
        fragment_index < total_fragments - 1
        and len(fragment_data) != MAX_FRAGMENT_DATA_SIZE
    ):
        raise ValueError(
            "Non-final fragment must contain "
            f"{MAX_FRAGMENT_DATA_SIZE} bytes"
        )

    return {
        "fragment_index": fragment_index,
        "total_fragments": total_fragments,
        "fragment_data": fragment_data,
    }


# ============================================================
# Payload validation
# ============================================================

def validate_payload(message_type, payload):
    """
    Validate payload format according to message type.

    TASK_DISPATCH always uses the fragment format.
    The original task data is decoded only after reassembly.
    """

    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes")

    expected_sizes = {
        WORKER_JOIN: 0,
        HEARTBEAT: 0,
        TASK_RESULT: 5,
        ACK_RESULT: 0,
        WORKER_ACCEPT: 0,
    }

    if message_type == TASK_DISPATCH:
        decode_fragment(payload)
        return

    if message_type not in expected_sizes:
        raise ValueError("Unknown message type")

    expected_size = expected_sizes[message_type]

    if len(payload) != expected_size:
        raise ValueError(
            f"Invalid payload size for message type {message_type}: "
            f"expected {expected_size}, received {len(payload)}"
        )

    if message_type == TASK_RESULT:
        decode_task_result(payload)


# ============================================================
# Complete message encoding
# ============================================================

def encode_message(
    message_type,
    task_id=0,
    worker_id=0,
    attempt_num=0,
    payload=b"",
):
    """
    Encode a complete RJDAP UDP packet.

    Returns:
        bytes: Header followed by payload.
    """

    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes")

    validate_header(
        message_type,
        task_id,
        worker_id,
        attempt_num,
    )

    validate_payload(message_type, payload)

    payload_length = len(payload)

    if payload_length > MAX_PAYLOAD_SIZE:
        raise ValueError("Payload exceeds maximum packet size")

    checksum = calculate_checksum(payload)

    header = struct.pack(
        HEADER_FORMAT,
        PROTOCOL_VERSION,
        message_type,
        task_id,
        worker_id,
        attempt_num,
        payload_length,
        checksum,
    )

    packet = header + payload

    if len(packet) > MAX_PACKET_SIZE:
        raise ValueError("Packet exceeds 512 bytes")

    return packet


# ============================================================
# Complete message decoding
# ============================================================

def decode_message(packet):
    """
    Decode and validate a complete RJDAP UDP packet.

    Returns a dictionary containing:
        version
        message_type
        task_id
        worker_id
        attempt_num
        payload_length
        payload_checksum
        payload
    """

    if not isinstance(packet, bytes):
        raise TypeError("Packet must be bytes")

    if len(packet) < HEADER_SIZE:
        raise ValueError("Packet is shorter than the header")

    if len(packet) > MAX_PACKET_SIZE:
        raise ValueError("Packet exceeds 512 bytes")

    (
        version,
        message_type,
        task_id,
        worker_id,
        attempt_num,
        payload_length,
        payload_checksum,
    ) = struct.unpack(
        HEADER_FORMAT,
        packet[:HEADER_SIZE],
    )

    if version != PROTOCOL_VERSION:
        raise ValueError("Unsupported protocol version")

    if message_type not in MESSAGE_TYPES:
        raise ValueError("Unknown message type")

    validate_header(
        message_type,
        task_id,
        worker_id,
        attempt_num,
    )

    payload = packet[HEADER_SIZE:]

    if payload_length != len(payload):
        raise ValueError("Payload length mismatch")

    if payload_length > MAX_PAYLOAD_SIZE:
        raise ValueError("Payload exceeds maximum allowed size")

    if not verify_checksum(payload, payload_checksum):
        raise ValueError("Payload checksum mismatch")

    validate_payload(message_type, payload)

    return {
        "version": version,
        "message_type": message_type,
        "task_id": task_id,
        "worker_id": worker_id,
        "attempt_num": attempt_num,
        "payload_length": payload_length,
        "payload_checksum": payload_checksum,
        "payload": payload,
    }


# ============================================================
# TASK_DISPATCH payload encoding and decoding
# ============================================================

TASK_DISPATCH_FORMAT = "!III"
TASK_DISPATCH_SIZE = struct.calcsize(TASK_DISPATCH_FORMAT)


def encode_task_dispatch(start, end, target):
    """
    Encode the original task data.

    Payload fields:
        start  : 4 bytes
        end    : 4 bytes
        target : 4 bytes

    The range is half-open: [start, end).

    The target is NOT required to lie inside the range: a task whose
    range does not contain the target is valid and the worker simply
    answers NOT_FOUND.
    """

    values = (start, end, target)

    for value in values:
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError("Task values must be integers")

        if not 0 <= value <= 0xFFFFFFFF:
            raise ValueError("Task values must fit in 4 bytes")

    if start >= end:
        raise ValueError("Task start must be smaller than end")

    return struct.pack(
        TASK_DISPATCH_FORMAT,
        start,
        end,
        target,
    )


def decode_task_dispatch(payload):
    """
    Decode the original task data after fragment reassembly.
    """

    if not isinstance(payload, bytes):
        raise TypeError("Task payload must be bytes")

    if len(payload) != TASK_DISPATCH_SIZE:
        raise ValueError(
            f"TASK_DISPATCH data must be {TASK_DISPATCH_SIZE} bytes"
        )

    start, end, target = struct.unpack(
        TASK_DISPATCH_FORMAT,
        payload,
    )

    if start >= end:
        raise ValueError("Task start must be smaller than end")

    return {
        "start": start,
        "end": end,
        "target": target,
    }


# ============================================================
# TASK_DISPATCH fragmentation
# ============================================================

def encode_task_dispatch_data_packets(
    task_data,
    task_id,
    worker_id,
    attempt_num,
):
    """
    Split task_data into fragments and encode each fragment
    as an independent TASK_DISPATCH packet.

    Returns:
        list[bytes]: Encoded UDP packets.
    """

    if not isinstance(task_data, bytes):
        raise TypeError("Task data must be bytes")

    if len(task_data) == 0:
        raise ValueError("Task data cannot be empty")

    if len(task_data) > DEFAULT_MAX_TASK_SIZE:
        raise ValueError("Task data exceeds maximum task size")

    total_fragments = (
        len(task_data) + MAX_FRAGMENT_DATA_SIZE - 1
    ) // MAX_FRAGMENT_DATA_SIZE

    if total_fragments > MAX_FRAGMENT_COUNT:
        raise ValueError("Task requires too many fragments")

    packets = []

    for fragment_index in range(total_fragments):
        start_offset = (
            fragment_index * MAX_FRAGMENT_DATA_SIZE
        )

        end_offset = min(
            start_offset + MAX_FRAGMENT_DATA_SIZE,
            len(task_data),
        )

        fragment_data = task_data[start_offset:end_offset]

        fragment_payload = encode_fragment(
            fragment_index,
            total_fragments,
            fragment_data,
        )

        packet = encode_message(
            message_type=TASK_DISPATCH,
            task_id=task_id,
            worker_id=worker_id,
            attempt_num=attempt_num,
            payload=fragment_payload,
        )

        packets.append(packet)

    return packets


# ============================================================
# Fragment reassembly
# ============================================================

class FragmentReassembler:
    """
    Reassembles TASK_DISPATCH fragments.

    Features:
    - Supports out-of-order fragment arrival.
    - Ignores identical duplicate fragments.
    - Rejects conflicting duplicate fragments.
    - Keeps attempts separate.
    - Expires incomplete assemblies after a timeout.
    - Limits the number of concurrent assemblies.
    - Checks the actual accumulated task size.
    - Remembers recently completed task attempts, so a duplicated
      dispatch packet cannot make the worker execute the task twice.

    Reassembly key:
        (task_id, worker_id, attempt_num)

    add() returns:
        bytes: Complete task data when reassembly finishes.
        None: If more fragments are needed (or the packet is a
              duplicate of an already completed attempt).
    """

    def __init__(
        self,
        timeout=DEFAULT_REASSEMBLY_TIMEOUT,
        max_task_size=DEFAULT_MAX_TASK_SIZE,
        max_assemblies=DEFAULT_MAX_ASSEMBLIES,
        completed_ttl=DEFAULT_COMPLETED_TTL,
        max_completed=DEFAULT_MAX_COMPLETED,
    ):

        if timeout <= 0:
            raise ValueError("Timeout must be positive")

        if max_task_size <= 0:
            raise ValueError("Maximum task size must be positive")

        if max_assemblies <= 0:
            raise ValueError("Maximum assemblies must be positive")

        if completed_ttl <= 0:
            raise ValueError("Completed TTL must be positive")

        if max_completed <= 0:
            raise ValueError("Maximum completed must be positive")

        self.timeout = timeout
        self.max_task_size = max_task_size
        self.max_assemblies = max_assemblies
        self.completed_ttl = completed_ttl
        self.max_completed = max_completed

        self.assemblies = {}

        # key -> completion time, oldest first
        self.completed = OrderedDict()

    def _cleanup_expired(self, current_time):
        """
        Remove incomplete assemblies that exceeded the timeout
        and forget completed attempts older than the completed TTL.
        """

        expired_keys = []

        for key, assembly in self.assemblies.items():
            age = current_time - assembly["created_at"]

            if age > self.timeout:
                expired_keys.append(key)

        for key in expired_keys:
            del self.assemblies[key]

        while self.completed:
            oldest_key = next(iter(self.completed))

            if current_time - self.completed[oldest_key] > self.completed_ttl:
                del self.completed[oldest_key]
            else:
                break

    def add(self, message):
        """
        Add one decoded TASK_DISPATCH message.

        The message must be the dictionary returned by
        decode_message().
        """

        if not isinstance(message, dict):
            raise TypeError("Message must be a decoded message dictionary")

        if message["message_type"] != TASK_DISPATCH:
            raise ValueError("Only TASK_DISPATCH messages can be reassembled")

        fragment = decode_fragment(message["payload"])

        task_id = message["task_id"]
        worker_id = message["worker_id"]
        attempt_num = message["attempt_num"]

        fragment_index = fragment["fragment_index"]
        total_fragments = fragment["total_fragments"]
        fragment_data = fragment["fragment_data"]

        key = (
            task_id,
            worker_id,
            attempt_num,
        )

        current_time = time.monotonic()

        # Remove expired incomplete assemblies.
        self._cleanup_expired(current_time)

        # Duplicate of an attempt that was already reassembled.
        if key in self.completed:
            return None

        # Create a new assembly if this is the first fragment.
        if key not in self.assemblies:

            if len(self.assemblies) >= self.max_assemblies:
                raise ValueError("Too many incomplete task assemblies")

            self.assemblies[key] = {
                "total_fragments": total_fragments,
                "fragments": {},
                "total_bytes": 0,
                "created_at": current_time,
            }

        assembly = self.assemblies[key]

        # All fragments for one task attempt must agree on count.
        if assembly["total_fragments"] != total_fragments:
            del self.assemblies[key]
            raise ValueError("Inconsistent total fragment count")

        fragments = assembly["fragments"]

        # Handle duplicate fragments.
        if fragment_index in fragments:

            if fragments[fragment_index] == fragment_data:
                # Identical duplicate: ignore it.
                return None

            # Same index but different data: reject the assembly.
            del self.assemblies[key]
            raise ValueError("Conflicting duplicate fragment")

        # Check actual accumulated size.
        new_size = assembly["total_bytes"] + len(fragment_data)

        if new_size > self.max_task_size:
            del self.assemblies[key]
            raise ValueError("Reassembled task exceeds maximum size")

        # Store this fragment.
        fragments[fragment_index] = fragment_data
        assembly["total_bytes"] = new_size

        # Check whether all fragments have arrived.
        if len(fragments) != total_fragments:
            return None

        # Reassemble in fragment-index order.
        complete_data = b"".join(
            fragments[index]
            for index in range(total_fragments)
        )

        # Remove the completed assembly and remember it.
        del self.assemblies[key]

        self.completed[key] = current_time

        while len(self.completed) > self.max_completed:
            self.completed.popitem(last=False)

        return complete_data


# ============================================================
# TASK_RESULT payload encoding and decoding
# ============================================================

TASK_RESULT_FORMAT = "!BI"
TASK_RESULT_SIZE = struct.calcsize(TASK_RESULT_FORMAT)


def encode_task_result(status, result):
    """
    Encode a TASK_RESULT payload.

    Payload fields:
        Status : 1 byte
        Result : 4 bytes
    """

    if status not in RESULT_STATUSES:
        raise ValueError("Invalid task result status")

    if not isinstance(result, int) or isinstance(result, bool):
        raise TypeError("Result must be an integer")

    if not 0 <= result <= 0xFFFFFFFF:
        raise ValueError("Result must fit in 4 bytes")

    return struct.pack(
        TASK_RESULT_FORMAT,
        status,
        result,
    )


def decode_task_result(payload):
    """
    Decode a TASK_RESULT payload.
    """

    if not isinstance(payload, bytes):
        raise TypeError("Task result payload must be bytes")

    if len(payload) != TASK_RESULT_SIZE:
        raise ValueError(
            f"TASK_RESULT payload must be {TASK_RESULT_SIZE} bytes"
        )

    status, result = struct.unpack(
        TASK_RESULT_FORMAT,
        payload,
    )

    if status not in RESULT_STATUSES:
        raise ValueError("Invalid task result status")

    return {
        "status": status,
        "result": result,
    }
# import struct
# import zlib


# # ==========================================
# # 1. Protocol constants
# # ==========================================

# PROTOCOL_VERSION = 1

# HEADER_FORMAT = "!BBIHHHI"
# HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 16 bytes

# MAX_PACKET_SIZE = 512
# MAX_PAYLOAD_SIZE = MAX_PACKET_SIZE - HEADER_SIZE  # 496 bytes


# # ==========================================
# # 2. Message type codes
# # ==========================================

# WORKER_JOIN = 1
# HEARTBEAT = 2
# TASK_DISPATCH = 3
# TASK_RESULT = 4
# ACK_RESULT = 5
# WORKER_ACCEPT = 6

# VALID_MESSAGE_TYPES = {
#     WORKER_JOIN,
#     HEARTBEAT,
#     TASK_DISPATCH,
#     TASK_RESULT,
#     ACK_RESULT,
#     WORKER_ACCEPT,
# }


# # ==========================================
# # 3. Task result status codes
# # ==========================================

# SUCCESS = 1
# NOT_FOUND = 2
# ERROR = 3

# VALID_STATUSES = {SUCCESS, NOT_FOUND, ERROR}


# # ==========================================
# # 4. Header validation
# # ==========================================

# def validate_header_fields(message_type, task_id, worker_id, attempt_num):
#     """
#     Validate header fields according to the message type.

#     Task ID 0: message is not associated with a task.
#     Worker ID 0: worker has not been assigned an ID.
#     Attempt number starts at 1 for task-related messages.
#     """

#     if message_type not in VALID_MESSAGE_TYPES:
#         raise ValueError("Unknown message type")

#     if message_type == WORKER_JOIN:
#         if task_id != 0 or worker_id != 0 or attempt_num != 0:
#             raise ValueError(
#                 "WORKER_JOIN requires Task_ID=0, Worker_ID=0, Attempt_Num=0"
#             )

#     elif message_type == HEARTBEAT:
#         if task_id != 0 or worker_id == 0 or attempt_num != 0:
#             raise ValueError(
#                 "HEARTBEAT requires Task_ID=0, Worker_ID>0, Attempt_Num=0"
#             )

#     elif message_type in (TASK_DISPATCH, TASK_RESULT, ACK_RESULT):
#         if task_id == 0 or worker_id == 0 or attempt_num < 1:
#             raise ValueError(
#                 f"Message type {message_type} requires "
#                 "Task_ID>0, Worker_ID>0, Attempt_Num>=1"
#             )

#     elif message_type == WORKER_ACCEPT:
#         if task_id != 0 or worker_id == 0 or attempt_num != 0:
#             raise ValueError(
#                 "WORKER_ACCEPT requires Task_ID=0, Worker_ID>0, Attempt_Num=0"
#             )


# # ==========================================
# # 5. Payload validation
# # ==========================================

# def validate_payload(message_type, payload):
#     """Check that a message has the expected payload size."""

#     expected_sizes = {
#         WORKER_JOIN: 0,
#         HEARTBEAT: 0,
#         TASK_DISPATCH: 12,
#         TASK_RESULT: 5,
#         ACK_RESULT: 0,
#         WORKER_ACCEPT: 0,
#     }

#     if message_type not in expected_sizes:
#         raise ValueError("Unknown message type")

#     expected = expected_sizes[message_type]

#     if len(payload) != expected:
#         raise ValueError(
#             f"Invalid payload size: expected {expected}, "
#             f"received {len(payload)}"
#         )


# # ==========================================
# # 6. Encode a complete RJDAP packet
# # ==========================================

# def encode_message(
#     message_type,
#     task_id=0,
#     worker_id=0,
#     attempt_num=0,
#     payload=b"",
# ):
#     """Build a complete packet: 16-byte header + payload."""

#     if message_type not in VALID_MESSAGE_TYPES:
#         raise ValueError("Unknown message type")

#     if not isinstance(payload, bytes):
#         raise TypeError("Payload must be bytes")

#     validate_header_fields(
#         message_type, task_id, worker_id, attempt_num
#     )

#     validate_payload(message_type, payload)

#     if len(payload) > MAX_PAYLOAD_SIZE:
#         raise ValueError("Payload exceeds the packet size limit")

#     payload_length = len(payload)

#     # CRC32 is calculated over the payload only.
#     checksum = zlib.crc32(payload) & 0xFFFFFFFF

#     header = struct.pack(
#         HEADER_FORMAT,
#         PROTOCOL_VERSION,
#         message_type,
#         task_id,
#         worker_id,
#         attempt_num,
#         payload_length,
#         checksum,
#     )

#     packet = header + payload

#     if len(packet) > MAX_PACKET_SIZE:
#         raise ValueError("Packet exceeds 512 bytes")

#     return packet


# # ==========================================
# # 7. Decode and validate a complete packet
# # ==========================================

# def decode_message(packet):
#     """Validate a received packet and extract its fields."""

#     if not isinstance(packet, bytes):
#         raise TypeError("Packet must be bytes")

#     if len(packet) < HEADER_SIZE:
#         raise ValueError("Packet is shorter than the header")

#     if len(packet) > MAX_PACKET_SIZE:
#         raise ValueError("Packet exceeds 512 bytes")

#     header = packet[:HEADER_SIZE]
#     payload = packet[HEADER_SIZE:]

#     (
#         version,
#         message_type,
#         task_id,
#         worker_id,
#         attempt_num,
#         payload_length,
#         received_checksum,
#     ) = struct.unpack(HEADER_FORMAT, header)

#     if version != PROTOCOL_VERSION:
#         raise ValueError("Unsupported protocol version")

#     if message_type not in VALID_MESSAGE_TYPES:
#         raise ValueError("Unknown message type")

#     # Validate the header fields for this message type.
#     validate_header_fields(
#         message_type, task_id, worker_id, attempt_num
#     )

#     if payload_length != len(payload):
#         raise ValueError("Payload length does not match header")

#     validate_payload(message_type, payload)

#     calculated_checksum = zlib.crc32(payload) & 0xFFFFFFFF

#     if calculated_checksum != received_checksum:
#         raise ValueError("Payload checksum mismatch")

#     return {
#         "version": version,
#         "message_type": message_type,
#         "task_id": task_id,
#         "worker_id": worker_id,
#         "attempt_num": attempt_num,
#         "payload_length": payload_length,
#         "payload": payload,
#     }


# # ==========================================
# # 8. TASK_DISPATCH payload helpers
# # ==========================================

# def encode_task_dispatch(start, end, target):
#     """Encode three unsigned 32-bit integers."""

#     if start >= end:
#         raise ValueError("Start must be smaller than end")

#     return struct.pack("!III", start, end, target)


# def decode_task_dispatch(payload):
#     """Decode start, end, and target."""

#     if not isinstance(payload, bytes):
#         raise TypeError("Payload must be bytes")

#     if len(payload) != 12:
#         raise ValueError("TASK_DISPATCH payload must be 12 bytes")

#     start, end, target = struct.unpack("!III", payload)

#     if start >= end:
#         raise ValueError("Invalid task range")

#     return {
#         "start": start,
#         "end": end,
#         "target": target,
#     }


# # ==========================================
# # 9. TASK_RESULT payload helpers
# # ==========================================

# def encode_task_result(status, result):
#     """Encode a one-byte status and a 32-bit result."""

#     if status not in VALID_STATUSES:
#         raise ValueError("Invalid result status")

#     return struct.pack("!BI", status, result)


# def decode_task_result(payload):
#     """Decode status and numeric result."""

#     if not isinstance(payload, bytes):
#         raise TypeError("Payload must be bytes")

#     if len(payload) != 5:
#         raise ValueError("TASK_RESULT payload must be 5 bytes")

#     status, result = struct.unpack("!BI", payload)

#     if status not in VALID_STATUSES:
#         raise ValueError("Invalid result status")

#     return {
#         "status": status,
#         "result": result,
#     }
