import random
import struct
import unittest
import zlib

import protocol


# ============================================================
# Shared test data and helpers
# ============================================================

TASK_DATA = protocol.encode_task_dispatch(0, 100, 50)
DISPATCH_PAYLOAD = protocol.encode_fragment(0, 1, TASK_DATA)
RESULT_PAYLOAD = protocol.encode_task_result(protocol.SUCCESS, 50)

# One valid message of every type:
# (message_type, task_id, worker_id, attempt_num, payload)
VALID_MESSAGES = [
    (protocol.WORKER_JOIN, 0, 0, 0, b""),
    (protocol.HEARTBEAT, 0, 7, 0, b""),
    (protocol.TASK_DISPATCH, 25, 7, 1, DISPATCH_PAYLOAD),
    (protocol.TASK_RESULT, 25, 7, 1, RESULT_PAYLOAD),
    (protocol.ACK_RESULT, 25, 7, 1, b""),
    (protocol.WORKER_ACCEPT, 0, 7, 0, b""),
]

# Header values that break the per-type rules. Payload sizes are
# correct, so only the header rule can cause the rejection.
INVALID_HEADERS = [
    (protocol.WORKER_JOIN, 10, 0, 0, b""),
    (protocol.WORKER_JOIN, 0, 5, 0, b""),
    (protocol.WORKER_JOIN, 0, 0, 1, b""),

    (protocol.HEARTBEAT, 10, 5, 0, b""),
    (protocol.HEARTBEAT, 0, 0, 0, b""),
    (protocol.HEARTBEAT, 0, 5, 1, b""),

    (protocol.TASK_DISPATCH, 0, 5, 1, DISPATCH_PAYLOAD),
    (protocol.TASK_DISPATCH, 10, 0, 1, DISPATCH_PAYLOAD),
    (protocol.TASK_DISPATCH, 10, 5, 0, DISPATCH_PAYLOAD),

    (protocol.TASK_RESULT, 0, 5, 1, RESULT_PAYLOAD),
    (protocol.TASK_RESULT, 10, 0, 1, RESULT_PAYLOAD),
    (protocol.TASK_RESULT, 10, 5, 0, RESULT_PAYLOAD),

    (protocol.ACK_RESULT, 0, 5, 1, b""),
    (protocol.ACK_RESULT, 10, 0, 1, b""),
    (protocol.ACK_RESULT, 10, 5, 0, b""),

    (protocol.WORKER_ACCEPT, 10, 5, 0, b""),
    (protocol.WORKER_ACCEPT, 0, 0, 0, b""),
    (protocol.WORKER_ACCEPT, 0, 5, 1, b""),
]


def build_raw_packet(message_type, task_id, worker_id, attempt_num,
                     payload=b""):
    """
    Build a packet WITHOUT protocol.py validation.

    Length field and CRC32 are correct, so any rejection comes from
    the field/payload rules. Simulates a misbehaving sender.
    """

    header = struct.pack(
        protocol.HEADER_FORMAT,
        protocol.PROTOCOL_VERSION,
        message_type,
        task_id,
        worker_id,
        attempt_num,
        len(payload),
        zlib.crc32(payload) & 0xFFFFFFFF,
    )

    return header + payload


def encode_valid(index):
    msg_type, task, worker, attempt, payload = VALID_MESSAGES[index]
    return protocol.encode_message(msg_type, task, worker, attempt, payload)


# ============================================================
# 1. Constants and names
# ============================================================

class TestConstants(unittest.TestCase):

    def test_header_format_and_size(self):
        self.assertEqual(protocol.HEADER_FORMAT, "!BBIHHHI")
        self.assertEqual(protocol.HEADER_SIZE, 16)
        self.assertEqual(struct.calcsize(protocol.HEADER_FORMAT), 16)

    def test_packet_and_payload_limits(self):
        self.assertEqual(protocol.MAX_PACKET_SIZE, 512)
        self.assertEqual(protocol.MAX_PAYLOAD_SIZE, 496)

    def test_fragment_limits(self):
        self.assertEqual(protocol.FRAGMENT_HEADER_SIZE, 4)
        self.assertEqual(protocol.MAX_FRAGMENT_DATA_SIZE, 492)
        self.assertEqual(protocol.MAX_FRAGMENT_COUNT, 65535)

    def test_protocol_version(self):
        self.assertEqual(protocol.PROTOCOL_VERSION, 1)

    def test_message_type_codes(self):
        self.assertEqual(protocol.WORKER_JOIN, 1)
        self.assertEqual(protocol.HEARTBEAT, 2)
        self.assertEqual(protocol.TASK_DISPATCH, 3)
        self.assertEqual(protocol.TASK_RESULT, 4)
        self.assertEqual(protocol.ACK_RESULT, 5)
        self.assertEqual(protocol.WORKER_ACCEPT, 6)
        self.assertEqual(
            protocol.MESSAGE_TYPES, {1, 2, 3, 4, 5, 6}
        )

    def test_status_codes(self):
        self.assertEqual(protocol.SUCCESS, 1)
        self.assertEqual(protocol.NOT_FOUND, 2)
        self.assertEqual(protocol.ERROR, 3)
        self.assertEqual(protocol.RESULT_STATUSES, {1, 2, 3})

    def test_message_names(self):
        for code in protocol.MESSAGE_TYPES:
            self.assertIn(code, protocol.MESSAGE_NAMES)

        self.assertEqual(
            protocol.message_name(protocol.TASK_RESULT), "TASK_RESULT"
        )
        self.assertEqual(
            protocol.message_name(protocol.WORKER_ACCEPT), "WORKER_ACCEPT"
        )
        self.assertIn("99", protocol.message_name(99))


# ============================================================
# 2. Checksum
# ============================================================

class TestChecksum(unittest.TestCase):

    def test_empty_payload_is_zero(self):
        self.assertEqual(protocol.calculate_checksum(b""), 0)

    def test_known_crc32_value(self):
        self.assertEqual(
            protocol.calculate_checksum(b"123456789"), 0xCBF43926
        )

    def test_matches_zlib(self):
        for size in (0, 1, 5, 12, 100, 496):
            data = bytes(range(256)) * 2
            data = data[:size]

            with self.subTest(size=size):
                self.assertEqual(
                    protocol.calculate_checksum(data),
                    zlib.crc32(data) & 0xFFFFFFFF,
                )

    def test_checksum_fits_in_32_bits(self):
        value = protocol.calculate_checksum(b"\xff" * 400)
        self.assertTrue(0 <= value <= 0xFFFFFFFF)

    def test_different_payloads_give_different_checksums(self):
        self.assertNotEqual(
            protocol.calculate_checksum(b"abc"),
            protocol.calculate_checksum(b"abd"),
        )

    def test_verify_checksum_true_and_false(self):
        payload = b"payload"
        good = protocol.calculate_checksum(payload)

        self.assertTrue(protocol.verify_checksum(payload, good))
        self.assertFalse(protocol.verify_checksum(payload, good ^ 1))
        self.assertFalse(protocol.verify_checksum(b"other", good))

    def test_verify_empty_payload(self):
        self.assertTrue(protocol.verify_checksum(b"", 0))
        self.assertFalse(protocol.verify_checksum(b"", 1))

    def test_type_errors(self):
        for bad in ("text", bytearray(b"a"), 5, None):
            with self.subTest(bad=bad):
                with self.assertRaises(TypeError):
                    protocol.calculate_checksum(bad)

                with self.assertRaises(TypeError):
                    protocol.verify_checksum(bad, 0)

        with self.assertRaises(TypeError):
            protocol.verify_checksum(b"a", "0")

        with self.assertRaises(TypeError):
            protocol.verify_checksum(b"a", None)


# ============================================================
# 3. Header validation
# ============================================================

class TestHeaderValidation(unittest.TestCase):

    def test_valid_combinations(self):
        for msg_type, task, worker, attempt, _ in VALID_MESSAGES:
            with self.subTest(message_type=msg_type):
                self.assertIsNone(
                    protocol.validate_header(
                        msg_type, task, worker, attempt
                    )
                )

    def test_invalid_combinations(self):
        for msg_type, task, worker, attempt, _ in INVALID_HEADERS:
            with self.subTest(
                message_type=msg_type, task=task,
                worker=worker, attempt=attempt,
            ):
                with self.assertRaises(ValueError):
                    protocol.validate_header(
                        msg_type, task, worker, attempt
                    )

    def test_validate_header_fields_is_equivalent(self):
        for msg_type, task, worker, attempt, _ in VALID_MESSAGES:
            self.assertIsNone(
                protocol.validate_header_fields(
                    msg_type, task, worker, attempt
                )
            )

        for msg_type, task, worker, attempt, _ in INVALID_HEADERS:
            with self.assertRaises(ValueError):
                protocol.validate_header_fields(
                    msg_type, task, worker, attempt
                )

    def test_unknown_message_types(self):
        for code in (0, 7, 99, 255, 256, -1):
            with self.subTest(code=code):
                with self.assertRaises(ValueError):
                    protocol.validate_header(code, 0, 0, 0)

    def test_minimum_ids_for_task_messages(self):
        for msg_type in (
            protocol.TASK_DISPATCH,
            protocol.TASK_RESULT,
            protocol.ACK_RESULT,
        ):
            with self.subTest(message_type=msg_type):
                self.assertIsNone(
                    protocol.validate_header(msg_type, 1, 1, 1)
                )

    def test_maximum_ids_for_task_messages(self):
        for msg_type in (
            protocol.TASK_DISPATCH,
            protocol.TASK_RESULT,
            protocol.ACK_RESULT,
        ):
            with self.subTest(message_type=msg_type):
                self.assertIsNone(
                    protocol.validate_header(
                        msg_type, 0xFFFFFFFF, 0xFFFF, 0xFFFF
                    )
                )

    def test_out_of_range_ids(self):
        cases = [
            (protocol.TASK_DISPATCH, -1, 5, 1),
            (protocol.TASK_DISPATCH, 0x100000000, 5, 1),
            (protocol.TASK_DISPATCH, 5, -1, 1),
            (protocol.TASK_DISPATCH, 5, 0x10000, 1),
            (protocol.TASK_DISPATCH, 5, 5, -1),
            (protocol.TASK_DISPATCH, 5, 5, 0x10000),
            (protocol.HEARTBEAT, 0, 0x10000, 0),
            (protocol.WORKER_ACCEPT, 0, -1, 0),
            (protocol.WORKER_JOIN, 0, 0, -1),
        ]

        for values in cases:
            with self.subTest(values=values):
                with self.assertRaises(ValueError):
                    protocol.validate_header(*values)

    def test_non_integer_fields_rejected(self):
        cases = [
            (protocol.TASK_RESULT, "1", 5, 1),
            (protocol.TASK_RESULT, 1, "5", 1),
            (protocol.TASK_RESULT, 1, 5, "1"),
            (protocol.TASK_RESULT, 1.0, 5, 1),
            (protocol.TASK_RESULT, None, 5, 1),
            (protocol.TASK_RESULT, True, 5, 1),
            ("3", 1, 5, 1),
            (None, 0, 0, 0),
        ]

        for values in cases:
            with self.subTest(values=values):
                with self.assertRaises((TypeError, ValueError)):
                    protocol.validate_header(*values)


# ============================================================
# 4. Message encoding and decoding
# ============================================================

class TestMessageRoundTrip(unittest.TestCase):

    def test_all_message_types_round_trip(self):
        for msg_type, task, worker, attempt, payload in VALID_MESSAGES:
            with self.subTest(message_type=msg_type):
                packet = protocol.encode_message(
                    msg_type, task, worker, attempt, payload
                )
                decoded = protocol.decode_message(packet)

                self.assertEqual(decoded["version"], 1)
                self.assertEqual(decoded["message_type"], msg_type)
                self.assertEqual(decoded["task_id"], task)
                self.assertEqual(decoded["worker_id"], worker)
                self.assertEqual(decoded["attempt_num"], attempt)
                self.assertEqual(decoded["payload_length"], len(payload))
                self.assertEqual(decoded["payload"], payload)
                self.assertEqual(
                    decoded["payload_checksum"],
                    zlib.crc32(payload) & 0xFFFFFFFF,
                )

    def test_packet_length(self):
        for msg_type, task, worker, attempt, payload in VALID_MESSAGES:
            with self.subTest(message_type=msg_type):
                packet = protocol.encode_message(
                    msg_type, task, worker, attempt, payload
                )
                self.assertEqual(
                    len(packet), protocol.HEADER_SIZE + len(payload)
                )

    def test_return_types(self):
        packet = encode_valid(0)
        self.assertIsInstance(packet, bytes)
        self.assertIsInstance(protocol.decode_message(packet), dict)

    def test_exact_byte_layout(self):
        packet = protocol.encode_message(
            protocol.TASK_RESULT, 0x01020304, 0x0506, 0x0708,
            RESULT_PAYLOAD,
        )

        self.assertEqual(packet[0], 1)                         # version
        self.assertEqual(packet[1], 4)                         # type
        self.assertEqual(packet[2:6], b"\x01\x02\x03\x04")     # task
        self.assertEqual(packet[6:8], b"\x05\x06")             # worker
        self.assertEqual(packet[8:10], b"\x07\x08")            # attempt
        self.assertEqual(packet[10:12], b"\x00\x05")           # length
        self.assertEqual(
            struct.unpack("!I", packet[12:16])[0],
            zlib.crc32(RESULT_PAYLOAD) & 0xFFFFFFFF,
        )
        self.assertEqual(packet[16:], RESULT_PAYLOAD)

    def test_big_endian_multi_byte_fields(self):
        packet = protocol.encode_message(
            protocol.ACK_RESULT, 1, 2, 3
        )

        self.assertEqual(packet[2:6], b"\x00\x00\x00\x01")
        self.assertEqual(packet[6:8], b"\x00\x02")
        self.assertEqual(packet[8:10], b"\x00\x03")

    def test_empty_payload_checksum_is_zero_in_packet(self):
        for index in (0, 1, 4, 5):
            with self.subTest(index=index):
                packet = encode_valid(index)
                self.assertEqual(
                    struct.unpack("!I", packet[12:16])[0], 0
                )

    def test_checksum_covers_payload_only(self):
        a = protocol.encode_message(
            protocol.TASK_RESULT, 1, 1, 1, RESULT_PAYLOAD
        )
        b = protocol.encode_message(
            protocol.TASK_RESULT, 999, 77, 5, RESULT_PAYLOAD
        )

        # Same payload -> same checksum, regardless of header fields.
        self.assertEqual(a[12:16], b[12:16])

    def test_maximum_header_values_round_trip(self):
        for msg_type, payload in (
            (protocol.TASK_DISPATCH, DISPATCH_PAYLOAD),
            (protocol.TASK_RESULT, RESULT_PAYLOAD),
            (protocol.ACK_RESULT, b""),
        ):
            with self.subTest(message_type=msg_type):
                packet = protocol.encode_message(
                    msg_type, 0xFFFFFFFF, 0xFFFF, 0xFFFF, payload
                )
                decoded = protocol.decode_message(packet)

                self.assertEqual(decoded["task_id"], 0xFFFFFFFF)
                self.assertEqual(decoded["worker_id"], 0xFFFF)
                self.assertEqual(decoded["attempt_num"], 0xFFFF)

    def test_minimum_worker_id_for_heartbeat_and_accept(self):
        for msg_type in (protocol.HEARTBEAT, protocol.WORKER_ACCEPT):
            with self.subTest(message_type=msg_type):
                packet = protocol.encode_message(msg_type, worker_id=1)
                self.assertEqual(
                    protocol.decode_message(packet)["worker_id"], 1
                )

    def test_default_arguments(self):
        packet = protocol.encode_message(protocol.WORKER_JOIN)
        decoded = protocol.decode_message(packet)

        self.assertEqual(decoded["task_id"], 0)
        self.assertEqual(decoded["worker_id"], 0)
        self.assertEqual(decoded["attempt_num"], 0)
        self.assertEqual(decoded["payload"], b"")

    def test_keyword_arguments(self):
        packet = protocol.encode_message(
            message_type=protocol.TASK_RESULT,
            task_id=3,
            worker_id=4,
            attempt_num=2,
            payload=RESULT_PAYLOAD,
        )

        self.assertEqual(protocol.decode_message(packet)["task_id"], 3)

    def test_encoding_is_deterministic(self):
        self.assertEqual(encode_valid(3), encode_valid(3))

    def test_retransmission_keeps_attempt_number(self):
        first = protocol.encode_message(
            protocol.TASK_RESULT, 5, 2, 3, RESULT_PAYLOAD
        )
        again = protocol.encode_message(
            protocol.TASK_RESULT, 5, 2, 3, RESULT_PAYLOAD
        )

        self.assertEqual(first, again)

    def test_ack_echoes_result_identity(self):
        result = protocol.decode_message(
            protocol.encode_message(
                protocol.TASK_RESULT, 25, 1, 2, RESULT_PAYLOAD
            )
        )

        ack = protocol.decode_message(
            protocol.encode_message(
                protocol.ACK_RESULT,
                result["task_id"],
                result["worker_id"],
                result["attempt_num"],
            )
        )

        self.assertEqual(ack["task_id"], 25)
        self.assertEqual(ack["worker_id"], 1)
        self.assertEqual(ack["attempt_num"], 2)


# ============================================================
# 5. Encoder rejections
# ============================================================

class TestEncoderRejections(unittest.TestCase):

    def test_invalid_headers_rejected(self):
        for msg_type, task, worker, attempt, payload in INVALID_HEADERS:
            with self.subTest(
                message_type=msg_type, task=task,
                worker=worker, attempt=attempt,
            ):
                with self.assertRaises(ValueError):
                    protocol.encode_message(
                        msg_type, task, worker, attempt, payload
                    )

    def test_unknown_message_type_rejected(self):
        with self.assertRaises(ValueError):
            protocol.encode_message(99)

    def test_out_of_range_ids_rejected(self):
        cases = [
            dict(message_type=protocol.TASK_RESULT, task_id=-1,
                 worker_id=5, attempt_num=1, payload=RESULT_PAYLOAD),
            dict(message_type=protocol.TASK_RESULT, task_id=0x100000000,
                 worker_id=5, attempt_num=1, payload=RESULT_PAYLOAD),
            dict(message_type=protocol.TASK_RESULT, task_id=5,
                 worker_id=-1, attempt_num=1, payload=RESULT_PAYLOAD),
            dict(message_type=protocol.TASK_RESULT, task_id=5,
                 worker_id=0x10000, attempt_num=1,
                 payload=RESULT_PAYLOAD),
            dict(message_type=protocol.TASK_RESULT, task_id=5,
                 worker_id=5, attempt_num=0x10000,
                 payload=RESULT_PAYLOAD),
            dict(message_type=protocol.HEARTBEAT, worker_id=65536),
        ]

        for kwargs in cases:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    protocol.encode_message(**kwargs)

    def test_non_bytes_payload_rejected(self):
        for bad in ("text", bytearray(b""), 5, None, [1]):
            with self.subTest(bad=bad):
                with self.assertRaises(TypeError):
                    protocol.encode_message(
                        protocol.WORKER_JOIN, payload=bad
                    )

    def test_wrong_payload_size_rejected(self):
        cases = [
            (protocol.WORKER_JOIN, 0, 0, 0, b"x"),
            (protocol.HEARTBEAT, 0, 5, 0, b"x"),
            (protocol.ACK_RESULT, 1, 5, 1, b"x"),
            (protocol.WORKER_ACCEPT, 0, 5, 0, b"x"),
            (protocol.TASK_RESULT, 1, 5, 1, b"\x01" * 4),
            (protocol.TASK_RESULT, 1, 5, 1, b"\x01" * 6),
            (protocol.TASK_RESULT, 1, 5, 1, b""),
        ]

        for msg_type, task, worker, attempt, payload in cases:
            with self.subTest(message_type=msg_type, size=len(payload)):
                with self.assertRaises(ValueError):
                    protocol.encode_message(
                        msg_type, task, worker, attempt, payload
                    )

    def test_invalid_result_status_in_payload_rejected(self):
        bad = struct.pack("!BI", 99, 1)

        with self.assertRaises(ValueError):
            protocol.encode_message(
                protocol.TASK_RESULT, 1, 5, 1, bad
            )

    def test_dispatch_payload_must_be_a_fragment(self):
        for bad in (b"", b"\x00" * 12, b"\x00\x00\x00\x01"):
            with self.subTest(size=len(bad)):
                with self.assertRaises(ValueError):
                    protocol.encode_message(
                        protocol.TASK_DISPATCH, 1, 5, 1, bad
                    )

    def test_payload_over_limit_rejected(self):
        oversized_fragment = (
            struct.pack("!HH", 0, 1)
            + b"a" * (protocol.MAX_FRAGMENT_DATA_SIZE + 1)
        )

        self.assertEqual(
            len(oversized_fragment), protocol.MAX_PAYLOAD_SIZE + 1
        )

        with self.assertRaises(ValueError):
            protocol.encode_message(
                protocol.TASK_DISPATCH, 1, 5, 1, oversized_fragment
            )

    def test_largest_possible_packet_is_512_bytes(self):
        payload = protocol.encode_fragment(
            0, 1, b"a" * protocol.MAX_FRAGMENT_DATA_SIZE
        )
        packet = protocol.encode_message(
            protocol.TASK_DISPATCH, 1, 5, 1, payload
        )

        self.assertEqual(len(packet), 512)
        self.assertEqual(
            protocol.decode_message(packet)["payload"], payload
        )


# ============================================================
# 6. Decoder rejections
# ============================================================

class TestDecoderRejections(unittest.TestCase):

    def test_packet_shorter_than_header(self):
        for size in range(protocol.HEADER_SIZE):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    protocol.decode_message(b"\x00" * size)

    def test_packet_larger_than_limit(self):
        with self.assertRaises(ValueError):
            protocol.decode_message(b"\x00" * 513)

        with self.assertRaises(ValueError):
            protocol.decode_message(b"\x00" * 5000)

    def test_non_bytes_packet(self):
        for bad in ("text", bytearray(encode_valid(0)), 5, None):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(TypeError):
                    protocol.decode_message(bad)

    def test_unsupported_version(self):
        for version in (0, 2, 255):
            with self.subTest(version=version):
                packet = bytearray(encode_valid(0))
                packet[0] = version

                with self.assertRaises(ValueError):
                    protocol.decode_message(bytes(packet))

    def test_unknown_message_type(self):
        for code in (0, 7, 99, 255):
            with self.subTest(code=code):
                packet = bytearray(encode_valid(0))
                packet[1] = code

                with self.assertRaises(ValueError):
                    protocol.decode_message(bytes(packet))

    def test_payload_length_mismatch(self):
        packet = bytearray(encode_valid(3))

        for declared in (0, 1, 4, 6, 400, 65535):
            with self.subTest(declared=declared):
                packet[10:12] = struct.pack("!H", declared)

                with self.assertRaises(ValueError):
                    protocol.decode_message(bytes(packet))

    def test_extra_byte_rejected_for_every_type(self):
        for index in range(len(VALID_MESSAGES)):
            with self.subTest(index=index):
                with self.assertRaises(ValueError):
                    protocol.decode_message(encode_valid(index) + b"\x00")

    def test_every_truncation_rejected(self):
        for index in range(len(VALID_MESSAGES)):
            packet = encode_valid(index)

            for cut in range(len(packet)):
                with self.subTest(index=index, length=cut):
                    with self.assertRaises(ValueError):
                        protocol.decode_message(packet[:cut])

    def test_corrupted_payload_rejected(self):
        for index in (2, 3):
            packet = bytearray(encode_valid(index))

            for offset in range(protocol.HEADER_SIZE, len(packet)):
                with self.subTest(index=index, offset=offset):
                    damaged = bytearray(packet)
                    damaged[offset] ^= 0x01

                    with self.assertRaises(ValueError):
                        protocol.decode_message(bytes(damaged))

    def test_corrupted_checksum_field_rejected(self):
        for offset in range(12, 16):
            with self.subTest(offset=offset):
                packet = bytearray(encode_valid(3))
                packet[offset] ^= 0xFF

                with self.assertRaises(ValueError):
                    protocol.decode_message(bytes(packet))

    def test_wrong_checksum_on_empty_payload(self):
        packet = bytearray(encode_valid(0))
        packet[15] = 1

        with self.assertRaises(ValueError):
            protocol.decode_message(bytes(packet))

    def test_invalid_header_semantics_in_received_packet(self):
        for msg_type, task, worker, attempt, payload in INVALID_HEADERS:
            with self.subTest(
                message_type=msg_type, task=task,
                worker=worker, attempt=attempt,
            ):
                raw = build_raw_packet(
                    msg_type, task, worker, attempt, payload
                )

                with self.assertRaises(ValueError):
                    protocol.decode_message(raw)

    def test_raw_builder_matches_encoder_for_valid_messages(self):
        for msg_type, task, worker, attempt, payload in VALID_MESSAGES:
            with self.subTest(message_type=msg_type):
                self.assertEqual(
                    build_raw_packet(
                        msg_type, task, worker, attempt, payload
                    ),
                    protocol.encode_message(
                        msg_type, task, worker, attempt, payload
                    ),
                )

    def test_wrong_payload_size_in_received_packet(self):
        cases = [
            (protocol.WORKER_JOIN, 0, 0, 0, b"x"),
            (protocol.HEARTBEAT, 0, 5, 0, b"xx"),
            (protocol.ACK_RESULT, 1, 5, 1, b"x"),
            (protocol.WORKER_ACCEPT, 0, 5, 0, b"x"),
            (protocol.TASK_RESULT, 1, 5, 1, b"\x01" * 4),
        ]

        for msg_type, task, worker, attempt, payload in cases:
            with self.subTest(message_type=msg_type):
                raw = build_raw_packet(
                    msg_type, task, worker, attempt, payload
                )

                with self.assertRaises(ValueError):
                    protocol.decode_message(raw)

    def test_received_result_with_invalid_status_rejected(self):
        raw = build_raw_packet(
            protocol.TASK_RESULT, 10, 5, 1, struct.pack("!BI", 99, 50)
        )

        with self.assertRaises(ValueError):
            protocol.decode_message(raw)

    def test_received_dispatch_with_invalid_fragment_rejected(self):
        cases = {
            "not a fragment": b"\x00" * 12,
            "header only": struct.pack("!HH", 0, 1),
            "zero total": struct.pack("!HH", 0, 0) + b"a",
            "index >= total": struct.pack("!HH", 2, 2) + b"a",
            "short non-final": struct.pack("!HH", 0, 2) + b"a" * 10,
        }

        for name, payload in cases.items():
            with self.subTest(case=name):
                raw = build_raw_packet(
                    protocol.TASK_DISPATCH, 10, 5, 1, payload
                )

                with self.assertRaises(ValueError):
                    protocol.decode_message(raw)


# ============================================================
# 7. TASK_DISPATCH payload
# ============================================================

class TestTaskDispatchPayload(unittest.TestCase):

    def test_round_trip(self):
        payload = protocol.encode_task_dispatch(0, 100, 50)

        self.assertEqual(len(payload), 12)
        self.assertEqual(
            protocol.decode_task_dispatch(payload),
            {"start": 0, "end": 100, "target": 50},
        )

    def test_big_endian_layout(self):
        payload = protocol.encode_task_dispatch(1, 2, 3)

        self.assertEqual(
            payload,
            b"\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03",
        )

    def test_boundary_values(self):
        payload = protocol.encode_task_dispatch(
            0, 0xFFFFFFFF, 0xFFFFFFFF
        )
        decoded = protocol.decode_task_dispatch(payload)

        self.assertEqual(decoded["start"], 0)
        self.assertEqual(decoded["end"], 0xFFFFFFFF)
        self.assertEqual(decoded["target"], 0xFFFFFFFF)

    def test_smallest_range(self):
        decoded = protocol.decode_task_dispatch(
            protocol.encode_task_dispatch(5, 6, 5)
        )

        self.assertEqual(decoded, {"start": 5, "end": 6, "target": 5})

    def test_target_may_be_outside_range(self):
        """A range without the target is valid; the worker says NOT_FOUND."""

        for start, end, target in (
            (0, 10, 10),       # end is excluded
            (0, 10, 11),
            (10, 20, 0),
            (0, 10, 0xFFFFFFFF),
        ):
            with self.subTest(values=(start, end, target)):
                payload = protocol.encode_task_dispatch(
                    start, end, target
                )
                decoded = protocol.decode_task_dispatch(payload)

                self.assertEqual(decoded["target"], target)

    def test_invalid_ranges_rejected(self):
        for start, end in ((10, 10), (20, 10), (0xFFFFFFFF, 0), (1, 0)):
            with self.subTest(start=start, end=end):
                with self.assertRaises(ValueError):
                    protocol.encode_task_dispatch(start, end, 5)

    def test_values_out_of_32_bit_range_rejected(self):
        cases = [
            (-1, 10, 5),
            (0, -1, 5),
            (0, 10, -1),
            (0, 0x100000000, 5),
            (0x100000000, 0x100000001, 5),
            (0, 10, 0x100000000),
        ]

        for values in cases:
            with self.subTest(values=values):
                with self.assertRaises(ValueError):
                    protocol.encode_task_dispatch(*values)

    def test_non_integer_values_rejected(self):
        cases = [
            ("0", 10, 5), (0, "10", 5), (0, 10, "5"),
            (0.0, 10, 5), (0, 10.5, 5), (None, 10, 5),
            (True, 10, 5),
        ]

        for values in cases:
            with self.subTest(values=values):
                with self.assertRaises(TypeError):
                    protocol.encode_task_dispatch(*values)

    def test_wrong_payload_length_rejected(self):
        for size in (0, 1, 8, 11, 13, 16, 100):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    protocol.decode_task_dispatch(b"\x00" * size)

    def test_invalid_range_in_received_payload_rejected(self):
        for start, end in ((10, 10), (20, 10)):
            with self.subTest(start=start, end=end):
                payload = struct.pack("!III", start, end, 5)

                with self.assertRaises(ValueError):
                    protocol.decode_task_dispatch(payload)

    def test_non_bytes_payload_rejected(self):
        for bad in ("text", bytearray(12), 12, None):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(TypeError):
                    protocol.decode_task_dispatch(bad)


# ============================================================
# 8. TASK_RESULT payload
# ============================================================

class TestTaskResultPayload(unittest.TestCase):

    def test_each_status_round_trips(self):
        for status in (
            protocol.SUCCESS, protocol.NOT_FOUND, protocol.ERROR
        ):
            with self.subTest(status=status):
                payload = protocol.encode_task_result(status, 50)

                self.assertEqual(len(payload), 5)
                self.assertEqual(
                    protocol.decode_task_result(payload),
                    {"status": status, "result": 50},
                )

    def test_big_endian_layout(self):
        payload = protocol.encode_task_result(protocol.SUCCESS, 0x01020304)

        self.assertEqual(payload, b"\x01\x01\x02\x03\x04")

    def test_result_boundaries(self):
        for value in (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
            with self.subTest(value=value):
                payload = protocol.encode_task_result(
                    protocol.SUCCESS, value
                )

                self.assertEqual(
                    protocol.decode_task_result(payload)["result"], value
                )

    def test_not_found_with_zero_result(self):
        decoded = protocol.decode_task_result(
            protocol.encode_task_result(protocol.NOT_FOUND, 0)
        )

        self.assertEqual(decoded["status"], protocol.NOT_FOUND)
        self.assertEqual(decoded["result"], 0)

    def test_invalid_status_rejected_on_encode(self):
        for status in (0, 4, 99, 255, -1):
            with self.subTest(status=status):
                with self.assertRaises(ValueError):
                    protocol.encode_task_result(status, 50)

    def test_invalid_status_rejected_on_decode(self):
        for status in (0, 4, 99, 255):
            with self.subTest(status=status):
                with self.assertRaises(ValueError):
                    protocol.decode_task_result(
                        struct.pack("!BI", status, 50)
                    )

    def test_result_out_of_range_rejected(self):
        for value in (-1, 0x100000000):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    protocol.encode_task_result(protocol.SUCCESS, value)

    def test_non_integer_result_rejected(self):
        for bad in ("5", 5.0, None, True):
            with self.subTest(bad=bad):
                with self.assertRaises(TypeError):
                    protocol.encode_task_result(protocol.SUCCESS, bad)

    def test_wrong_payload_length_rejected(self):
        for size in (0, 1, 4, 6, 12):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    protocol.decode_task_result(b"\x01" * size)

    def test_non_bytes_payload_rejected(self):
        for bad in ("text", bytearray(5), 5, None):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(TypeError):
                    protocol.decode_task_result(bad)


# ============================================================
# 9. validate_payload
# ============================================================

class TestValidatePayload(unittest.TestCase):

    def test_valid_payloads(self):
        for msg_type, _, _, _, payload in VALID_MESSAGES:
            with self.subTest(message_type=msg_type):
                self.assertIsNone(
                    protocol.validate_payload(msg_type, payload)
                )

    def test_empty_payload_required_for_control_messages(self):
        for msg_type in (
            protocol.WORKER_JOIN,
            protocol.HEARTBEAT,
            protocol.ACK_RESULT,
            protocol.WORKER_ACCEPT,
        ):
            with self.subTest(message_type=msg_type):
                with self.assertRaises(ValueError):
                    protocol.validate_payload(msg_type, b"x")

    def test_task_result_requires_5_valid_bytes(self):
        with self.assertRaises(ValueError):
            protocol.validate_payload(protocol.TASK_RESULT, b"\x01" * 4)

        with self.assertRaises(ValueError):
            protocol.validate_payload(
                protocol.TASK_RESULT, struct.pack("!BI", 9, 1)
            )

    def test_task_dispatch_requires_fragment_format(self):
        with self.assertRaises(ValueError):
            protocol.validate_payload(
                protocol.TASK_DISPATCH, b"\x00" * 11
            )

        with self.assertRaises(ValueError):
            protocol.validate_payload(protocol.TASK_DISPATCH, b"")

    def test_unknown_message_type(self):
        with self.assertRaises(ValueError):
            protocol.validate_payload(99, b"")

    def test_non_bytes(self):
        with self.assertRaises(TypeError):
            protocol.validate_payload(protocol.WORKER_JOIN, "")


# ============================================================
# 10. Full receive path
# ============================================================

class TestReceivePath(unittest.TestCase):

    def test_dispatch_end_to_end(self):
        task = protocol.encode_task_dispatch(1000, 2000, 1234)
        packets = protocol.encode_task_dispatch_data_packets(
            task, task_id=25, worker_id=7, attempt_num=2
        )

        reassembler = protocol.FragmentReassembler()
        data = None

        for packet in packets:
            message = protocol.decode_message(packet)
            completed = reassembler.add(message)

            if completed is not None:
                data = completed

        decoded = protocol.decode_task_dispatch(data)

        self.assertEqual(decoded["start"], 1000)
        self.assertEqual(decoded["end"], 2000)
        self.assertEqual(decoded["target"], 1234)

    def test_result_end_to_end(self):
        packet = protocol.encode_message(
            protocol.TASK_RESULT, 25, 7, 2,
            protocol.encode_task_result(protocol.SUCCESS, 1234),
        )

        message = protocol.decode_message(packet)
        result = protocol.decode_task_result(message["payload"])

        self.assertEqual(message["task_id"], 25)
        self.assertEqual(message["attempt_num"], 2)
        self.assertEqual(result["status"], protocol.SUCCESS)
        self.assertEqual(result["result"], 1234)

    def test_registration_handshake(self):
        join = protocol.decode_message(
            protocol.encode_message(protocol.WORKER_JOIN)
        )
        self.assertEqual(join["worker_id"], 0)

        accept = protocol.decode_message(
            protocol.encode_message(protocol.WORKER_ACCEPT, worker_id=7)
        )
        self.assertEqual(accept["worker_id"], 7)

        heartbeat = protocol.decode_message(
            protocol.encode_message(protocol.HEARTBEAT, worker_id=7)
        )
        self.assertEqual(heartbeat["worker_id"], 7)


# ============================================================
# 11. Decoder robustness
# ============================================================

class TestDecoderRobustness(unittest.TestCase):
    """
    A receive loop that catches only ValueError must never see any
    other exception from decode_message() when given bytes.
    """

    def _decodes_or_value_error(self, data):
        try:
            result = protocol.decode_message(data)
        except ValueError:
            return None

        self.assertIsInstance(result, dict)
        return result

    def test_every_single_bit_flip(self):
        for index in range(len(VALID_MESSAGES)):
            packet = encode_valid(index)

            for offset in range(len(packet)):
                for bit in range(8):
                    changed = bytearray(packet)
                    changed[offset] ^= 1 << bit

                    with self.subTest(
                        index=index, offset=offset, bit=bit
                    ):
                        result = self._decodes_or_value_error(
                            bytes(changed)
                        )

                        # CRC32 detects every single-bit payload error,
                        # and a flipped checksum bit never matches.
                        if offset >= 12:
                            self.assertIsNone(result)

    def test_random_garbage(self):
        rng = random.Random(12345)

        for trial in range(1000):
            length = rng.randint(0, 600)
            data = bytes(rng.getrandbits(8) for _ in range(length))

            with self.subTest(trial=trial):
                self._decodes_or_value_error(data)

    def test_random_valid_looking_headers(self):
        rng = random.Random(2024)

        for trial in range(1000):
            msg_type = rng.randint(0, 10)
            task = rng.choice([0, 1, rng.getrandbits(32)])
            worker = rng.choice([0, 1, rng.getrandbits(16)])
            attempt = rng.choice([0, 1, rng.getrandbits(16)])
            payload = bytes(
                rng.getrandbits(8)
                for _ in range(rng.choice([0, 5, 12, 16, 100]))
            )

            raw = build_raw_packet(msg_type, task, worker, attempt, payload)

            with self.subTest(trial=trial):
                self._decodes_or_value_error(raw)

    def test_random_mutations_of_valid_packets(self):
        rng = random.Random(777)

        for trial in range(1000):
            packet = bytearray(encode_valid(rng.randrange(6)))

            for _ in range(rng.randint(1, 4)):
                packet[rng.randrange(len(packet))] = rng.getrandbits(8)

            with self.subTest(trial=trial):
                self._decodes_or_value_error(bytes(packet))

    def test_every_accepted_packet_re_encodes_identically(self):
        """Whatever the decoder accepts must be a canonical packet."""

        rng = random.Random(99)
        accepted = 0

        for _ in range(2000):
            packet = bytearray(encode_valid(rng.randrange(6)))
            packet[rng.randrange(len(packet))] = rng.getrandbits(8)

            try:
                decoded = protocol.decode_message(bytes(packet))
            except ValueError:
                continue

            accepted += 1
            rebuilt = protocol.encode_message(
                decoded["message_type"],
                decoded["task_id"],
                decoded["worker_id"],
                decoded["attempt_num"],
                decoded["payload"],
            )

            self.assertEqual(rebuilt, bytes(packet))

        self.assertGreater(accepted, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
# import random
# import struct
# import unittest
# import zlib

# from protocol import (
#     PROTOCOL_VERSION,
#     HEADER_FORMAT,
#     HEADER_SIZE,
#     MAX_PACKET_SIZE,
#     MAX_PAYLOAD_SIZE,

#     WORKER_JOIN,
#     HEARTBEAT,
#     TASK_DISPATCH,
#     TASK_RESULT,
#     ACK_RESULT,
#     WORKER_ACCEPT,

#     SUCCESS,
#     NOT_FOUND,
#     ERROR,

#     encode_message,
#     decode_message,
#     validate_payload,
#     validate_header_fields,

#     encode_task_dispatch,
#     decode_task_dispatch,
#     encode_task_result,
#     decode_task_result,
# )


# # ==========================================
# # 0. Shared test data and helpers
# # ==========================================

# DISPATCH_PAYLOAD = encode_task_dispatch(0, 100, 50)
# RESULT_PAYLOAD = encode_task_result(SUCCESS, 50)

# # One valid message of every type:
# # (message_type, task_id, worker_id, attempt_num, payload)
# VALID_MESSAGES = [
#     (WORKER_JOIN, 0, 0, 0, b""),
#     (HEARTBEAT, 0, 7, 0, b""),
#     (TASK_DISPATCH, 25, 7, 1, DISPATCH_PAYLOAD),
#     (TASK_RESULT, 25, 7, 1, RESULT_PAYLOAD),
#     (ACK_RESULT, 25, 7, 1, b""),
#     (WORKER_ACCEPT, 0, 7, 0, b""),
# ]

# # Header values that violate the per-message-type rules.
# # Each entry has a correct payload size, so the header rule is the
# # only thing that can cause the rejection.
# INVALID_HEADERS = [
#     # WORKER_JOIN: Task_ID=0, Worker_ID=0, Attempt_Num=0
#     (WORKER_JOIN, 10, 0, 0, b""),
#     (WORKER_JOIN, 0, 5, 0, b""),
#     (WORKER_JOIN, 0, 0, 1, b""),

#     # HEARTBEAT: Task_ID=0, Worker_ID>0, Attempt_Num=0
#     (HEARTBEAT, 10, 5, 0, b""),
#     (HEARTBEAT, 0, 0, 0, b""),
#     (HEARTBEAT, 0, 5, 1, b""),

#     # TASK_DISPATCH: Task_ID>0, Worker_ID>0, Attempt_Num>=1
#     (TASK_DISPATCH, 0, 5, 1, DISPATCH_PAYLOAD),
#     (TASK_DISPATCH, 10, 0, 1, DISPATCH_PAYLOAD),
#     (TASK_DISPATCH, 10, 5, 0, DISPATCH_PAYLOAD),

#     # TASK_RESULT: Task_ID>0, Worker_ID>0, Attempt_Num>=1
#     (TASK_RESULT, 0, 5, 1, RESULT_PAYLOAD),
#     (TASK_RESULT, 10, 0, 1, RESULT_PAYLOAD),
#     (TASK_RESULT, 10, 5, 0, RESULT_PAYLOAD),

#     # ACK_RESULT: Task_ID>0, Worker_ID>0, Attempt_Num>=1
#     (ACK_RESULT, 0, 5, 1, b""),
#     (ACK_RESULT, 10, 0, 1, b""),
#     (ACK_RESULT, 10, 5, 0, b""),

#     # WORKER_ACCEPT: Task_ID=0, Worker_ID>0, Attempt_Num=0
#     (WORKER_ACCEPT, 10, 5, 0, b""),
#     (WORKER_ACCEPT, 0, 0, 0, b""),
#     (WORKER_ACCEPT, 0, 5, 1, b""),
# ]


# def build_raw_packet(message_type, task_id, worker_id, attempt_num,
#                      payload=b""):
#     """
#     Build a packet WITHOUT using protocol.py's validation.

#     The header is structurally correct (right length field, right CRC32),
#     so any rejection comes from the field rules, not from a framing error.
#     This simulates a packet received from a misbehaving sender.
#     """

#     header = struct.pack(
#         HEADER_FORMAT,
#         PROTOCOL_VERSION,
#         message_type,
#         task_id,
#         worker_id,
#         attempt_num,
#         len(payload),
#         zlib.crc32(payload) & 0xFFFFFFFF,
#     )

#     return header + payload


# # ==========================================
# # 1. Protocol constants tests
# # ==========================================

# class TestProtocolConstants(unittest.TestCase):

#     def test_header_is_exactly_16_bytes(self):
#         self.assertEqual(HEADER_SIZE, 16)
#         self.assertEqual(struct.calcsize(HEADER_FORMAT), 16)

#     def test_packet_size_limit(self):
#         self.assertEqual(MAX_PACKET_SIZE, 512)
#         self.assertEqual(MAX_PAYLOAD_SIZE, 496)

#     def test_protocol_version(self):
#         self.assertEqual(PROTOCOL_VERSION, 1)


# # ==========================================
# # 2. Message encoding and decoding tests
# # ==========================================

# class TestMessageEncoding(unittest.TestCase):

#     def test_all_message_types_round_trip(self):
#         """Every supported message type should encode and decode."""

#         for msg_type, task_id, worker_id, attempt, payload in VALID_MESSAGES:
#             with self.subTest(message_type=msg_type):

#                 packet = encode_message(
#                     msg_type,
#                     task_id,
#                     worker_id,
#                     attempt,
#                     payload,
#                 )

#                 decoded = decode_message(packet)

#                 self.assertEqual(decoded["message_type"], msg_type)
#                 self.assertEqual(decoded["task_id"], task_id)
#                 self.assertEqual(decoded["worker_id"], worker_id)
#                 self.assertEqual(decoded["attempt_num"], attempt)
#                 self.assertEqual(decoded["payload"], payload)

#     def test_packet_has_header_and_payload(self):
#         packet = encode_message(
#             TASK_DISPATCH,
#             task_id=25,
#             worker_id=7,
#             attempt_num=1,
#             payload=DISPATCH_PAYLOAD,
#         )

#         self.assertEqual(len(packet), HEADER_SIZE + len(DISPATCH_PAYLOAD))

#     def test_empty_payload_checksum_is_zero(self):
#         packet = encode_message(WORKER_JOIN)

#         decoded = decode_message(packet)

#         self.assertEqual(decoded["payload"], b"")

#         checksum = struct.unpack("!I", packet[12:16])[0]
#         self.assertEqual(checksum, 0)

#     def test_checksum_is_calculated_over_payload_only(self):
#         packet = encode_message(
#             TASK_DISPATCH,
#             task_id=25,
#             worker_id=7,
#             attempt_num=1,
#             payload=DISPATCH_PAYLOAD,
#         )

#         stored_checksum = struct.unpack("!I", packet[12:16])[0]
#         expected_checksum = zlib.crc32(DISPATCH_PAYLOAD) & 0xFFFFFFFF

#         self.assertEqual(stored_checksum, expected_checksum)

#     def test_maximum_header_field_values(self):
#         """The header should support maximum unsigned field values."""

#         packet = encode_message(
#             TASK_DISPATCH,
#             task_id=0xFFFFFFFF,
#             worker_id=0xFFFF,
#             attempt_num=0xFFFF,
#             payload=DISPATCH_PAYLOAD,
#         )

#         decoded = decode_message(packet)

#         self.assertEqual(decoded["task_id"], 0xFFFFFFFF)
#         self.assertEqual(decoded["worker_id"], 0xFFFF)
#         self.assertEqual(decoded["attempt_num"], 0xFFFF)

#     def test_minimum_valid_ids_for_task_messages(self):
#         """Task_ID, Worker_ID and Attempt_Num may all be exactly 1."""

#         messages = [
#             (TASK_DISPATCH, DISPATCH_PAYLOAD),
#             (TASK_RESULT, RESULT_PAYLOAD),
#             (ACK_RESULT, b""),
#         ]

#         for msg_type, payload in messages:
#             with self.subTest(message_type=msg_type):
#                 packet = encode_message(
#                     msg_type,
#                     task_id=1,
#                     worker_id=1,
#                     attempt_num=1,
#                     payload=payload,
#                 )

#                 decoded = decode_message(packet)

#                 self.assertEqual(decoded["task_id"], 1)
#                 self.assertEqual(decoded["worker_id"], 1)
#                 self.assertEqual(decoded["attempt_num"], 1)

#     def test_heartbeat_and_accept_with_minimum_worker_id(self):
#         for msg_type in (HEARTBEAT, WORKER_ACCEPT):
#             with self.subTest(message_type=msg_type):
#                 packet = encode_message(msg_type, worker_id=1)
#                 self.assertEqual(decode_message(packet)["worker_id"], 1)


# # ==========================================
# # 3. Header validation tests
# # ==========================================

# class TestHeaderValidation(unittest.TestCase):

#     # ---------- WORKER_JOIN ----------

#     def test_valid_worker_join(self):
#         packet = encode_message(WORKER_JOIN)
#         decoded = decode_message(packet)

#         self.assertEqual(decoded["message_type"], WORKER_JOIN)

#     def test_invalid_worker_join_with_worker_id(self):
#         with self.assertRaises(ValueError):
#             encode_message(WORKER_JOIN, worker_id=5)

#     def test_invalid_worker_join_with_task_id(self):
#         with self.assertRaises(ValueError):
#             encode_message(WORKER_JOIN, task_id=10)

#     def test_invalid_worker_join_with_attempt_number(self):
#         with self.assertRaises(ValueError):
#             encode_message(WORKER_JOIN, attempt_num=1)

#     # ---------- HEARTBEAT ----------

#     def test_valid_heartbeat(self):
#         packet = encode_message(
#             HEARTBEAT,
#             worker_id=5,
#         )

#         decoded = decode_message(packet)

#         self.assertEqual(decoded["worker_id"], 5)

#     def test_invalid_heartbeat_without_worker_id(self):
#         with self.assertRaises(ValueError):
#             encode_message(HEARTBEAT)

#     def test_invalid_heartbeat_with_task_id(self):
#         with self.assertRaises(ValueError):
#             encode_message(
#                 HEARTBEAT,
#                 task_id=10,
#                 worker_id=5,
#             )

#     def test_invalid_heartbeat_with_attempt_number(self):
#         with self.assertRaises(ValueError):
#             encode_message(
#                 HEARTBEAT,
#                 worker_id=5,
#                 attempt_num=1,
#             )

#     # ---------- TASK_DISPATCH ----------

#     def test_valid_task_dispatch_header(self):
#         packet = encode_message(
#             TASK_DISPATCH,
#             task_id=10,
#             worker_id=5,
#             attempt_num=1,
#             payload=DISPATCH_PAYLOAD,
#         )

#         self.assertEqual(
#             decode_message(packet)["message_type"],
#             TASK_DISPATCH,
#         )

#     def test_invalid_task_dispatch_without_task_id(self):
#         with self.assertRaises(ValueError):
#             encode_message(
#                 TASK_DISPATCH,
#                 worker_id=5,
#                 attempt_num=1,
#                 payload=DISPATCH_PAYLOAD,
#             )

#     def test_invalid_task_dispatch_without_worker_id(self):
#         with self.assertRaises(ValueError):
#             encode_message(
#                 TASK_DISPATCH,
#                 task_id=10,
#                 attempt_num=1,
#                 payload=DISPATCH_PAYLOAD,
#             )

#     def test_invalid_task_dispatch_without_attempt_number(self):
#         with self.assertRaises(ValueError):
#             encode_message(
#                 TASK_DISPATCH,
#                 task_id=10,
#                 worker_id=5,
#                 attempt_num=0,
#                 payload=DISPATCH_PAYLOAD,
#             )

#     # ---------- TASK_RESULT ----------

#     def test_valid_task_result_header(self):
#         packet = encode_message(
#             TASK_RESULT,
#             task_id=10,
#             worker_id=5,
#             attempt_num=2,
#             payload=RESULT_PAYLOAD,
#         )

#         decoded = decode_message(packet)

#         self.assertEqual(decoded["message_type"], TASK_RESULT)
#         self.assertEqual(decoded["attempt_num"], 2)

#     def test_invalid_task_result_without_task_id(self):
#         with self.assertRaises(ValueError):
#             encode_message(
#                 TASK_RESULT,
#                 worker_id=5,
#                 attempt_num=1,
#                 payload=RESULT_PAYLOAD,
#             )

#     def test_invalid_task_result_attempt_number(self):
#         with self.assertRaises(ValueError):
#             encode_message(
#                 TASK_RESULT,
#                 task_id=10,
#                 worker_id=5,
#                 attempt_num=0,
#                 payload=RESULT_PAYLOAD,
#             )

#     def test_invalid_task_result_without_worker_id(self):
#         with self.assertRaises(ValueError):
#             encode_message(
#                 TASK_RESULT,
#                 task_id=10,
#                 attempt_num=1,
#                 payload=RESULT_PAYLOAD,
#             )

#     # ---------- ACK_RESULT ----------

#     def test_valid_ack_result_header(self):
#         packet = encode_message(
#             ACK_RESULT,
#             task_id=10,
#             worker_id=5,
#             attempt_num=3,
#         )

#         decoded = decode_message(packet)

#         self.assertEqual(decoded["message_type"], ACK_RESULT)
#         self.assertEqual(decoded["task_id"], 10)
#         self.assertEqual(decoded["attempt_num"], 3)

#     def test_invalid_ack_result_without_worker_id(self):
#         with self.assertRaises(ValueError):
#             encode_message(
#                 ACK_RESULT,
#                 task_id=10,
#                 attempt_num=1,
#             )

#     def test_invalid_ack_result_without_task_id(self):
#         with self.assertRaises(ValueError):
#             encode_message(
#                 ACK_RESULT,
#                 worker_id=5,
#                 attempt_num=1,
#             )

#     def test_invalid_ack_result_without_attempt_number(self):
#         with self.assertRaises(ValueError):
#             encode_message(
#                 ACK_RESULT,
#                 task_id=10,
#                 worker_id=5,
#                 attempt_num=0,
#             )

#     # ---------- WORKER_ACCEPT ----------

#     def test_valid_worker_accept(self):
#         packet = encode_message(
#             WORKER_ACCEPT,
#             worker_id=5,
#         )

#         decoded = decode_message(packet)

#         self.assertEqual(decoded["message_type"], WORKER_ACCEPT)
#         self.assertEqual(decoded["worker_id"], 5)

#     def test_invalid_worker_accept_without_worker_id(self):
#         with self.assertRaises(ValueError):
#             encode_message(WORKER_ACCEPT)

#     def test_invalid_worker_accept_with_task_id(self):
#         with self.assertRaises(ValueError):
#             encode_message(
#                 WORKER_ACCEPT,
#                 task_id=10,
#                 worker_id=5,
#             )

#     def test_invalid_worker_accept_with_attempt_number(self):
#         with self.assertRaises(ValueError):
#             encode_message(
#                 WORKER_ACCEPT,
#                 worker_id=5,
#                 attempt_num=1,
#             )

#     # ---------- unknown type ----------

#     def test_unknown_message_type_is_rejected(self):
#         with self.assertRaises(ValueError):
#             validate_header_fields(99, 0, 0, 0)

#     # ---------- all invalid combinations, one table ----------

#     def test_every_invalid_header_combination_is_rejected_by_encode(self):
#         for msg_type, task_id, worker_id, attempt, payload in INVALID_HEADERS:
#             with self.subTest(
#                 message_type=msg_type,
#                 task_id=task_id,
#                 worker_id=worker_id,
#                 attempt_num=attempt,
#             ):
#                 with self.assertRaises(ValueError):
#                     encode_message(
#                         msg_type,
#                         task_id,
#                         worker_id,
#                         attempt,
#                         payload,
#                     )

#     def test_validate_header_fields_accepts_valid_combinations(self):
#         for msg_type, task_id, worker_id, attempt, _ in VALID_MESSAGES:
#             with self.subTest(message_type=msg_type):
#                 # Returns None and raises nothing for a valid header.
#                 self.assertIsNone(
#                     validate_header_fields(
#                         msg_type, task_id, worker_id, attempt
#                     )
#                 )

#     def test_validate_header_fields_rejects_every_invalid_combination(self):
#         for msg_type, task_id, worker_id, attempt, _ in INVALID_HEADERS:
#             with self.subTest(
#                 message_type=msg_type,
#                 task_id=task_id,
#                 worker_id=worker_id,
#                 attempt_num=attempt,
#             ):
#                 with self.assertRaises(ValueError):
#                     validate_header_fields(
#                         msg_type, task_id, worker_id, attempt
#                     )

#     # ---------- negative attempt numbers ----------

#     def test_negative_attempt_number_is_rejected_for_every_type(self):
#         """
#         A negative attempt number violates the semantic rules of every
#         message type, so it is rejected with ValueError before struct
#         packing is ever reached.
#         """

#         cases = [
#             (WORKER_JOIN, 0, 0, b""),
#             (HEARTBEAT, 0, 5, b""),
#             (TASK_DISPATCH, 10, 5, DISPATCH_PAYLOAD),
#             (TASK_RESULT, 10, 5, RESULT_PAYLOAD),
#             (ACK_RESULT, 10, 5, b""),
#             (WORKER_ACCEPT, 0, 5, b""),
#         ]

#         for msg_type, task_id, worker_id, payload in cases:
#             with self.subTest(message_type=msg_type):
#                 with self.assertRaises(ValueError):
#                     encode_message(
#                         msg_type,
#                         task_id,
#                         worker_id,
#                         -1,
#                         payload,
#                     )

#     # ---------- negative / oversized IDs on otherwise valid messages ----------

#     def test_negative_task_id_is_rejected_on_task_messages(self):
#         """
#         Negative Task_ID is not zero, so the field rules accept it and
#         struct.pack rejects it (struct.error).
#         """

#         cases = [
#             (TASK_DISPATCH, DISPATCH_PAYLOAD),
#             (TASK_RESULT, RESULT_PAYLOAD),
#             (ACK_RESULT, b""),
#         ]

#         for msg_type, payload in cases:
#             with self.subTest(message_type=msg_type):
#                 with self.assertRaises(struct.error):
#                     encode_message(
#                         msg_type,
#                         task_id=-1,
#                         worker_id=5,
#                         attempt_num=1,
#                         payload=payload,
#                     )

#     def test_negative_worker_id_is_rejected_on_worker_messages(self):
#         cases = [
#             (HEARTBEAT, 0, 0, b""),
#             (TASK_DISPATCH, 10, 1, DISPATCH_PAYLOAD),
#             (TASK_RESULT, 10, 1, RESULT_PAYLOAD),
#             (ACK_RESULT, 10, 1, b""),
#             (WORKER_ACCEPT, 0, 0, b""),
#         ]

#         for msg_type, task_id, attempt, payload in cases:
#             with self.subTest(message_type=msg_type):
#                 with self.assertRaises(struct.error):
#                     encode_message(
#                         msg_type,
#                         task_id,
#                         -1,
#                         attempt,
#                         payload,
#                     )

#     def test_task_id_overflow_is_rejected(self):
#         with self.assertRaises(struct.error):
#             encode_message(
#                 TASK_DISPATCH,
#                 task_id=0x100000000,
#                 worker_id=5,
#                 attempt_num=1,
#                 payload=DISPATCH_PAYLOAD,
#             )

#     def test_attempt_number_overflow_is_rejected(self):
#         with self.assertRaises(struct.error):
#             encode_message(
#                 TASK_RESULT,
#                 task_id=10,
#                 worker_id=5,
#                 attempt_num=65536,
#                 payload=RESULT_PAYLOAD,
#             )


# # ==========================================
# # 4. TASK_DISPATCH payload tests
# # ==========================================

# class TestTaskDispatchPayload(unittest.TestCase):

#     def test_normal_task_dispatch(self):
#         payload = encode_task_dispatch(0, 100, 50)

#         self.assertEqual(len(payload), 12)

#         decoded = decode_task_dispatch(payload)

#         self.assertEqual(decoded["start"], 0)
#         self.assertEqual(decoded["end"], 100)
#         self.assertEqual(decoded["target"], 50)

#     def test_boundary_values(self):
#         payload = encode_task_dispatch(
#             0,
#             0xFFFFFFFF,
#             0xFFFFFFFF,
#         )

#         decoded = decode_task_dispatch(payload)

#         self.assertEqual(decoded["start"], 0)
#         self.assertEqual(decoded["end"], 0xFFFFFFFF)
#         self.assertEqual(decoded["target"], 0xFFFFFFFF)

#     def test_start_equal_to_end_is_rejected(self):
#         with self.assertRaises(ValueError):
#             encode_task_dispatch(10, 10, 5)

#     def test_start_greater_than_end_is_rejected(self):
#         with self.assertRaises(ValueError):
#             encode_task_dispatch(20, 10, 5)

#     def test_negative_number_is_rejected(self):
#         with self.assertRaises(struct.error):
#             encode_task_dispatch(-1, 10, 5)

#     def test_integer_overflow_is_rejected(self):
#         with self.assertRaises(struct.error):
#             encode_task_dispatch(0, 0x100000000, 5)

#     def test_wrong_payload_size_is_rejected(self):
#         with self.assertRaises(ValueError):
#             decode_task_dispatch(b"\x00" * 11)

#     def test_invalid_range_received_from_packet_is_rejected(self):
#         invalid_payload = struct.pack("!III", 10, 10, 5)

#         with self.assertRaises(ValueError):
#             decode_task_dispatch(invalid_payload)

#     def test_non_bytes_payload_is_rejected(self):
#         with self.assertRaises(TypeError):
#             decode_task_dispatch("not bytes")


# # ==========================================
# # 5. TASK_RESULT payload tests
# # ==========================================

# class TestTaskResultPayload(unittest.TestCase):

#     def test_success_result(self):
#         payload = encode_task_result(SUCCESS, 50)

#         self.assertEqual(len(payload), 5)

#         decoded = decode_task_result(payload)

#         self.assertEqual(decoded["status"], SUCCESS)
#         self.assertEqual(decoded["result"], 50)

#     def test_not_found_result(self):
#         payload = encode_task_result(NOT_FOUND, 0)

#         decoded = decode_task_result(payload)

#         self.assertEqual(decoded["status"], NOT_FOUND)
#         self.assertEqual(decoded["result"], 0)

#     def test_error_result(self):
#         payload = encode_task_result(ERROR, 1)

#         decoded = decode_task_result(payload)

#         self.assertEqual(decoded["status"], ERROR)
#         self.assertEqual(decoded["result"], 1)

#     def test_invalid_status_cannot_be_encoded(self):
#         with self.assertRaises(ValueError):
#             encode_task_result(99, 50)

#     def test_invalid_status_is_rejected_when_decoding(self):
#         invalid_payload = struct.pack("!BI", 99, 50)

#         with self.assertRaises(ValueError):
#             decode_task_result(invalid_payload)

#     def test_wrong_result_payload_size_is_rejected(self):
#         with self.assertRaises(ValueError):
#             decode_task_result(b"\x00" * 4)

#     def test_result_integer_overflow_is_rejected(self):
#         with self.assertRaises(struct.error):
#             encode_task_result(SUCCESS, 0x100000000)

#     def test_negative_result_is_rejected(self):
#         with self.assertRaises(struct.error):
#             encode_task_result(SUCCESS, -1)

#     def test_non_bytes_payload_is_rejected(self):
#         with self.assertRaises(TypeError):
#             decode_task_result("not bytes")


# # ==========================================
# # 6. Complete packet validation tests
# # ==========================================

# class TestPacketValidation(unittest.TestCase):

#     def setUp(self):
#         self.valid_packet = encode_message(
#             TASK_DISPATCH,
#             task_id=25,
#             worker_id=7,
#             attempt_num=1,
#             payload=DISPATCH_PAYLOAD,
#         )

#     def test_packet_shorter_than_header_is_rejected(self):
#         with self.assertRaises(ValueError):
#             decode_message(b"\x00" * 15)

#     def test_packet_larger_than_limit_is_rejected(self):
#         oversized_packet = b"\x00" * 513

#         with self.assertRaises(ValueError):
#             decode_message(oversized_packet)

#     def test_corrupted_payload_is_rejected(self):
#         corrupted = bytearray(self.valid_packet)

#         # Change one payload byte.
#         corrupted[-1] ^= 0x01

#         with self.assertRaises(ValueError):
#             decode_message(bytes(corrupted))

#     def test_unsupported_version_is_rejected(self):
#         corrupted = bytearray(self.valid_packet)

#         # Version is at offset 0.
#         corrupted[0] = 2

#         with self.assertRaises(ValueError):
#             decode_message(bytes(corrupted))

#     def test_unknown_message_type_is_rejected(self):
#         corrupted = bytearray(self.valid_packet)

#         # Message Type is at offset 1.
#         corrupted[1] = 99

#         with self.assertRaises(ValueError):
#             decode_message(bytes(corrupted))

#     def test_payload_length_mismatch_is_rejected(self):
#         corrupted = bytearray(self.valid_packet)

#         # Payload Length occupies offsets 10 and 11.
#         corrupted[10:12] = struct.pack("!H", 13)

#         with self.assertRaises(ValueError):
#             decode_message(bytes(corrupted))

#     def test_extra_payload_on_empty_message_is_rejected(self):
#         packet = encode_message(WORKER_JOIN)
#         packet += b"\x01"

#         with self.assertRaises(ValueError):
#             decode_message(packet)

#     def test_extra_byte_is_rejected_for_every_message_type(self):
#         for msg_type, task_id, worker_id, attempt, payload in VALID_MESSAGES:
#             with self.subTest(message_type=msg_type):
#                 packet = encode_message(
#                     msg_type, task_id, worker_id, attempt, payload
#                 )

#                 with self.assertRaises(ValueError):
#                     decode_message(packet + b"\x00")

#     def test_truncated_packet_is_rejected_for_every_message_type(self):
#         """Every proper prefix of a valid packet must be rejected."""

#         for msg_type, task_id, worker_id, attempt, payload in VALID_MESSAGES:
#             packet = encode_message(
#                 msg_type, task_id, worker_id, attempt, payload
#             )

#             for cut in range(len(packet)):
#                 with self.subTest(message_type=msg_type, length=cut):
#                     with self.assertRaises(ValueError):
#                         decode_message(packet[:cut])

#     def test_invalid_payload_size_for_message_type_is_rejected(self):
#         with self.assertRaises(ValueError):
#             validate_payload(TASK_DISPATCH, b"\x00" * 11)

#     def test_unknown_message_type_in_payload_validation(self):
#         with self.assertRaises(ValueError):
#             validate_payload(99, b"")

#     def test_non_bytes_packet_is_rejected(self):
#         with self.assertRaises(TypeError):
#             decode_message("not a packet")

#     def test_bytearray_packet_is_rejected(self):
#         """Only bytes are accepted; callers must convert bytearray."""

#         with self.assertRaises(TypeError):
#             decode_message(bytearray(self.valid_packet))

#     def test_non_bytes_payload_is_rejected(self):
#         with self.assertRaises(TypeError):
#             encode_message(WORKER_JOIN, payload="not bytes")

#     def test_bytearray_payload_is_rejected(self):
#         with self.assertRaises(TypeError):
#             encode_message(WORKER_JOIN, payload=bytearray(b""))

#     def test_invalid_header_integer_range_is_rejected(self):
#         with self.assertRaises(struct.error):
#             encode_message(
#                 HEARTBEAT,
#                 worker_id=65536,
#             )

#     def test_invalid_header_semantics_in_received_packet(self):
#         """
#         Create a packet with a structurally valid header but invalid
#         WORKER_JOIN fields. Decoding should reject it.
#         """

#         invalid_header = struct.pack(
#             HEADER_FORMAT,
#             PROTOCOL_VERSION,
#             WORKER_JOIN,
#             10,  # Invalid Task_ID for WORKER_JOIN
#             0,
#             0,
#             0,
#             0,
#         )

#         with self.assertRaises(ValueError):
#             decode_message(invalid_header)

#     def test_invalid_header_semantics_rejected_on_decode_for_every_type(self):
#         """
#         The decoder must apply the per-message-type field rules to
#         packets built by a misbehaving sender, for all six message types.
#         """

#         for msg_type, task_id, worker_id, attempt, payload in INVALID_HEADERS:
#             with self.subTest(
#                 message_type=msg_type,
#                 task_id=task_id,
#                 worker_id=worker_id,
#                 attempt_num=attempt,
#             ):
#                 raw = build_raw_packet(
#                     msg_type, task_id, worker_id, attempt, payload
#                 )

#                 with self.assertRaises(ValueError):
#                     decode_message(raw)

#     def test_raw_builder_produces_decodable_packet_when_header_is_valid(self):
#         """
#         Sanity check for the test helper itself: with valid field values
#         the raw builder output must decode, so the rejections above are
#         really caused by the header rules.
#         """

#         for msg_type, task_id, worker_id, attempt, payload in VALID_MESSAGES:
#             with self.subTest(message_type=msg_type):
#                 raw = build_raw_packet(
#                     msg_type, task_id, worker_id, attempt, payload
#                 )

#                 self.assertEqual(
#                     raw,
#                     encode_message(
#                         msg_type, task_id, worker_id, attempt, payload
#                     ),
#                 )
#                 self.assertEqual(
#                     decode_message(raw)["message_type"], msg_type
#                 )


# # ==========================================
# # 7. Structure vs payload meaning
# # ==========================================

# class TestStructureVersusPayloadMeaning(unittest.TestCase):
#     """
#     decode_message() checks the packet STRUCTURE (version, type, header
#     rules, length, size, checksum). It does not interpret the payload.
#     Payload meaning is checked by decode_task_dispatch() and
#     decode_task_result(), so callers must use those too.

#     These tests document that behaviour. If the team later moves payload
#     checks into decode_message(), update them.
#     """

#     def test_dispatch_with_invalid_range_passes_structural_decode(self):
#         bad_payload = struct.pack("!III", 10, 10, 5)  # start == end

#         raw = build_raw_packet(TASK_DISPATCH, 10, 5, 1, bad_payload)

#         decoded = decode_message(raw)  # structurally valid

#         with self.assertRaises(ValueError):
#             decode_task_dispatch(decoded["payload"])

#     def test_result_with_invalid_status_passes_structural_decode(self):
#         bad_payload = struct.pack("!BI", 99, 50)  # status 99 is undefined

#         raw = build_raw_packet(TASK_RESULT, 10, 5, 1, bad_payload)

#         decoded = decode_message(raw)  # structurally valid

#         with self.assertRaises(ValueError):
#             decode_task_result(decoded["payload"])

#     def test_full_receive_path_for_a_valid_dispatch(self):
#         packet = encode_message(
#             TASK_DISPATCH,
#             task_id=25,
#             worker_id=7,
#             attempt_num=2,
#             payload=encode_task_dispatch(1000, 2000, 1234),
#         )

#         decoded = decode_message(packet)
#         task = decode_task_dispatch(decoded["payload"])

#         self.assertEqual(decoded["task_id"], 25)
#         self.assertEqual(decoded["attempt_num"], 2)
#         self.assertEqual(task["start"], 1000)
#         self.assertEqual(task["end"], 2000)
#         self.assertEqual(task["target"], 1234)

#     def test_full_receive_path_for_a_valid_result(self):
#         packet = encode_message(
#             TASK_RESULT,
#             task_id=25,
#             worker_id=7,
#             attempt_num=2,
#             payload=encode_task_result(SUCCESS, 1234),
#         )

#         decoded = decode_message(packet)
#         result = decode_task_result(decoded["payload"])

#         self.assertEqual(result["status"], SUCCESS)
#         self.assertEqual(result["result"], 1234)


# # ==========================================
# # 8. Decoder robustness (receive-loop safety)
# # ==========================================

# class TestDecoderRobustness(unittest.TestCase):
#     """
#     A server/worker receive loop that catches only ValueError must never
#     see any other exception type from decode_message() when it is given
#     bytes. These tests feed it damaged and random input and check that
#     the only possible outcomes are a decoded dict or ValueError.

#     They deliberately do NOT require every damaged packet to be rejected
#     (the checksum covers the payload only); they require that the decoder
#     never crashes with an unexpected exception.
#     """

#     def _assert_decodes_or_raises_value_error(self, data):
#         try:
#             result = decode_message(data)
#         except ValueError:
#             return

#         self.assertIsInstance(result, dict)

#     def test_every_single_bit_flip_never_crashes_the_decoder(self):
#         for msg_type, task_id, worker_id, attempt, payload in VALID_MESSAGES:
#             packet = encode_message(
#                 msg_type, task_id, worker_id, attempt, payload
#             )

#             for index in range(len(packet)):
#                 for bit in range(8):
#                     mutated = bytearray(packet)
#                     mutated[index] ^= 1 << bit

#                     with self.subTest(
#                         message_type=msg_type, byte=index, bit=bit
#                     ):
#                         self._assert_decodes_or_raises_value_error(
#                             bytes(mutated)
#                         )

#     def test_random_garbage_never_crashes_the_decoder(self):
#         rng = random.Random(12345)  # fixed seed: reproducible

#         for trial in range(500):
#             length = rng.randint(0, 600)
#             data = bytes(rng.getrandbits(8) for _ in range(length))

#             with self.subTest(trial=trial, length=length):
#                 self._assert_decodes_or_raises_value_error(data)

#     def test_random_header_values_never_crash_the_decoder(self):
#         """
#         Headers with the right version and a correct CRC but random
#         field values must be accepted or rejected cleanly.
#         """

#         rng = random.Random(2024)

#         for trial in range(500):
#             msg_type = rng.randint(0, 10)
#             task_id = rng.choice([0, 1, rng.getrandbits(32)])
#             worker_id = rng.choice([0, 1, rng.getrandbits(16)])
#             attempt = rng.choice([0, 1, rng.getrandbits(16)])
#             payload = bytes(
#                 rng.getrandbits(8) for _ in range(rng.choice([0, 5, 12]))
#             )

#             raw = build_raw_packet(
#                 msg_type, task_id, worker_id, attempt, payload
#             )

#             with self.subTest(trial=trial, message_type=msg_type):
#                 self._assert_decodes_or_raises_value_error(raw)


# # ==========================================
# # 9. Run tests
# # ==========================================

# if __name__ == "__main__":
#     unittest.main(verbosity=2)
