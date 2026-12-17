import random
import struct
import unittest
from unittest.mock import patch

import protocol


# ============================================================
# Helpers
# ============================================================

def make_packets(data, task_id=1, worker_id=2, attempt_num=1):
    return protocol.encode_task_dispatch_data_packets(
        task_data=data,
        task_id=task_id,
        worker_id=worker_id,
        attempt_num=attempt_num,
    )


def decode_all(packets):
    return [protocol.decode_message(p) for p in packets]


def random_bytes(size, seed=1):
    rng = random.Random(seed)
    return bytes(rng.getrandbits(8) for _ in range(size))


def feed(reassembler, messages):
    """Feed messages; return the completed data (or None)."""

    result = None

    for message in messages:
        completed = reassembler.add(message)

        if completed is not None:
            result = completed

    return result


def raw_dispatch(index, total, data, task_id=1, worker_id=2, attempt=1):
    """Build a TASK_DISPATCH packet from an explicit fragment."""

    return protocol.encode_message(
        protocol.TASK_DISPATCH,
        task_id,
        worker_id,
        attempt,
        protocol.encode_fragment(index, total, data),
    )


FULL = protocol.MAX_FRAGMENT_DATA_SIZE  # 492


# ============================================================
# 1. Fragment size and capacity
# ============================================================

class TestFragmentCapacity(unittest.TestCase):

    def test_limits(self):
        self.assertEqual(FULL, 492)
        self.assertEqual(protocol.MAX_FRAGMENT_COUNT, 65535)
        self.assertEqual(protocol.DEFAULT_MAX_TASK_SIZE, 16 * 1024 * 1024)

    def test_max_task_fits_in_fragment_count_limit(self):
        needed = -(-protocol.DEFAULT_MAX_TASK_SIZE // FULL)
        self.assertLessEqual(needed, protocol.MAX_FRAGMENT_COUNT)

    def test_fragment_count_for_boundary_sizes(self):
        cases = {
            1: 1,
            FULL - 1: 1,
            FULL: 1,
            FULL + 1: 2,
            2 * FULL: 2,
            2 * FULL + 1: 3,
            10 * FULL: 10,
            10 * FULL + 1: 11,
        }

        for size, expected in cases.items():
            with self.subTest(size=size):
                packets = make_packets(b"x" * size)
                self.assertEqual(len(packets), expected)

    def test_every_packet_is_within_512_bytes(self):
        for size in (1, FULL, FULL + 1, 5000, 50000):
            with self.subTest(size=size):
                for packet in make_packets(b"y" * size):
                    self.assertLessEqual(len(packet), 512)

    def test_full_fragment_packet_is_exactly_512_bytes(self):
        packet = make_packets(b"z" * FULL)[0]
        self.assertEqual(len(packet), 512)

    def test_non_final_fragments_are_full_and_last_is_remainder(self):
        data = b"q" * (3 * FULL + 100)
        messages = decode_all(make_packets(data))

        sizes = [
            len(protocol.decode_fragment(m["payload"])["fragment_data"])
            for m in messages
        ]

        self.assertEqual(sizes, [FULL, FULL, FULL, 100])

    def test_indices_are_sequential_and_total_is_consistent(self):
        messages = decode_all(make_packets(b"w" * (5 * FULL + 7)))

        for expected_index, message in enumerate(messages):
            fragment = protocol.decode_fragment(message["payload"])

            self.assertEqual(fragment["fragment_index"], expected_index)
            self.assertEqual(fragment["total_fragments"], 6)

    def test_all_packets_carry_same_header_ids(self):
        messages = decode_all(
            make_packets(b"a" * 2000, task_id=77, worker_id=9,
                         attempt_num=3)
        )

        for message in messages:
            self.assertEqual(message["message_type"], protocol.TASK_DISPATCH)
            self.assertEqual(message["task_id"], 77)
            self.assertEqual(message["worker_id"], 9)
            self.assertEqual(message["attempt_num"], 3)

    def test_maximum_task_size_is_accepted(self):
        data = b"\x01" * protocol.DEFAULT_MAX_TASK_SIZE
        packets = make_packets(data)

        self.assertEqual(
            len(packets),
            -(-protocol.DEFAULT_MAX_TASK_SIZE // FULL),
        )

    def test_task_larger_than_maximum_is_rejected(self):
        data = b"\x01" * (protocol.DEFAULT_MAX_TASK_SIZE + 1)

        with self.assertRaises(ValueError):
            make_packets(data)

    def test_maximum_task_round_trip(self):
        data = random_bytes(1000, seed=5) * (
            protocol.DEFAULT_MAX_TASK_SIZE // 1000
        )
        data += b"\x07" * (protocol.DEFAULT_MAX_TASK_SIZE - len(data))

        self.assertEqual(len(data), protocol.DEFAULT_MAX_TASK_SIZE)

        reassembler = protocol.FragmentReassembler(timeout=600)
        messages = decode_all(make_packets(data))

        self.assertEqual(feed(reassembler, messages), data)

    def test_one_megabyte_round_trip_shuffled(self):
        data = random_bytes(1_000_000, seed=9)
        messages = decode_all(make_packets(data))

        random.Random(3).shuffle(messages)

        reassembler = protocol.FragmentReassembler(timeout=600)

        self.assertEqual(feed(reassembler, messages), data)


# ============================================================
# 2. Fragment encode / decode validation
# ============================================================

class TestFragmentCodec(unittest.TestCase):

    def test_round_trip(self):
        payload = protocol.encode_fragment(2, 5, b"x" * FULL)
        decoded = protocol.decode_fragment(payload)

        self.assertEqual(decoded["fragment_index"], 2)
        self.assertEqual(decoded["total_fragments"], 5)
        self.assertEqual(decoded["fragment_data"], b"x" * FULL)

    def test_final_fragment_may_be_short(self):
        payload = protocol.encode_fragment(4, 5, b"abc")
        self.assertEqual(
            protocol.decode_fragment(payload)["fragment_data"], b"abc"
        )

    def test_single_fragment_may_be_short(self):
        payload = protocol.encode_fragment(0, 1, b"a")
        self.assertEqual(
            protocol.decode_fragment(payload)["total_fragments"], 1
        )

    def test_maximum_fragment_count_values(self):
        payload = protocol.encode_fragment(
            65534, 65535, b"a"
        )
        decoded = protocol.decode_fragment(payload)

        self.assertEqual(decoded["fragment_index"], 65534)
        self.assertEqual(decoded["total_fragments"], 65535)

    def test_encode_rejections(self):
        cases = [
            (0, 0, b"a"),                 # zero total
            (0, 65536, b"a"),             # total too large
            (-1, 3, b"a" * FULL),         # negative index
            (3, 3, b"a"),                 # index == total
            (5, 3, b"a"),                 # index > total
            (0, 1, b""),                  # empty data
            (0, 1, b"a" * (FULL + 1)),    # oversized data
            (0, 2, b"a" * (FULL - 1)),    # short non-final fragment
        ]

        for index, total, data in cases:
            with self.subTest(index=index, total=total, size=len(data)):
                with self.assertRaises(ValueError):
                    protocol.encode_fragment(index, total, data)

    def test_encode_non_bytes_rejected(self):
        with self.assertRaises(TypeError):
            protocol.encode_fragment(0, 1, "text")

        with self.assertRaises(TypeError):
            protocol.encode_fragment(0, 1, bytearray(b"a"))

    def test_decode_rejections(self):
        cases = {
            "empty": b"",
            "header only": struct.pack("!HH", 0, 1),
            "too short": b"\x00",
            "zero total": struct.pack("!HH", 0, 0) + b"a",
            "index == total": struct.pack("!HH", 3, 3) + b"a",
            "index > total": struct.pack("!HH", 9, 3) + b"a",
            "oversized": struct.pack("!HH", 0, 1) + b"a" * (FULL + 1),
            "short non-final": struct.pack("!HH", 0, 2) + b"a" * 10,
        }

        for name, payload in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    protocol.decode_fragment(payload)

    def test_decode_non_bytes_rejected(self):
        with self.assertRaises(TypeError):
            protocol.decode_fragment("text")


# ============================================================
# 3. Dispatch packet encoding errors
# ============================================================

class TestDispatchPacketEncoding(unittest.TestCase):

    def test_empty_task_rejected(self):
        with self.assertRaises(ValueError):
            make_packets(b"")

    def test_non_bytes_task_rejected(self):
        for bad in ("text", bytearray(b"abc"), 123, None):
            with self.subTest(bad=bad):
                with self.assertRaises(TypeError):
                    make_packets(bad)

    def test_invalid_header_ids_rejected(self):
        with self.assertRaises(ValueError):
            make_packets(b"abc", task_id=0)

        with self.assertRaises(ValueError):
            make_packets(b"abc", worker_id=0)

        with self.assertRaises(ValueError):
            make_packets(b"abc", attempt_num=0)

        with self.assertRaises(ValueError):
            make_packets(b"abc", task_id=0x100000000)

    def test_real_task_data_is_one_16_byte_payload(self):
        task = protocol.encode_task_dispatch(0, 100, 50)
        packets = make_packets(task)

        self.assertEqual(len(packets), 1)
        self.assertEqual(
            len(packets[0]), protocol.HEADER_SIZE + 4 + 12
        )

    def test_dispatch_payload_must_be_valid_fragment(self):
        # 12 raw bytes are not a valid fragment envelope here.
        raw = struct.pack(
            protocol.HEADER_FORMAT,
            protocol.PROTOCOL_VERSION,
            protocol.TASK_DISPATCH,
            1, 2, 1, 12,
            0,
        )

        with self.assertRaises(ValueError):
            protocol.encode_message(
                protocol.TASK_DISPATCH, 1, 2, 1, b"\x00" * 12
            )

        # And the decoder rejects it as well (checksum fixed up).
        import zlib
        payload = b"\x00" * 12
        header = struct.pack(
            protocol.HEADER_FORMAT,
            protocol.PROTOCOL_VERSION,
            protocol.TASK_DISPATCH,
            1, 2, 1, 12,
            zlib.crc32(payload) & 0xFFFFFFFF,
        )

        with self.assertRaises(ValueError):
            protocol.decode_message(header + payload)

        del raw

    def test_corrupted_fragment_packet_rejected(self):
        for packet in make_packets(b"E" * 1500):
            damaged = bytearray(packet)
            damaged[-1] ^= 0xFF

            with self.assertRaises(ValueError):
                protocol.decode_message(bytes(damaged))


# ============================================================
# 4. Reassembly: normal behaviour
# ============================================================

class TestReassembly(unittest.TestCase):

    def setUp(self):
        self.reassembler = protocol.FragmentReassembler()

    def test_small_task(self):
        data = b"hello"
        messages = decode_all(make_packets(data))

        self.assertEqual(self.reassembler.add(messages[0]), data)
        self.assertEqual(self.reassembler.assemblies, {})

    def test_exactly_one_full_fragment(self):
        data = b"k" * FULL
        messages = decode_all(make_packets(data))

        self.assertEqual(len(messages), 1)
        self.assertEqual(self.reassembler.add(messages[0]), data)

    def test_in_order(self):
        data = random_bytes(3000, seed=2)
        messages = decode_all(make_packets(data))

        for message in messages[:-1]:
            self.assertIsNone(self.reassembler.add(message))

        self.assertEqual(self.reassembler.add(messages[-1]), data)

    def test_reverse_order(self):
        data = random_bytes(3000, seed=3)
        messages = decode_all(make_packets(data))

        self.assertEqual(
            feed(self.reassembler, reversed(messages)), data
        )

    def test_many_random_orders(self):
        data = random_bytes(5000, seed=4)
        messages = decode_all(make_packets(data))

        for seed in range(25):
            with self.subTest(seed=seed):
                order = list(messages)
                random.Random(seed).shuffle(order)

                reassembler = protocol.FragmentReassembler()

                self.assertEqual(feed(reassembler, order), data)

    def test_all_byte_values_survive(self):
        data = bytes(range(256)) * 10
        messages = decode_all(make_packets(data))

        self.assertEqual(feed(self.reassembler, messages), data)

    def test_returns_none_until_last_fragment(self):
        data = b"m" * (3 * FULL)
        messages = decode_all(make_packets(data))

        self.assertIsNone(self.reassembler.add(messages[2]))
        self.assertIsNone(self.reassembler.add(messages[0]))
        self.assertEqual(self.reassembler.add(messages[1]), data)

    def test_completed_assembly_is_removed(self):
        messages = decode_all(make_packets(b"n" * 1500))
        feed(self.reassembler, messages)

        self.assertEqual(self.reassembler.assemblies, {})

    def test_reassembled_task_decodes(self):
        task = protocol.encode_task_dispatch(1000, 2000, 1234)
        messages = decode_all(make_packets(task))

        data = feed(self.reassembler, messages)
        decoded = protocol.decode_task_dispatch(data)

        self.assertEqual(decoded["start"], 1000)
        self.assertEqual(decoded["end"], 2000)
        self.assertEqual(decoded["target"], 1234)

    def test_target_outside_range_task_reassembles_and_decodes(self):
        task = protocol.encode_task_dispatch(0, 100, 5000)
        data = feed(self.reassembler, decode_all(make_packets(task)))

        self.assertEqual(
            protocol.decode_task_dispatch(data)["target"], 5000
        )


# ============================================================
# 5. Reassembly: independence of tasks, workers and attempts
# ============================================================

class TestReassemblyKeys(unittest.TestCase):

    def setUp(self):
        self.reassembler = protocol.FragmentReassembler()

    def test_attempts_are_separate(self):
        data1 = b"G" * 1000
        data2 = b"H" * 1000

        first = decode_all(make_packets(data1, attempt_num=1))
        second = decode_all(make_packets(data2, attempt_num=2))

        # self.assertIsNone(self.reassembler.add(first[0]))
        # self.assertIsNone(self.reassembler.add(second[0]))

        # self.assertEqual(self.reassembler.add(first[1]), data1)
        # self.assertEqual(self.reassembler.add(second[1]), data2)
        self.assertIsNone(self.reassembler.add(first[0]))
        self.assertIsNone(self.reassembler.add(second[0]))

        self.assertIsNone(self.reassembler.add(first[1]))
        self.assertIsNone(self.reassembler.add(second[1]))

        self.assertEqual(self.reassembler.add(first[2]), data1)
        self.assertEqual(self.reassembler.add(second[2]), data2)
    def test_tasks_are_separate(self):
        data1 = b"1" * 1000
        data2 = b"2" * 1000

        first = decode_all(make_packets(data1, task_id=10))
        second = decode_all(make_packets(data2, task_id=11))

        # mixed = [first[0], second[0], second[1], first[1]]
        # results = [self.reassembler.add(m) for m in mixed]

        # self.assertEqual(results[2], data2)
        # self.assertEqual(results[3], data1)
        mixed = [
            first[0], second[0],
            second[1], first[1],
            second[2], first[2]
        ]
        results = [self.reassembler.add(m) for m in mixed]

        self.assertEqual(results[4], data2)
        self.assertEqual(results[5], data1)

    def test_workers_are_separate(self):
        data1 = b"A" * 1000
        data2 = b"B" * 1000

        first = decode_all(make_packets(data1, worker_id=1))
        second = decode_all(make_packets(data2, worker_id=2))

        # self.assertIsNone(self.reassembler.add(first[0]))
        # self.assertIsNone(self.reassembler.add(second[0]))
        # self.assertEqual(self.reassembler.add(second[1]), data2)
        # self.assertEqual(self.reassembler.add(first[1]), data1)

        self.assertIsNone(self.reassembler.add(first[0]))
        self.assertIsNone(self.reassembler.add(second[0]))

        self.assertIsNone(self.reassembler.add(second[1]))
        self.assertIsNone(self.reassembler.add(first[1]))

        self.assertEqual(self.reassembler.add(second[2]), data2)
        self.assertEqual(self.reassembler.add(first[2]), data1)

    def test_new_attempt_of_completed_task_is_accepted(self):
        data = b"R" * 100

        first = decode_all(make_packets(data, attempt_num=1))
        second = decode_all(make_packets(data, attempt_num=2))

        self.assertEqual(self.reassembler.add(first[0]), data)
        self.assertEqual(self.reassembler.add(second[0]), data)


# ============================================================
# 6. Duplicates
# ============================================================

class TestDuplicates(unittest.TestCase):

    def setUp(self):
        self.reassembler = protocol.FragmentReassembler()

    def test_duplicate_fragment_is_ignored(self):
        data = b"C" * 1500
        messages = decode_all(make_packets(data))

        self.assertIsNone(self.reassembler.add(messages[0]))
        self.assertIsNone(self.reassembler.add(messages[0]))
        self.assertEqual(feed(self.reassembler, messages[1:]), data)

    def test_every_fragment_duplicated(self):
        data = random_bytes(2500, seed=6)
        messages = decode_all(make_packets(data))

        doubled = []
        for message in messages:
            doubled.extend([message, message])

        results = [self.reassembler.add(m) for m in doubled]
        completed = [r for r in results if r is not None]

        # Delivered exactly once even though every packet came twice.
        self.assertEqual(completed, [data])

    def test_duplicate_after_completion_returns_none(self):
        data = b"D" * 1500
        messages = decode_all(make_packets(data))

        self.assertEqual(feed(self.reassembler, messages), data)

        for message in messages:
            self.assertIsNone(self.reassembler.add(message))

        self.assertEqual(self.reassembler.assemblies, {})

    def test_duplicated_single_fragment_task_runs_once(self):
        messages = decode_all(make_packets(b"tiny"))

        self.assertEqual(self.reassembler.add(messages[0]), b"tiny")
        self.assertIsNone(self.reassembler.add(messages[0]))
        self.assertIsNone(self.reassembler.add(messages[0]))

    def test_conflicting_duplicate_rejected(self):
        messages = decode_all(make_packets(b"F" * 1500))
        self.reassembler.add(messages[0])

        altered = dict(messages[0])
        payload = bytearray(altered["payload"])
        payload[-1] ^= 1
        altered["payload"] = bytes(payload)

        with self.assertRaises(ValueError):
            self.reassembler.add(altered)

        # The poisoned assembly is discarded.
        self.assertEqual(self.reassembler.assemblies, {})

    def test_completed_memory_expires(self):
        reassembler = protocol.FragmentReassembler(completed_ttl=10)
        message = decode_all(make_packets(b"expire"))[0]

        with patch("protocol.time.monotonic", return_value=100.0):
            self.assertEqual(reassembler.add(message), b"expire")

        with patch("protocol.time.monotonic", return_value=105.0):
            self.assertIsNone(reassembler.add(message))

        with patch("protocol.time.monotonic", return_value=111.0):
            self.assertEqual(reassembler.add(message), b"expire")

    def test_completed_memory_is_bounded(self):
        reassembler = protocol.FragmentReassembler(max_completed=2)

        m1 = decode_all(make_packets(b"one", task_id=1))[0]
        m2 = decode_all(make_packets(b"two", task_id=2))[0]
        m3 = decode_all(make_packets(b"three", task_id=3))[0]

        reassembler.add(m1)
        reassembler.add(m2)
        reassembler.add(m3)

        self.assertEqual(len(reassembler.completed), 2)

        # Task 3 is still remembered, task 1 was forgotten.
        self.assertIsNone(reassembler.add(m3))
        self.assertEqual(reassembler.add(m1), b"one")


# ============================================================
# 7. Limits, timeouts and malformed fragment streams
# ============================================================

class TestReassemblyLimits(unittest.TestCase):

    def test_incomplete_assembly_expires(self):
        reassembler = protocol.FragmentReassembler(timeout=5)
        data = b"T" * 1200
        messages = decode_all(make_packets(data))

        with patch("protocol.time.monotonic", return_value=100.0):
            self.assertIsNone(reassembler.add(messages[0]))

        # 6 s later the old assembly is dropped; the next fragment
        # starts a fresh, still-incomplete assembly.
        with patch("protocol.time.monotonic", return_value=106.0):
            self.assertIsNone(reassembler.add(messages[1]))

        self.assertEqual(len(reassembler.assemblies), 1)

        with patch("protocol.time.monotonic", return_value=106.5):
            self.assertIsNone(reassembler.add(messages[2]))

    def test_assembly_not_expired_before_timeout(self):
        reassembler = protocol.FragmentReassembler(timeout=5)
        data = b"U" * 1200
        messages = decode_all(make_packets(data))

        with patch("protocol.time.monotonic", return_value=100.0):
            reassembler.add(messages[0])

        with patch("protocol.time.monotonic", return_value=103.0):
            reassembler.add(messages[1])
            self.assertEqual(reassembler.add(messages[2]), data)

    def test_max_assemblies_enforced(self):
        reassembler = protocol.FragmentReassembler(max_assemblies=2)

        first = decode_all(make_packets(b"a" * 1000, task_id=1))
        second = decode_all(make_packets(b"b" * 1000, task_id=2))
        third = decode_all(make_packets(b"c" * 1000, task_id=3))

        reassembler.add(first[0])
        reassembler.add(second[0])

        with self.assertRaises(ValueError):
            reassembler.add(third[0])

        # Completing one frees a slot.
        # reassembler.add(first[1])
        # self.assertIsNone(reassembler.add(third[0]))
        # Completing one frees a slot.
        reassembler.add(first[1])
        self.assertEqual(reassembler.add(first[2]), b"a" * 1000)

        self.assertIsNone(reassembler.add(third[0]))

    def test_max_task_size_enforced(self):
        reassembler = protocol.FragmentReassembler(max_task_size=600)
        messages = decode_all(make_packets(b"S" * 1000))

        self.assertIsNone(reassembler.add(messages[0]))

        with self.assertRaises(ValueError):
            reassembler.add(messages[1])

        self.assertEqual(reassembler.assemblies, {})

    def test_inconsistent_total_fragment_count_rejected(self):
        reassembler = protocol.FragmentReassembler()

        first = protocol.decode_message(
            raw_dispatch(0, 2, b"a" * FULL)
        )
        second = protocol.decode_message(
            raw_dispatch(1, 3, b"b" * FULL)
        )

        reassembler.add(first)

        with self.assertRaises(ValueError):
            reassembler.add(second)

        self.assertEqual(reassembler.assemblies, {})

    def test_missing_fragment_never_completes(self):
        reassembler = protocol.FragmentReassembler()
        messages = decode_all(make_packets(b"M" * 2000))

        results = [
            reassembler.add(m) for i, m in enumerate(messages) if i != 1
        ]

        self.assertTrue(all(r is None for r in results))
        self.assertEqual(len(reassembler.assemblies), 1)

    def test_constructor_validation(self):
        bad_arguments = [
            {"timeout": 0},
            {"timeout": -1},
            {"max_task_size": 0},
            {"max_assemblies": 0},
            {"completed_ttl": 0},
            {"max_completed": 0},
        ]

        for kwargs in bad_arguments:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    protocol.FragmentReassembler(**kwargs)

    def test_constructor_defaults(self):
        reassembler = protocol.FragmentReassembler()

        self.assertEqual(
            reassembler.timeout, protocol.DEFAULT_REASSEMBLY_TIMEOUT
        )
        self.assertEqual(
            reassembler.max_task_size, protocol.DEFAULT_MAX_TASK_SIZE
        )
        self.assertEqual(
            reassembler.max_assemblies, protocol.DEFAULT_MAX_ASSEMBLIES
        )


# ============================================================
# 8. Invalid input to add()
# ============================================================

class TestAddInputValidation(unittest.TestCase):

    def setUp(self):
        self.reassembler = protocol.FragmentReassembler()

    def test_non_dispatch_message_rejected(self):
        messages = [
            protocol.decode_message(
                protocol.encode_message(protocol.HEARTBEAT, worker_id=2)
            ),
            protocol.decode_message(
                protocol.encode_message(protocol.WORKER_JOIN)
            ),
            protocol.decode_message(
                protocol.encode_message(
                    protocol.ACK_RESULT, 1, 2, 1
                )
            ),
            protocol.decode_message(
                protocol.encode_message(
                    protocol.TASK_RESULT, 1, 2, 1,
                    protocol.encode_task_result(protocol.SUCCESS, 1),
                )
            ),
        ]

        for message in messages:
            with self.subTest(message_type=message["message_type"]):
                with self.assertRaises(ValueError):
                    self.reassembler.add(message)

    def test_non_dict_rejected(self):
        for bad in (b"bytes", "text", 5, None, [1, 2]):
            with self.subTest(bad=bad):
                with self.assertRaises(TypeError):
                    self.reassembler.add(bad)

    def test_bad_payload_in_message_rejected(self):
        message = dict(decode_all(make_packets(b"abc"))[0])
        message["payload"] = b"\x00\x00"

        with self.assertRaises(ValueError):
            self.reassembler.add(message)


if __name__ == "__main__":
    unittest.main(verbosity=2)
