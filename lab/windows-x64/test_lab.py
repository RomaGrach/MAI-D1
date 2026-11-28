from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parent


class LabTests(unittest.TestCase):
    def test_interoperability(self):
        for name in ('c', 'asm'):
            self.assertTrue((ROOT / 'bin' / f'mai_{name}.dll').is_file(), f'Build {name} DLL')
        from lab import NativeCipher

        c, asm = (NativeCipher(name) for name in ('c', 'asm'))
        key = bytes(range(32))
        for size in (0, 1, 31, 32, 33, 255, 1200):
            original = bytes(index % 256 for index in range(size))
            for sequence in (1, 8, 2**32 + 1):
                encrypted = c.transform(original, key, sequence)
                self.assertEqual(encrypted, asm.transform(original, key, sequence))
                self.assertEqual(asm.transform(encrypted, key, sequence), original)
                self.assertEqual(c.transform(asm.transform(original, key, sequence), key, sequence), original)

    def test_vector_and_sequence_dependency(self):
        from lab import NativeCipher

        expected = bytes.fromhex(
            'de6e85a55aecd1a308becac80ca667351a119f290caad4edd9ba80109bfb1d39a'
            'b1b65d39ed4fa78e6c8d4114659772377'
        )
        for name in ('c', 'asm'):
            cipher = NativeCipher(name)
            self.assertEqual(cipher.transform(bytes(49), bytes(range(32)), 1), expected)
            self.assertNotEqual(cipher.transform(bytes(49), bytes(range(32)), 2), expected)

    def test_authenticated_local_transfer_and_replay(self):
        from lab import NativeCipher, Records, Receiver

        sender = Records(NativeCipher('c'), bytes(range(32)), bytes(range(1, 33)))
        incoming = Receiver(Records(NativeCipher('asm'), bytes(range(32)), bytes(range(1, 33))))
        data = b'example packet' * 8
        frame = sender.seal(data, 1, padded=True)
        modified = bytearray(frame)
        modified[16] ^= 1
        with self.assertRaisesRegex(ValueError, 'tag'):
            incoming.accept(bytes(modified))
        self.assertEqual(incoming.accept(frame), data)
        with self.assertRaisesRegex(ValueError, 'sequence'):
            incoming.accept(frame)
        with self.assertRaises(ValueError):
            sender.seal(b'A' * 1280, 2, padded=True)

    def test_length_experiment_measures_overlap_and_cost(self):
        from lab import NativeCipher, Records, length_experiment

        records = Records(NativeCipher('c'), bytes(range(32)), bytes(range(1, 33)))
        result = length_experiment(records)
        self.assertEqual(len(result), 3, 'include a fixed-length reference model')
        raw, padded, fixed = result
        self.assertEqual(raw.observer_accuracy, 1.0)
        self.assertAlmostEqual(padded.observer_accuracy, 2 / 3)
        self.assertGreater(raw.distinct_lengths, padded.distinct_lengths)
        self.assertGreater(padded.total_bytes, raw.total_bytes)
        self.assertEqual(fixed.distinct_lengths, 1)
        self.assertAlmostEqual(fixed.observer_accuracy, 1 / 3)
        self.assertGreater(fixed.total_bytes, padded.total_bytes)

    def test_transfer_through_local_pipe_chunks_a_file(self):
        import lab

        self.assertTrue(hasattr(lab, 'transfer_local'), 'a local transport is required')
        keys = (bytes(range(32)), bytes(range(1, 33)))
        sender = lab.Records(lab.NativeCipher('c'), *keys)
        receiver = lab.Records(lab.NativeCipher('asm'), *keys)
        original = bytes(range(256)) * 20
        self.assertEqual(lab.transfer_local(original, sender, receiver), (original, 5))
        self.assertEqual(lab.transfer_local(b'', sender, receiver), (b'', 1))


if __name__ == '__main__':
    unittest.main()
