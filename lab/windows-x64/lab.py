from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import ctypes
from dataclasses import asdict, dataclass
import hmac
import json
from os import fdopen, pipe
from pathlib import Path
from secrets import token_bytes
from statistics import median
from struct import Struct
from time import perf_counter_ns


ROOT = Path(__file__).resolve().parent
SEQUENCE = Struct('!Q')
LENGTH = Struct('!H')
TAG_BYTES = 16
PADDING_SIZES = (256, 768, 1280)
MAX_BODY = PADDING_SIZES[-1]
MAX_PAYLOAD = MAX_BODY - LENGTH.size
MAX_SEQUENCE = (1 << 64) - 1
MAC_CONTEXT = b'MAI-D1/lab/record/v1\x00'


class NativeCipher:
    def __init__(self, name: str):
        if name not in ('c', 'asm'):
            raise ValueError('unknown DLL')
        path = ROOT / 'bin' / f'mai_{name}.dll'
        self.library = ctypes.CDLL(str(path))
        self.function = self.library.mai_transform
        self.function.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_uint64)
        self.function.restype = None
        self.name = name

    def transform_in_place(self, buffer: bytearray, key: bytes, sequence: int) -> None:
        if len(key) != 32 or not 1 <= sequence <= MAX_SEQUENCE:
            raise ValueError('invalid key length or sequence')
        if buffer:
            native = (ctypes.c_ubyte * len(buffer)).from_buffer(buffer)
            self.function(native, len(buffer), key, sequence)

    def transform(self, data: bytes, key: bytes, sequence: int) -> bytes:
        buffer = bytearray(data)
        self.transform_in_place(buffer, key, sequence)
        return bytes(buffer)


class Records:
    def __init__(self, cipher: NativeCipher, cipher_key: bytes, tag_key: bytes):
        if len(cipher_key) != 32 or len(tag_key) != 32 or cipher_key == tag_key:
            raise ValueError('expected distinct 32-byte keys')
        self.cipher = cipher
        self.cipher_key = cipher_key
        self.tag_key = tag_key

    def _tag(self, record: bytes) -> bytes:
        return hmac.digest(self.tag_key, MAC_CONTEXT + record, 'sha256')[:TAG_BYTES]

    def seal(self, data: bytes, sequence: int, *, padded: bool) -> bytes:
        if len(data) > MAX_PAYLOAD or not 1 <= sequence <= MAX_SEQUENCE:
            raise ValueError('invalid payload length or sequence')
        body = LENGTH.pack(len(data)) + data
        if padded:
            size = next(size for size in PADDING_SIZES if size >= len(body))
            body += bytes(size - len(body))
        record = SEQUENCE.pack(sequence) + self.cipher.transform(body, self.cipher_key, sequence)
        return record + self._tag(record)

    def open(self, frame: bytes) -> tuple[int, bytes]:
        outer_bytes = SEQUENCE.size + TAG_BYTES
        if not LENGTH.size <= len(frame) - outer_bytes <= MAX_BODY:
            raise ValueError('invalid record length')
        record, tag = frame[:-TAG_BYTES], frame[-TAG_BYTES:]
        if not hmac.compare_digest(self._tag(record), tag):
            raise ValueError('invalid authentication tag')
        sequence = SEQUENCE.unpack_from(record)[0]
        body = self.cipher.transform(record[SEQUENCE.size:], self.cipher_key, sequence)
        size = LENGTH.unpack_from(body)[0]
        end = LENGTH.size + size
        if end > len(body) or (end < len(body) and (len(body) not in PADDING_SIZES or any(body[end:]))):
            raise ValueError('invalid encrypted body')
        return sequence, body[LENGTH.size:end]


class Receiver:
    def __init__(self, records: Records):
        self.records = records
        self.next_sequence = 1

    def accept(self, frame: bytes) -> bytes:
        sequence, data = self.records.open(frame)
        if sequence != self.next_sequence:
            raise ValueError('unexpected sequence: duplicate or out of order')
        self.next_sequence += 1
        return data


def transfer_local(data: bytes, sender: Records, peer: Records) -> tuple[bytes, int]:
    """Deliver framed records between two endpoints of an anonymous OS pipe."""
    receiver = Receiver(peer)
    result = bytearray()
    positions = range(0, len(data) or 1, MAX_PAYLOAD)
    read_fd, write_fd = pipe()
    with fdopen(read_fd, 'rb') as reader, fdopen(write_fd, 'wb') as writer:
        for sequence, offset in enumerate(positions, start=1):
            frame = sender.seal(data[offset:offset + MAX_PAYLOAD], sequence, padded=True)
            writer.write(LENGTH.pack(len(frame)) + frame)
            writer.flush()
            wire_length = LENGTH.unpack(reader.read(LENGTH.size))[0]
            result.extend(receiver.accept(reader.read(wire_length)))
    return bytes(result), len(positions)


@dataclass(frozen=True)
class LengthResult:
    records: int
    distinct_lengths: int
    total_bytes: int
    observer_accuracy: float


def length_experiment(records: Records) -> tuple[LengthResult, LengthResult, LengthResult]:
    profiles = {
        'short': (80, 88, 96, 104),
        'medium': (148, 156, 164, 172),
        'large': (510, 532, 554, 576),
    }
    fixtures = [(label, length) for label, lengths in profiles.items() for length in lengths] * 24
    results = []
    sequence = 1
    for padded in (False, True):
        counts_by_length = defaultdict(Counter)
        total = 0
        for label, length in fixtures:
            visible_length = len(records.seal(bytes(length), sequence, padded=padded))
            sequence += 1
            counts_by_length[visible_length][label] += 1
            total += visible_length
        correctly_guessed = sum(max(counts.values()) for counts in counts_by_length.values())
        results.append(LengthResult(len(fixtures), len(counts_by_length), total,
                                    correctly_guessed / len(fixtures)))
    longest_raw = SEQUENCE.size + LENGTH.size + TAG_BYTES + max(size for _, size in fixtures)
    class_counts = Counter(label for label, _ in fixtures)
    fixed = LengthResult(len(fixtures), 1, longest_raw * len(fixtures),
                         max(class_counts.values()) / len(fixtures))
    return results[0], results[1], fixed


def throughput(ciphers: tuple[NativeCipher, ...], key: bytes, size: int) -> dict[str, float]:
    calls = 256 * 1024 // size
    samples = {cipher.name: [] for cipher in ciphers}
    sequence = 1
    for run in range(9):
        order = ciphers if run % 2 == 0 else ciphers[::-1]
        for cipher in order:
            buffer = bytearray(size)
            start = perf_counter_ns()
            for number in range(sequence, sequence + calls):
                cipher.transform_in_place(buffer, key, number)
            elapsed = perf_counter_ns() - start
            samples[cipher.name].append(elapsed)
            sequence += calls
    return {name: calls * size / (1024 * 1024) / (median(timings) / 1e9)
            for name, timings in samples.items()}


def demonstration(sender_name: str = 'c') -> dict:
    c, assembly = (NativeCipher(name) for name in ('c', 'asm'))
    source, target = (c, assembly) if sender_name == 'c' else (assembly, c)
    cipher_key, tag_key = token_bytes(32), token_bytes(32)
    sender = Records(source, cipher_key, tag_key)
    peer = Records(target, cipher_key, tag_key)
    receiver = Receiver(peer)
    data = b'MAI-D1: test payload' * 28
    frame = sender.seal(data, 1, padded=True)
    identical = frame == peer.seal(data, 1, padded=True)
    check_recovered = receiver.accept(frame) == data
    altered = bytearray(frame)
    altered[SEQUENCE.size + 1] ^= 1
    rejected = []
    for example in (bytes(altered), frame):
        try:
            receiver.accept(example)
        except ValueError as error:
            rejected.append(str(error))
    file_data = data * 10
    transfer_keys = (token_bytes(32), token_bytes(32))
    recovered, count = transfer_local(file_data, Records(source, *transfer_keys),
                                      Records(target, *transfer_keys))
    if not identical or not check_recovered or recovered != file_data or len(rejected) != 2:
        raise RuntimeError('demonstration checks failed')

    raw, padded, fixed = length_experiment(Records(c, token_bytes(32), token_bytes(32)))
    return {
        'delivery': {'payload_bytes': len(file_data), 'records': count,
                     'sender': source.name, 'receiver': target.name,
                     'identical_c_asm': identical, 'recovered': recovered == file_data,
                     'rejected': rejected},
        'lengths': {'raw': asdict(raw), 'padded': asdict(padded), 'fixed_model': asdict(fixed),
                    'added_percent': (padded.total_bytes / raw.total_bytes - 1) * 100,
                    'fixed_model_added_percent': (fixed.total_bytes / raw.total_bytes - 1) * 100},
        'mib_per_second': {str(size): throughput((c, assembly), token_bytes(32), size)
                           for size in (1024, 256 * 1024)},
    }


def print_results(report: dict) -> None:
    delivery = report['delivery']
    names = {'c': 'C', 'asm': 'x86-64'}
    print('MAI-D1 — лабораторный стенд шифрования и анализа длин\n')
    print(f'Через локальный канал Windows передано {delivery["payload_bytes"]} байт '
          f'в {delivery["records"]} записях. Полученные данные совпали.')
    print(f'Отправитель: DLL на {names[delivery["sender"]]}. '
          f'Получатель: DLL на {names[delivery["receiver"]]}.')
    print('Версии C и x86-64 совпали. Подмена и повтор отклонены.\n')
    lengths = report['lengths']
    for name, title in (('raw', 'Без заполнения'), ('padded', 'С заполнением'),
                        ('fixed_model', 'Одна длина (расчётная модель)')):
        mode = lengths[name]
        print(f'{title}: {mode["distinct_lengths"]} внешних длин, '
              f'{mode["total_bytes"]:,} байт записей, '
              f'{mode["observer_accuracy"]:.1%} угадываний по длине.')
    print(f'Добавочный объём: {lengths["added_percent"]:.1f}% в опыте с заполнением, '
          f'{lengths["fixed_model_added_percent"]:.1f}% в модели одной длины.\n')
    print('Медианная скорость обработки (МиБ/с)')
    print('  Буфер, байт           C      x86-64')
    for size, rates in report['mib_per_second'].items():
        print(f'{size:>13}  {rates["c"]:>10.1f}  {rates["asm"]:>10.1f}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Локальный учебный стенд MAI-D1.')
    parser.add_argument('--sender', choices=('c', 'asm'), default='c',
                        help='DLL отправителя; получатель использует вторую')
    parser.add_argument('--json', action='store_true', help='Результаты в формате JSON')
    args = parser.parse_args()
    result = demonstration(args.sender)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print_results(result)
