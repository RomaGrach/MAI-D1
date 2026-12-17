from lab import NativeCipher, Records, Receiver
from secrets import token_bytes
import subprocess
import sys
from pathlib import Path

def main():
    cipher_key, tag_key = token_bytes(32), token_bytes(32)
    sender = Records(NativeCipher('c'), cipher_key, tag_key)
    receiver = Receiver(Records(NativeCipher('asm'), cipher_key, tag_key))
    original = 'Учебная запись МАИ'.encode('utf-8')
    record = sender.seal(original, 1, padded=False)
    print('Исходные данные:', original.decode())
    print('Запись после шифрования на C:', record.hex())
    altered = bytearray(record)
    altered[-1] ^= 1
    try:
        receiver.accept(bytes(altered))
    except ValueError as error:
        if 'tag' not in str(error):
            raise
        print('Изменённый тег: запись отклонена.')
    else:
        raise RuntimeError('Принята изменённая запись')
    decoded = receiver.accept(record)
    if decoded != original:
        raise RuntimeError('Восстановленные данные отличаются')
    print('После расшифрования на x86-64 ASM:', decoded.decode())
    try:
        receiver.accept(record)
    except ValueError as error:
        if 'sequence' not in str(error):
            raise
        print('Повтор исходной записи: отклонён.')
    else:
        raise RuntimeError('Принята повторная запись')
    sys.stdout.flush()
    subprocess.run([sys.executable, '-B', '-m', 'unittest', '-v', 'test_lab'], cwd=Path(__file__).resolve().parent, check=True)

if __name__ == '__main__':
    main()
