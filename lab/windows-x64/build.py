from pathlib import Path
import argparse
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent


def llvm_directory(explicit):
    if explicit:
        return explicit.resolve()
    if clang := shutil.which('clang.exe'):
        return Path(clang).parent
    unity = Path('C:/Program Files/Unity/Hub/Editor')
    relative = 'Editor/Data/PlaybackEngines/WebGLSupport/BuildTools/Emscripten/llvm/clang.exe'
    for editor in sorted(unity.glob('*'), reverse=True):
        if (editor / relative).is_file():
            return (editor / relative).parent
    raise SystemExit('LLVM not found. Run build.py --llvm PATH_TO_LLVM_BIN.')


def build(llvm):
    clang = llvm / 'clang.exe'
    if (llvm / 'lld-link.exe').is_file():
        link = [llvm / 'lld-link.exe']
    else:
        link = [llvm / 'lld.exe', '-flavor', 'link']
    output = ROOT / 'bin'
    output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT, prefix='build-') as temporary:
        objects = Path(temporary)
        compile_args = [clang, '--target=x86_64-pc-windows-msvc', '-O3', '-ffreestanding',
                        '-fno-stack-protector', '-Wall', '-Wextra', '-Werror', '-c']
        common = objects / 'transform.obj'
        subprocess.run([*compile_args, ROOT / 'dll/transform.c', '-o', common], check=True)
        for name, source in (('c', 'rounds.c'), ('asm', 'rounds_x64.S')):
            core = objects / f'{name}.obj'
            dll = objects / f'mai_{name}.dll'
            subprocess.run([*compile_args, ROOT / 'dll' / source, '-o', core], check=True)
            subprocess.run([*link, '/nologo', '/dll', '/noentry', '/nodefaultlib', '/machine:x64',
                            '/noimplib', '/export:mai_transform', '/Brepro', f'/out:{dll}',
                            common, core], check=True)
        for dll in sorted(objects.glob('*.dll')):
            dll.replace(output / dll.name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Build Windows x64 MAI-D1 demonstration DLLs.')
    parser.add_argument('--llvm', type=Path, help='Directory with clang.exe and lld-link.exe or lld.exe')
    build(llvm_directory(parser.parse_args().llvm))
