"""Find Unicode format and bidi controls without printing surrounding text."""
from __future__ import annotations
import argparse
import json
import sys
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path

BIDI_CONTROLS = {0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)}
TEXT_EXTENSIONS = {'.py','.js','.jsx','.ts','.tsx','.html','.htm','.css','.md','.txt','.json','.yaml','.yml','.toml','.ini','.env','.ps1','.bat','.cmd','.sh','.java','.c','.h','.cpp','.cs','.go','.rs','.xml','.properties','.cfg','.conf','.log','.csv','.sql'}
SKIP_DIRS = {'.git', '__pycache__', '.venv', 'node_modules'}

@dataclass
class Finding:
    file: str
    line: int
    column: int
    code: str
    codepoint: str
    name: str

@dataclass
class Report:
    files: int
    findings: list[Finding]

def scan_text(text: str, name: str = '<input>') -> list[Finding]:
    result = []
    for line_no, line in enumerate(text.splitlines(), 1):
        for col, char in enumerate(line, 1):
            cp = ord(char)
            if line_no == 1 and col == 1 and char == "\ufeff":
                continue  # A leading UTF-8 BOM is an encoding marker, not inline content.
            category = unicodedata.category(char)
            if cp in BIDI_CONTROLS:
                result.append(Finding(name, line_no, col, 'bidi_control', f'U+{cp:04X}', unicodedata.name(char, 'UNKNOWN')))
            elif category == 'Cf':
                result.append(Finding(name, line_no, col, 'format_character', f'U+{cp:04X}', unicodedata.name(char, 'UNKNOWN')))
    return result

def _candidate_files(path: Path) -> tuple[list[Path], Path]:
    path = path.resolve()
    if path.is_file():
        return [path], path.parent
    if not path.is_dir():
        raise FileNotFoundError(path)
    files = []
    for item in path.rglob('*'):
        relative = item.relative_to(path)
        if any(part in SKIP_DIRS for part in relative.parts):
            continue
        if item.is_symlink():
            continue
        if item.is_file() and item.suffix.lower() in TEXT_EXTENSIONS:
            files.append(item)
    return sorted(files), path

def audit(path: Path) -> Report:
    files, base = _candidate_files(path)
    findings: list[Finding] = []
    for file in files:
        display = file.name if base == file.parent else file.relative_to(base).as_posix()
        try:
            text = file.read_text(encoding='utf-8-sig', errors='strict')
        except UnicodeDecodeError:
            findings.append(Finding(display, 1, 1, 'invalid_utf8', '', ''))
            continue
        findings.extend(scan_text(text, display))
    return Report(len(files), findings)

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Locate invisible Unicode format and bidi control characters in UTF-8 text.')
    parser.add_argument('path', type=Path, help='text file or directory tree')
    args = parser.parse_args(argv)
    try:
        report = audit(args.path)
    except OSError as exc:
        print(f'error: cannot scan path ({exc.__class__.__name__})', file=sys.stderr)
        return 2
    print(json.dumps(asdict(report), ensure_ascii=False, indent=2))
    return 1 if report.findings else 0

if __name__ == '__main__':
    raise SystemExit(main())
