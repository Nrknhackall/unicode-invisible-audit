import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unicode_invisible_audit import scan_text, audit

ROOT = Path(__file__).resolve().parents[1]

class UnicodeAuditTests(unittest.TestCase):
    def test_bidi_override_and_isolate_codes(self):
        findings = scan_text('safe\u202ehidden\u2066text\u2069')
        self.assertEqual([f.code for f in findings], ['bidi_control'] * 3)
        self.assertEqual([f.codepoint for f in findings], ['U+202E', 'U+2066', 'U+2069'])

    def test_zero_width_format_characters(self):
        findings = scan_text('a\u200bb\u200dc\u200ed')
        self.assertEqual([f.code for f in findings], ['format_character', 'format_character', 'bidi_control'])

    def test_line_and_column_locations(self):
        findings = scan_text('first\nxx\u202ey')
        self.assertEqual((findings[0].line, findings[0].column), (2, 3))

    def test_no_surrounding_text_is_returned(self):
        findings = scan_text('PASSWORD=TOP-SECRET\u202e')
        output = json.dumps([f.__dict__ for f in findings])
        self.assertNotIn('TOP-SECRET', output)

    def test_bom_is_not_flagged(self):
        self.assertEqual(scan_text('\ufeffsafe'), [])

    def test_utf8_file_and_source_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'sample.py'; data = 'x = "\u200b"\n'.encode('utf-8')
            p.write_bytes(data); r = audit(p)
            self.assertEqual(r.findings[0].codepoint, 'U+200B')
            self.assertEqual(p.read_bytes(), data)

    def test_directory_skips_binary_and_generated_directories(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); (root / 'a.py').write_text('a\u200bb', encoding='utf-8')
            (root / 'image.png').write_bytes(b'\xff\xfe')
            (root / '.git').mkdir(); (root / '.git' / 'hidden.py').write_text('\u202e', encoding='utf-8')
            r = audit(root)
            self.assertEqual(r.files, 1)
            self.assertEqual(len(r.findings), 1)

    def test_explicit_scan_root_inside_skipped_directory_is_scanned(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'node_modules' / 'package'
            root.mkdir(parents=True)
            (root / 'sample.py').write_text('x\u200b', encoding='utf-8')
            report = audit(root)
            self.assertEqual(report.files, 1)
            self.assertEqual(report.findings[0].codepoint, 'U+200B')

    def test_invalid_utf8_is_reported_without_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'bad.txt'; p.write_bytes(b'\xff')
            r = audit(p)
            self.assertEqual(r.findings[0].code, 'invalid_utf8')
            self.assertEqual(r.findings[0].codepoint, '')

    def test_cli_exit_codes_and_privacy(self):
        with tempfile.TemporaryDirectory() as td:
            good = Path(td) / 'good.txt'; bad = Path(td) / 'bad.txt'
            good.write_text('ordinary text', encoding='utf-8')
            bad.write_text('TOP-SECRET\u202e', encoding='utf-8')
            g = subprocess.run([sys.executable, str(ROOT / 'unicode_invisible_audit.py'), str(good)], capture_output=True, text=True, errors='replace')
            b = subprocess.run([sys.executable, str(ROOT / 'unicode_invisible_audit.py'), str(bad)], capture_output=True, text=True, errors='replace')
            self.assertEqual((g.returncode, b.returncode), (0, 1))
            self.assertNotIn('TOP-SECRET', b.stdout)

if __name__ == '__main__':
    unittest.main()
