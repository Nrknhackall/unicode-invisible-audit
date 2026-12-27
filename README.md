# Unicode Invisible Audit

Find Unicode format characters and bidirectional controls in UTF-8 text files. The report includes only file, line, column, issue code, Unicode code point, and character name; it never prints surrounding source text. Python 3.11+; standard library only.

## Usage

```powershell
python unicode_invisible_audit.py .\src
python unicode_invisible_audit.py .\README.md
python -m unittest discover -s tests -v
```

A directory scan covers common text/code extensions and skips `.git`, `__pycache__`, `.venv`, `node_modules`, symlinks, and binary extensions inside the selected scan root. Selecting a directory within one of those names explicitly still scans that directory. A direct file path can be any UTF-8 text file. UTF-8 BOM is ignored; invalid UTF-8 is reported by location only. Bidi marks/overrides/isolates receive `bidi_control`; other Unicode `Cf` format characters receive `format_character`. These findings require context-sensitive review and do not by themselves establish malicious intent.

Exit codes: `0` clean, `1` findings, `2` scan error.

## License

MIT. See [LICENSE](LICENSE).
