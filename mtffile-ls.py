"""Temporary helper: list file names and sizes in a BKF file via mtffile.

Usage:  python mtffile_ls.py <file.bkf>
Output: <size>\t<name>  per line, files only (directories are skipped).
"""

import sys

from mtffile import MtFile
from mtf_parser import MTFParseError


def main(argv: list[str]) -> int:
	if not 2 <= len(argv) <= 3:
		print(f"Usage: python {argv[0]} [header] <file.bkf>", file=sys.stderr)
		return 2

	try:
		with MtFile(argv[-1], header=(argv[1] if len(argv) == 3 else None)) as mf:
			for info in mf.infolist():
				if info.is_dir():
					continue
				print(f"{info.file_size}\t{info.filename}")
	except FileNotFoundError:
		print(f"Error: file not found — {argv[1]}", file=sys.stderr)
		return 1
	except MTFParseError as e:
		print(f"Parse error: {e}", file=sys.stderr)
		return 3

	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
