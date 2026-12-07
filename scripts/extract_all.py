from argparse import ArgumentParser
from io import BufferedReader
from pathlib import *

import mtffile
from . import detect_encrypted
from . import crack

arg_parser = ArgumentParser(allow_abbrev=False,
	description="Extract files from MTF archive and try to decrypt specific media.")
arg_parser.add_argument('archive', nargs=None, type=str,
	help="MTF archive file")
arg_parser.add_argument('-o', '--dest', type=str, default='.',
	help="output directory")
arg_parser.add_argument('--header', type=str,
	help="separate file to provide archive header")
arg_parser.add_argument('--archive-base', type=str, default=None,
	help=None)
arg_parser.add_argument('--data-offset', type=int, default=0x400,
	help=None)
args = arg_parser.parse_args()

archive = mtffile.MtFile(args.archive, header=args.header)
archive_cat = archive.infolist()
print("Extracting files...")

for inf in archive_cat:
	print(f"* {inf.file_size if not inf.is_dir() else 'Dir' :>10}  {inf.filename}")
	if inf.is_dir(): continue

	with archive.open(inf.filename) as archive_file:
		encrypted = bool(detect_encrypted.check_file(archive_file))

		original_path = PureWindowsPath(inf.filename)
		local_path = original_path.relative_to(original_path.anchor if args.archive_base is None else args.archive_base)
		out_path = Path(args.dest) / local_path
		if encrypted:
			out_path = out_path.with_stem(out_path.stem + ".decrypt")

		out_path.parent.mkdir(parents=True, exist_ok=True)
		if not encrypted:
			tmp = archive_file.seek(0)
			with out_path.open('wb') as outs:
				while buf := archive_file.read(1<<20):
					tmp = outs.write(buf)

		else:
			tmp = archive_file.seek(args.data_offset)
			work_buffer = archive_file.read(0x400)
			if len(work_buffer) < 0x200:
				print("W: Data too short")
				continue

			cipher_blocks = list(crack.chunked(work_buffer, 16))
			key_cands = crack.extract_key(cipher_blocks)
			if not key_cands:
				print("W: No key extracted")
				continue
			elif len(key_cands) > 1:
				print(f"I: Multiple key candidates (using {key_cands[0][1]})")

			tmp = archive_file.seek(0x400)
			with out_path.open('wb') as outs:
				reader = BufferedReader(archive_file)
				tmp = crack.restore_data(reader, outs, key_cands[0][0])
			print("I: Decryption succeeded")
