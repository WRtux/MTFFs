import os
import sys
from pathlib import Path

FEATURES = {
	'magic': b"AYEGTZBP",
	'note-zh': "这是个加密文件".encode(),
}

detected_files = list()

for path, dirs, files in os.walk(sys.argv[1] if len(sys.argv) >= 2 else '.'):
	for filename in files:
		filepath = Path(path, filename)
		tags = set()
		with filepath.open('rb') as f:
			head = f.read(0x400)
			for tag, bs in FEATURES.items():
				if bs in head: tags.add(tag)
		if tags:
			detected_files.append(filepath)
			print(f"[{','.join(tags)}] {str(filepath)}")
