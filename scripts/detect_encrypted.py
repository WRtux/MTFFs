from os import PathLike

FEATURES = {
	b"AYEGTZBP": 'magic',
	"这是个加密文件".encode('utf-8'): 'note-zh',
	"这是个加密文件".encode('gbk'): 'note-zh-gb',
}

def check_file(path: PathLike):
	tags = set()
	with open(path, 'rb') as f:
		head = f.read(0x400)
		for match, tag in FEATURES.items():
			if match in head: tags.add(tag)
	return tags

if __name__ == '__main__':
	import os
	import sys
	from pathlib import Path

	detected_files = list()
	for path, dirs, files in os.walk(sys.argv[1] if len(sys.argv) >= 2 else '.'):
		for filename in files:
			filepath = Path(path, filename)
			tags = check_file(filepath)
			if tags:
				detected_files.append(str(filepath))
				print(f"[{','.join(tags)}] {str(filepath)}")
	print(f"Total: {len(detected_files)}")
