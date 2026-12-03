"""
Try restore head within:
0x00 00 00 18 66 74 79 70 6D 70 34 32 00 00 00 00 (MP4)
0xFF D8 FF E0 00 10 4A 46 49 46 00 01 01 01 00 00 (JFIF)
0xD0 CF 11 E0 A1 B1 1A E1 00 00 00 00 00 00 00 00 (Office)
...
By possible keys extracted from regions of: 0x00, 0x01 (JFIF), 0xFF (Office)
(Data affinity to be added next)
"""


def chunked(seq, size, transform=None):
	if transform is None:
		transform = lambda chunk: chunk
	return (transform(seq[off : off + size]) for off in range(0, len(seq), size))

def valueset_map(items):
	valuesets = dict()
	for k, v in items:
		valuesets.setdefault(v, set()).add(k)
	return valuesets


KNOWN_HEADS = {
	'MP4v1_g1': (0x00000014_66747970_6d703431_20131018).to_bytes(16),
	'MP4v2':    (0x00000018_66747970_6D703432_00000000).to_bytes(16),
	'JFIF':     (0xFFD8FFE0_00104A46_49460001_01010000).to_bytes(16),
	'MSOffice': (0xD0CF11E0_A1B11AE1_00000000_00000000).to_bytes(16),
}

cand_heads_parts = tuple(
	valueset_map((fmt, int.from_bytes(head[off:off+4])) for fmt, head in KNOWN_HEADS.items())
	for off in range(0, 16, 4))


import sys
ins = open(sys.argv[1], 'rb')
ins.seek(0x400)

work_buffer = ins.read(0x400)
if len(work_buffer) < 0x200: raise Exception

cipher_blocks = list(chunked(work_buffer, 16))
head_cipher_values = tuple(chunked(cipher_blocks[0], 4, int.from_bytes))
cipher_values_parts = tuple(
	{int.from_bytes(blk[off:off+4]) for blk in cipher_blocks[1:]}
	for off in range(0, 16, 4))

head_cand_states = {fmt: [None] * len(cand_heads_parts) for fmt in KNOWN_HEADS.keys()}

data_cands = {0x00000000, 0x01010101, 0xFFFFFFFF}
for part, cand_heads in enumerate(cand_heads_parts):
	for data_cand in data_cands:
		for head_value, fmts in cand_heads.items():
			key_value = head_cipher_values[part] ^ head_value
			cipher_value = data_cand ^ key_value
			if cipher_value not in cipher_values_parts[part]: continue
			for fmt in fmts:
				head_cand_states[fmt][part] = 1


key = None
for fmt, st in head_cand_states.items():
	if all(st):
		key = (int.from_bytes(cipher_blocks[0]) ^ int.from_bytes(KNOWN_HEADS[fmt])).to_bytes(16)
		print(f"Key: {key.hex()}  ({fmt})")


if len(sys.argv) >= 3:
	if key is not None:
		key = int.from_bytes(key)
		ins.seek(0x400)
		with open(sys.argv[2], 'wb') as outs:
			while buf := ins.read(16):
				outs.write((int.from_bytes(buf) ^ key).to_bytes(16))
		print(f"Decryption: {sys.argv[2]}")
	else:
		print("No key extracted")
