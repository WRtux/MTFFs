"""
Try restore head within:
0x00 00 00 18 66 74 79 70 6D 70 34 32 00 00 00 00 (MP4)
0xFF D8 FF E0 00 10 4A 46 49 46 00 01 01 01 00 00 (JFIF)
0xD0 CF 11 E0 A1 B1 1A E1 00 00 00 00 00 00 00 00 (Office)
...
By possible keys extracted from regions of: 0x00, 0x01 (JFIF), 0xFF (Office)
(Data affinity to be added next)
"""


from typing import *

def seq_int(seq: bytes, maxlen: int | None =None) -> int:
	if maxlen and len(seq) > maxlen: raise ValueError
	return int.from_bytes(seq, 'little')

def seq_bytes(num: int, size: int) -> bytes:
	return num.to_bytes(size, 'little')

@overload
def chunked[T: Sequence](seq: T, size, transform: None =None) -> Iterator[T]: ...
@overload
def chunked[E, T: Sequence](seq: T, size, transform: Callable[[T], E]) -> Iterator[E]: ...
def chunked(seq: Sequence, size, transform: Callable | None =None) -> Iterator:
	if transform is None:
		transform = lambda chunk: chunk
	return (transform(seq[off : off + size]) for off in range(0, len(seq), size))

def valueset_map[K, V](items: Iterable[tuple[K, V]]) -> dict[V, set[K]]:
	valuesets = dict()
	for k, v in items:
		valuesets.setdefault(v, set()).add(k)
	return valuesets


KNOWN_HEADS = {
	0x00000014_66747970_6d703431_20131018.to_bytes(16): 'MP4v1_g1',
	0x00000018_66747970_6D703432_00000000.to_bytes(16): 'MP4v2',
	0xFFD8FFE0_00104A46_49460001_01010000.to_bytes(16): 'JFIF',
	0xD0CF11E0_A1B11AE1_00000000_00000000.to_bytes(16): 'MSOffice',
#	0x52444620_04000000_642A9956_00000000.to_bytes(16): '_IMR_RDF',
#	0x52444620_04000000_B53C9956_00000000.to_bytes(16): '_IMR_RDF',
	**{ # XXX: Temp make-up on current design
		(0x52444620_04000000_00009956_00000000 | i*0x10000_00000000).to_bytes(16): '_IMR_RDF'
		for i in range(0x0000, 0xFFFF+1)},
	0x53554D4D_4152590D_0A0D0A20_20207379.to_bytes(16): '"summary',
}

PATTERN_DATA = {
	0x00000000.to_bytes(4), 0x01010101.to_bytes(4), 0xFFFFFFFF.to_bytes(4),
	0x20202020.to_bytes(4),
}

def extract_key(cipher_blocks: Sequence[bytes],
		known_heads: Mapping[bytes, str] =KNOWN_HEADS,
		data_cands: Set[bytes] =PATTERN_DATA):
	block_size = len(cipher_blocks[0])
	assert all(len(head) == block_size for head in known_heads)
	assert all(len(data) == 4 for data in data_cands)
	# TODO: Replace partition

	known_heads_values = {
			tuple(chunked(head, 4, seq_int)): fmt
		for head, fmt in known_heads.items()} # TODO: Remove
	cand_heads_parts = tuple(
			valueset_map(zip(known_heads, part_values))
		for part_values in zip(*known_heads_values.keys()))
	cand_values = {seq_int(data, 4) for data in data_cands}

	head_cipher_values = tuple(chunked(cipher_blocks[0], 4, seq_int))
	data_cipher_values_parts = tuple(set() for part in range(len(head_cipher_values)))
	for blk in cipher_blocks[1:]:
		for part, cipher_value in enumerate(chunked(blk, 4, seq_int)):
			data_cipher_values_parts[part].add(cipher_value)

	head_cand_states = {
			head: [0] * len(cand_heads_parts)
		for head in known_heads}

	for part, cand_heads in enumerate(cand_heads_parts):
		for head_value, heads in cand_heads.items():
			key_value = head_cipher_values[part] ^ head_value
			for cand_value in cand_values:
				cipher_value = cand_value ^ key_value
				if cipher_value in data_cipher_values_parts[part]:
					for head in heads:
						head_cand_states[head][part] += 1

	calc_head_key = lambda head: \
		seq_bytes(seq_int(cipher_blocks[0], block_size) ^ seq_int(head, block_size), block_size)
	key_cands = [(calc_head_key(head), known_heads[head])
		for head, st in head_cand_states.items() if all(st)]
	return key_cands

def restore_data(ins: BinaryIO, outs: BinaryIO, key: bytes):
	key_value = seq_int(key)
	byte_num = 0
	while buf := ins.read(len(key)):
		byte_num += outs.write(seq_bytes(seq_int(buf, len(key)) ^ key_value, len(key))[:len(buf)])
	return byte_num


if __name__ == '__main__':
	import sys

	ins = open(sys.argv[1], 'rb')
	data_offset = 0x400 if len(sys.argv) < 3 else int(sys.argv[2], base=0)

	ins.seek(data_offset)
	work_buffer = ins.read(0x400)
	if len(work_buffer) < 0x200:
		print("Data too short")
		sys.exit(1)

	cipher_blocks = list(chunked(work_buffer, 16))
	key_cands = extract_key(cipher_blocks)

	for key, fmt in key_cands:
		print(f"Key: {key.hex()}  ({fmt})")

	if len(sys.argv) >= 4:
		out_path = sys.argv[3]
		if key_cands:
			ins.seek(data_offset)
			with open(out_path, 'wb') as outs:
				restore_data(ins, outs, key_cands[0][0])
			print(f"Decryption: {out_path}")
		else:
			print("No key extracted")

	ins.close()
