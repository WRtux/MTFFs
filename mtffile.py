"""mtffile — Layer 2 semantic reader for Microsoft Tape Format (MTF) files.

Modeled on the read-only surface of :mod:`zipfile`.  Consumes the
structural parser output from :mod:`mtf_parser` (Layer 1) to:

  * rebuild the file / directory hierarchy from the linear DBLK stream
    (Implied Precedence: SSET -> VOLB -> DIRB -> FILE);
  * provide random access to file data via the ``STAN`` (standard data)
    streams, concatenating any Variable Length Stream segments.

Only the disk model (single self-contained ``.bkf`` file, no spanning)
and standard data streams are considered.  ``extract``-style helpers are
intentionally not implemented yet.

Public API (mirrors :mod:`zipfile`):

    MtFile     — an MTF archive opened for reading (cf. ``ZipFile``)
    MtInfo     — metadata for one directory/file entry (cf. ``ZipInfo``)
    MtExtFile  — a readable, seekable view of one file's data (cf. ``ZipExtFile``)

Name canonicalisation follows :mod:`zipfile`'s convention: ``/`` is the
path separator and directory entries carry a trailing ``/``.  The
volume's device name (e.g. ``H:`` or a UNC path) is prepended as the
root component.
"""

import logging
import os
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import BinaryIO

from mtf_parser.mtf.constants import KnownStream
from mtf_parser.mtf.dblk_types import (
	DatasetDBLK, DirectoryDBLK, FileDBLK, VolumeDBLK,
)
from mtf_parser.parser import mtf_dblk_parser

__all__ = ["MtFile", "MtInfo", "MtExtFile"]

_log = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════════════

# zipfile.ZipInfo.date_time default (1 Jan 1980, 00:00:00).
_EPOCH_DATE_TIME: tuple[int, int, int, int, int, int] = (1980, 1, 1, 0, 0, 0)


def _datetime_to_tuple(value: datetime | None) -> tuple[int, int, int, int, int, int]:
	"""Convert an MTF datetime to the 6-tuple form used by ``ZipInfo.date_time``."""
	if value is None:
		return _EPOCH_DATE_TIME
	return (value.year, value.month, value.day, value.hour, value.minute, value.second)


def _normalize_name(name: str) -> str:
	"""Canonicalise a user-supplied name for lookup (``\\`` -> ``/``).

	No leading-slash stripping is done: a UNC device name is legitimately
	stored with a leading ``//`` (e.g. ``//server/share/...``).
	"""
	return name.replace("\\", "/")


def _normalize_device(device: str | None) -> str:
	"""Normalize a VOLB device name to the canonical ``/``-separated form."""
	if not device:
		return ""
	return device.replace("\\", "/").rstrip("/")


def _dir_components(dir_name: str | None) -> list[str]:
	"""Split a DIRB directory name (``\\0``-separated) into components."""
	if not dir_name:
		return []
	return [component for component in dir_name.split("\0") if component != ""]


def _build_dir_name(device: str, components: Sequence[str]) -> str:
	"""Assemble a canonical directory name (always with a trailing ``/``)."""
	parts = ([device, *components] if device else list(components))
	if not parts:
		return "/"
	return "/".join(parts) + "/"


def _child_name(parent_dir: str | None, file_name: str) -> str:
	"""Assemble a file's canonical name from its parent directory and leaf name."""
	leaf = file_name.rstrip("\0")
	if parent_dir:
		return parent_dir + leaf
	return leaf


# ═══════════════════════════════════════════════════════════════════
# MtInfo
# ═══════════════════════════════════════════════════════════════════

@dataclass(slots=True, kw_only=True)
class MtInfo:
	"""Metadata for a single entry in an MTF archive (cf. ``ZipInfo``).

	Attributes intentionally mirror ``ZipInfo`` where MTF provides the
	data; ``ZipInfo`` fields with no MTF equivalent (CRC, compressed
	size, compression method, ZIP version fields, ...) are omitted.

	``filename`` uses ``/`` separators; directory entries end with ``/``.
	"""

	filename: str

	file_size: int = 0                       # user-visible size (display_size)
	date_time: tuple[int, int, int, int, int, int] = _EPOCH_DATE_TIME
	attributes: int = 0                      # FILE/DIRB attribute bitmask

	creation_datetime: datetime | None = None
	access_datetime: datetime | None = None
	backup_datetime: datetime | None = None

	# Absolute (file_offset, size) of each STAN data segment, in order.
	_stream_segments: list[tuple[int, int]] = field(default_factory=list, repr=False)

	def is_dir(self) -> bool:
		"""True if this entry represents a directory."""
		return self.filename.endswith("/")

	def __repr__(self) -> str:
		kind = "dir" if self.is_dir() else "file"
		return (f"<MtInfo {self.filename !r} {kind} "
		        f"size={self.file_size} date_time={self.date_time !r}>")


# ═══════════════════════════════════════════════════════════════════
# MtExtFile
# ═══════════════════════════════════════════════════════════════════

class MtExtFile:
	"""A readable, seekable view of one file's data (cf. ``ZipExtFile``).

	The file data may be spread over several ``STAN`` stream segments
	(Variable Length Streams); reads transparently concatenate them.

	The underlying archive file object is shared with :class:`MtFile`, so
	every read re-seeks to the correct offset before touching it.  All
	access is guarded by a shared lock, allowing multiple open
	``MtExtFile`` readers to coexist (but not for concurrent reads by
	multiple threads on the same reader).
	"""

	def __init__(
		self,
		fileobj: BinaryIO,
		name: str,
		segments: Sequence[tuple[int, int]],
		lock: threading.RLock,
	):
		self._fileobj = fileobj
		self._segments = list(segments)
		self._file_size = sum(size for _, size in self._segments)
		self._lock = lock

		self.name = name
		self.mode = "r"

		self._pos = 0
		self._closed = False

	@property
	def closed(self) -> bool:
		return self._closed

	def _check_open(self) -> None:
		if self._closed:
			raise ValueError("I/O operation on closed file")

	def _locate(self, pos: int) -> tuple[int, int]:
		"""Map a logical position to ``(segment_index, offset_within_segment)``."""
		index = 0
		offset = pos
		while index < len(self._segments) and offset >= self._segments[index][1]:
			offset -= self._segments[index][1]
			index += 1
		return index, offset

	def _read_from(self, pos: int, n: int) -> bytes:
		"""Read up to ``n`` bytes starting at logical position ``pos``.

		Does not mutate the reader state; short reads on a truncated file.
		"""
		out = bytearray()
		remaining = n
		index, offset_within = self._locate(pos)

		while remaining > 0 and index < len(self._segments):
			seg_offset, seg_size = self._segments[index]
			if offset_within >= seg_size:
				index += 1
				offset_within = 0
				continue

			take = min(seg_size - offset_within, remaining)
			self._fileobj.seek(seg_offset + offset_within)
			data = self._fileobj.read(take)
			if not data:
				break
			out += data
			remaining -= len(data)
			offset_within += len(data)
			if len(data) < take:
				break
			if offset_within >= seg_size:
				index += 1
				offset_within = 0

		return bytes(out)

	def readable(self) -> bool:
		return True

	def seekable(self) -> bool:
		return True

	def writable(self) -> bool:
		return False

	def read(self, n: int = -1) -> bytes:
		"""Read up to ``n`` bytes; ``-1`` (or ``None``) reads to EOF."""
		with self._lock:
			self._check_open()
			if n is None or n < 0:
				n = self._file_size - self._pos
			n = min(n, self._file_size - self._pos)
			if n <= 0:
				return b""
			data = self._read_from(self._pos, n)
			self._pos += len(data)
			return data

	def read1(self, n: int = -1) -> bytes:
		"""Read up to ``n`` bytes without crossing a stream segment boundary."""
		with self._lock:
			self._check_open()
			if n is None or n < 0:
				n = self._file_size - self._pos
			index, offset_within = self._locate(self._pos)
			if index >= len(self._segments):
				return b""
			available = self._segments[index][1] - offset_within
			n = min(n, available)
			if n <= 0:
				return b""
			data = self._read_from(self._pos, n)
			self._pos += len(data)
			return data

	def readinto(self, b: bytearray | memoryview) -> int:
		"""Read bytes into a pre-allocated buffer; returns bytes read."""
		with self._lock:
			data = self.read(len(b))
			n = len(data)
			b[:n] = data
			return n

	def peek(self, n: int = 1) -> bytes:
		"""Return up to ``n`` bytes without advancing the position."""
		with self._lock:
			self._check_open()
			return self._read_from(self._pos, n)

	def seek(self, offset: int, whence: int = 0) -> int:
		with self._lock:
			self._check_open()
			match whence:
				case 0:
					pos = offset
				case 1:
					pos = self._pos + offset
				case 2:
					pos = self._file_size + offset
				case _:
					raise ValueError(f"Invalid whence ({whence}, should be 0, 1 or 2)")
			if pos < 0:
				raise ValueError("Negative seek position")
			self._pos = pos
			return pos

	def tell(self) -> int:
		return self._pos

	def close(self) -> None:
		self._closed = True

	def __enter__(self) -> "MtExtFile":
		return self

	def __exit__(self, exc_type, exc_value, traceback) -> None:
		self.close()

	# NOTE: Required for interfacing
	def flush(self): pass

# ═══════════════════════════════════════════════════════════════════
# MtFile
# ═══════════════════════════════════════════════════════════════════

class MtFile:
	"""An MTF (BKF) archive opened for reading (cf. ``ZipFile``, read mode).

	``file`` may be a path or a binary file-like object.  Only ``'r'``
	mode is supported.  The index is built on construction by running
	:func:`mtf_parser.mtf_dblk_parser` over the file once; the file handle
	stays open until :meth:`close` for later data access.
	"""

	def __init__(self, file, mode: str = "r", *, strict: bool = False, header=None):
		if mode != "r":
			raise ValueError("MtFile requires mode 'r'")

		if isinstance(file, (str, os.PathLike)):
			self.filename: str | None = os.fspath(file)
			self._file: BinaryIO = open(self.filename, "rb")
			self._should_close = True
		else:
			self._file = file
			self.filename = getattr(file, "name", None)
			self._should_close = False

		self._header = open(header, 'rb') if header is not None else None

		self._lock = threading.RLock()
		self.filelist: list[MtInfo] = []
		self.NameToInfo: dict[str, MtInfo] = {}

		self._build_index(strict=strict)

	def _build_index(self, *, strict: bool) -> None:
		device = ""                       # current VOLB device name (normalized)
		dir_by_id: dict[int, str] = {}    # directory_id -> canonical path
		unresolved_dir_ids: set[int] = set()

		try:
			for dblk, stream_accessor in mtf_dblk_parser(self._file, strict=strict, header_in=self._header):
				match dblk:
					case DatasetDBLK():
						# New Data Set: directory IDs restart at 1.
						dir_by_id.clear()
						unresolved_dir_ids.clear()
					case VolumeDBLK():
						device = _normalize_device(dblk.device_name)
					case DirectoryDBLK():
						name = _build_dir_name(device, _dir_components(dblk.directory_name))
						info = MtInfo(
							filename=name,
							date_time=_datetime_to_tuple(dblk.modification_datetime),
							attributes=dblk.directory_attributes,
							creation_datetime=dblk.creation_datetime,
							access_datetime=dblk.access_datetime,
							backup_datetime=dblk.backup_datetime,
						)
						self.filelist.append(info)
						self.NameToInfo[name] = info
						dir_by_id[dblk.directory_id] = name
					case FileDBLK():
						segments = []
						try:
							for access in stream_accessor:
								if access.header.type_id == KnownStream.STREAM_STANDARD:
									segments.append((access.file_offset, access.size))
						except EOFError:
							# Truncated file: keep the segments captured so far.
							_log.warning("Truncated data stream for file %r", dblk.file_name)
						parent = dir_by_id.get(dblk.directory_id)
						if parent is None and dblk.directory_id not in unresolved_dir_ids:
							unresolved_dir_ids.add(dblk.directory_id)
							_log.warning(
								"No resolvable directory for directory id %r "
								"(e.g. file %r); entries get bare names",
								dblk.directory_id, dblk.file_name)
						info = MtInfo(
							filename=_child_name(parent, dblk.file_name),
							file_size=dblk.display_size,
							date_time=_datetime_to_tuple(dblk.modification_datetime),
							attributes=dblk.file_attributes,
							creation_datetime=dblk.creation_datetime,
							access_datetime=dblk.access_datetime,
							backup_datetime=dblk.backup_datetime,
							_stream_segments=segments,
						)
						self.filelist.append(info)
						self.NameToInfo[info.filename] = info
					case _:
						# TAPE / ESET / EOTM / SFMB / ESPB / CFIL / vendor or
						# unknown DBLKs: not part of the file hierarchy.  The
						# stream accessor is left undrained here;
						# mtf_dblk_parser drains it itself.
						pass
		except EOFError:
			# File ends mid-structure; keep the index built so far.
			_log.warning("File ends mid-stream; index is truncated")

	def namelist(self) -> list[str]:
		"""Return the list of entry names (directories end with ``/``)."""
		return [info.filename for info in self.filelist]

	def infolist(self) -> list[MtInfo]:
		"""Return the list of :class:`MtInfo` objects, in traversal order."""
		return self.filelist

	def getinfo(self, name: str) -> MtInfo:
		"""Return the :class:`MtInfo` for ``name`` (``KeyError`` if absent)."""
		key = _normalize_name(name)
		info = self.NameToInfo.get(key)
		if info is None and not key.endswith("/"):
			info = self.NameToInfo.get(key + "/")
		if info is None:
			raise KeyError(f"There is no item named {name !r} in the archive")
		return info

	def open(self, name, mode: str = "r") -> MtExtFile:
		"""Return a readable :class:`MtExtFile` for ``name``."""
		if mode != "r":
			raise ValueError("MtFile.open requires mode 'r'")
		info = self.getinfo(name)
		return MtExtFile(self._file, info.filename, info._stream_segments, self._lock)

	def read(self, name) -> bytes:
		"""Return the full data of the file ``name``."""
		with self.open(name) as f:
			return f.read()

	def close(self) -> None:
		"""Close the archive.  The object must not be used afterwards."""
		if self._should_close:
			self._file.close()
		self._file = None

		if self._header is not None:
			self._header.close()

	def __enter__(self) -> "MtFile":
		return self

	def __exit__(self, exc_type, exc_value, traceback) -> None:
		self.close()
