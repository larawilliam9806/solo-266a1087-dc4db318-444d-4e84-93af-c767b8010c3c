#!/usr/bin/env python3
"""入站 HTTP/2 帧切分器：在不影响 h2 状态机的前提下统计 HPACK 头块字节。

h2 库只在事件里给出解码后的头字段，不暴露线上实际传输的 HPACK 头块长度。
本模块对收到的原始字节做最小限度的帧级切分（RFC 7540 §4/§6），精确累计
每个流上 HEADERS + CONTINUATION 承载的「头块片段」字节数：

- 一次响应的头块可能被拆成 HEADERS + 若干 CONTINUATION，也可能和其它帧
  一起落在同一次 recv() 里，切分器带跨 recv 的缓冲，全部能计全；
- 只计 HPACK 头块片段本身（HEADERS 去掉帧头/填充/优先级，CONTINUATION
  去掉帧头），不计 9 字节帧头，也不计 DATA；
- 遇到 END_HEADERS 时回调一次该流「收齐的完整头块」的总字节数。

切分结果仅用于测量，不参与 h2 的任何协议判断。
"""
from __future__ import annotations

from typing import Callable

# RFC 7540 §11.2
FRAME_HEADERS = 0x1
FRAME_CONTINUATION = 0x9

FLAG_END_HEADERS = 0x4
FLAG_PADDED = 0x8
FLAG_PRIORITY = 0x20

FRAME_HEADER_LEN = 9


class InboundFrameSniffer:
    """对入站原始字节做帧切分，回调每个流收齐的 HPACK 头块字节数。"""

    def __init__(self, on_header_block: Callable[[int, int], None]) -> None:
        # on_header_block(stream_id, header_block_bytes)
        self._on_header_block = on_header_block
        self._buf = bytearray()
        # stream_id -> 本次头块已累计的片段字节（收到 END_HEADERS 后清掉）
        self._open_blocks: dict[int, int] = {}

    def feed(self, data: bytes) -> None:
        """喂入一次 recv() 得到的原始字节；可含多个/零个/半个帧。"""
        self._buf.extend(data)
        offset = 0
        total = len(self._buf)
        while total - offset >= FRAME_HEADER_LEN:
            length = int.from_bytes(self._buf[offset:offset + 3], "big")
            ftype = self._buf[offset + 3]
            flags = self._buf[offset + 4]
            stream_id = int.from_bytes(
                self._buf[offset + 5:offset + 9], "big"
            ) & 0x7FFFFFFF
            frame_end = offset + FRAME_HEADER_LEN + length
            if frame_end > total:
                # 帧载荷还没收全，等下一次 feed 再切
                break
            block_len = 0
            if ftype == FRAME_HEADERS:
                block_len = self._headers_block_len(flags, offset, length)
            elif ftype == FRAME_CONTINUATION:
                # CONTINUATION 载荷全部是头块片段
                block_len = length

            if ftype in (FRAME_HEADERS, FRAME_CONTINUATION):
                self._open_blocks[stream_id] = (
                    self._open_blocks.get(stream_id, 0) + block_len
                )
                if flags & FLAG_END_HEADERS:
                    self._emit(stream_id)
            offset = frame_end
        # 丢弃已切完的字节，保留半个帧等下次
        if offset:
            del self._buf[:offset]

    def _headers_block_len(self, flags: int, frame_offset: int,
                           payload_len: int) -> int:
        """HEADERS 帧载荷去掉填充与优先级后的纯头块片段长度。

        载荷布局（RFC 7540 §6.2）：
          [Pad Length(1)]? [E(1)+Stream Dependency(4)+Weight(1)]?
          Header Block Fragment [Padding...]
        """
        start = frame_offset + FRAME_HEADER_LEN  # 载荷起点
        end = start + payload_len
        cursor = start
        pad_len = 0
        if flags & FLAG_PADDED:
            pad_len = self._buf[cursor]
            cursor += 1
        if flags & FLAG_PRIORITY:
            cursor += 5  # E + 流依赖(4) + 权重(1)
        block_end = end - pad_len
        return max(0, block_end - cursor)

    def _emit(self, stream_id: int) -> None:
        size = self._open_blocks.pop(stream_id, 0)
        self._on_header_block(stream_id, size)

    def drop_stream(self, stream_id: int) -> None:
        """流被重置/终止时丢弃其未收齐的头块计数。"""
        self._open_blocks.pop(stream_id, None)

    def reset(self) -> None:
        """连接复位：清空跨 recv 缓冲与所有未闭合头块。"""
        self._buf.clear()
        self._open_blocks.clear()
