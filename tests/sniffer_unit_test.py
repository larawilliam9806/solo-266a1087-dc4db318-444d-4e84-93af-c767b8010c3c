#!/usr/bin/env python3
"""InboundFrameSniffer 单元验证：用 hyperframe 构造帧，校验头块字节统计。

覆盖：
- 单个 HEADERS（END_HEADERS）的纯头块片段计数；
- HEADERS + CONTINUATION 跨帧累计；
- 帧跨多次 feed（半个帧 / 按字节喂入）仍计全；
- 多个帧拼在同一次 feed；
- PADDED / PRIORITY 标志下只计头块片段，不计填充和优先级；
- 非测量流可被 drop_stream 丢弃未闭合头块。
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, "/tmp/pylibs")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "receiver"))

from hyperframe.frame import ContinuationFrame, HeadersFrame  # noqa: E402

from frame_sniffer import InboundFrameSniffer  # noqa: E402

PASS, FAIL = 0, 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✔ {name}")
    else:
        FAIL += 1
        print(f"  ✘ {name} {detail}")


def headers_frame(stream_id: int, block: bytes, flag_names: tuple[str, ...],
                  pad_len: int = 0) -> bytes:
    fr = HeadersFrame(stream_id)
    for name in flag_names:
        fr.flags.add(name)
    if "PRIORITY" in flag_names:
        fr.exclusive = False
        fr.depends_on = 0
        fr.stream_weight = 15
    if "PADDED" in flag_names:
        fr.pad_length = pad_len
    fr.data = block
    raw = fr.serialize()
    if "PADDED" in flag_names:
        raw += b"\x00" * pad_len
    return raw


def continuation_frame(stream_id: int, block: bytes, end: bool) -> bytes:
    fr = ContinuationFrame(stream_id)
    fr.data = block
    if end:
        fr.flags.add("END_HEADERS")
    return fr.serialize()


def main() -> int:
    got: list[tuple[int, int]] = []
    sniffer = InboundFrameSniffer(lambda sid, n: got.append((sid, n)))

    print("[1] 单个 HEADERS（END_HEADERS），只计头块片段")
    block = b"\x82" * 37
    raw = headers_frame(1, block, ("END_HEADERS",))
    sniffer.feed(raw)
    check("回调一次且字节数等于头块长度", got == [(1, 37)], str(got))

    print("[2] HEADERS + 2 个 CONTINUATION 跨帧累计")
    got.clear()
    b1, b2, b3 = b"a" * 10, b"b" * 20, b"c" * 7
    raw = (headers_frame(3, b1, ())
           + continuation_frame(3, b2, False)
           + continuation_frame(3, b3, True))
    sniffer.feed(raw)
    check("三段片段合计 37 字节", got == [(3, 37)], str(got))

    print("[3] 帧跨多次 feed：每次只喂 1 个字节")
    got.clear()
    raw = (headers_frame(5, b"x" * 13, ())
           + continuation_frame(5, b"y" * 4, True))
    for byte in raw:
        sniffer.feed(bytes([byte]))
    check("碎片化喂入仍计全 17 字节", got == [(5, 17)], str(got))

    print("[4] 多个完整帧拼在一次 feed，含不同流")
    got.clear()
    raw = (headers_frame(7, b"p" * 5, ("END_HEADERS",))
           + headers_frame(9, b"q" * 9, ("END_HEADERS",)))
    sniffer.feed(raw)
    check("分别回调两个流", got == [(7, 5), (9, 9)], str(got))

    print("[5] PADDED + PRIORITY：填充与 5 字节优先级不计入")
    got.clear()
    block = b"z" * 11
    raw = headers_frame(11, block,
                        ("END_HEADERS", "PADDED", "PRIORITY"),
                        pad_len=8)
    sniffer.feed(raw)
    check("只计 11 字节头块", got == [(11, 11)], str(got))

    print("[6] 未闭合头块可被 drop_stream 丢弃，之后不回调")
    got.clear()
    sniffer.feed(headers_frame(13, b"m" * 6, ()))  # 无 END_HEADERS
    sniffer.drop_stream(13)
    sniffer.feed(continuation_frame(13, b"n" * 6, True))
    check("丢弃后无回调", got == [], str(got))

    print("[7] reset 清空缓冲，随后的新流重新计数正确")
    got.clear()
    sniffer.reset()
    sniffer.feed(headers_frame(15, b"k" * 3, ("END_HEADERS",)))
    check("reset 后仍正常工作", got == [(15, 3)], str(got))

    print(f"\n结果：{PASS} 通过, {FAIL} 失败")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
