#!/usr/bin/env python3
"""HTTP/2 明文(h2c)接收端：单连接多流的流控演示客户端。

核心规则：
- 整个演示复用一条 TCP/h2 连接，所有文件下载都在该连接上以不同流并发；
- 接收端每条流最多暂存 64 KiB「未消费正文」。未消费即未向对端
  acknowledge_received_data，对端受流级窗口约束不会多发；
- 一路流从暂停状态开始：DATA 只进缓冲、不写盘、不回 WINDOW_UPDATE，
  流窗口耗尽后发送端在该流上阻塞，但连接与其它流不受影响；
- 「继续」沿原流消费缓冲并补齐后续 DATA，最终做整文件 SHA-256 校验；
- 「取消」对该流发 RST_STREAM，释放缓冲与文件句柄，连接仍可开新流下载。
"""
from __future__ import annotations

import hashlib
import logging
import os
import socket
import threading
import time
from dataclasses import dataclass, field

from frame_sniffer import InboundFrameSniffer
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import (
    ConnectionTerminated,
    DataReceived,
    ResponseReceived,
    SettingsAcknowledged,
    StreamEnded,
    StreamReset,
    WindowUpdated,
)
from h2.exceptions import StreamClosedError
from h2.settings import SettingCodes

LOG = logging.getLogger("receiver")

# 每路流允许暂存的未消费正文上限
MAX_BUFFERED = 64 * 1024
# 连接级接收窗口：多路共享，须大于单流上限，单流的 64KiB 约束由流窗口保证
CONNECTION_WINDOW = 1024 * 1024
# 演示用的两份文件
DEMO_FILES = ("file-a", "file-b")
# HPACK 测量可选的动态表容量（SETTINGS_HEADER_TABLE_SIZE）
MEASURE_TABLE_SIZES = (0, 4096)
# 一组测量固定发三次 file-a
MEASURE_REQUESTS = 3
MEASURE_FILE = "file-a"
# 发出 SETTINGS 后等待 ACK 的超时
SETTINGS_ACK_TIMEOUT = 3.0
# 测量各阶段
PHASE_IDLE = "idle"                 # 没有进行中的测量
PHASE_WAITING_ACK = "waiting_ack"   # SETTINGS 已发，等 ACK
PHASE_RUNNING = "running"           # ACK 已到，三次请求已发，等头块
PHASE_TIMEOUT = "timeout"           # 3 秒未确认，可重测
PHASE_COMPLETED = "completed"       # 三头块全部计全
PHASE_INCOMPLETE = "incomplete"     # 断线/流提前终止，头块未收齐
# 已结束（不再变化）的阶段
TERMINAL_PHASES = (PHASE_TIMEOUT, PHASE_COMPLETED, PHASE_INCOMPLETE)


@dataclass
class StreamState:
    stream_id: int
    file_name: str
    # 运行态：收到的 DATA 立即消费（写盘 + 回 WINDOW_UPDATE）
    paused: bool = False
    # 未消费正文：暂停期间到达、尚未 acknowledge 的 DATA
    buffered: bytearray = field(default_factory=bytearray)
    consumed: int = 0
    total: int | None = None
    expected_sha256: str | None = None
    status: str = "open"          # open | completed | canceled | failed
    sha256_match: bool | None = None
    output_path: str | None = None
    error: str | None = None
    ended: bool = False           # 对端已发 END_STREAM（暂停态下数据可能仍在缓冲）
    _fh: object = None
    _hasher: object = None

    def snapshot(self, receiver_window: int) -> dict:
        return {
            "stream_id": self.stream_id,
            "file_name": self.file_name,
            "paused": self.paused,
            "status": self.status,
            "consumed": self.consumed,
            "buffered": len(self.buffered),
            "max_buffered": MAX_BUFFERED,
            "total": self.total,
            "expected_sha256": self.expected_sha256,
            "sha256_match": self.sha256_match,
            "output_path": self.output_path,
            "error": self.error,
            "receiver_window_remaining": receiver_window,
        }


@dataclass
class Measurement:
    """一次 HPACK 头块测量：改一次表容量，ACK 后连发三次 file-a。"""
    seq: int
    table_size: int
    phase: str = PHASE_WAITING_ACK
    # 本组三个测量流的 ID，按发起顺序
    stream_ids: list[int] = field(default_factory=list)
    # stream_id -> 实际收到的完整 HPACK 头块字节；未收齐则不出现
    header_block_bytes: dict[int, int] = field(default_factory=dict)
    # 未收齐的原因（断线 / RST_STREAM 等）
    incomplete_reason: str | None = None
    settings_sent_at: float = 0.0
    acked_at: float | None = None
    finished_at: float | None = None
    # 超时后若 ACK 迟到，记录迟到时刻；迟到 ACK 不触发任何请求
    late_ack_at: float | None = None
    timer: threading.Timer | None = None

    def snapshot(self) -> dict:
        per_stream = []
        for sid in self.stream_ids:
            per_stream.append({
                "stream_id": sid,
                "header_block_bytes": self.header_block_bytes.get(sid),
                "complete": sid in self.header_block_bytes,
            })
        total = (
            sum(self.header_block_bytes.values())
            if self.phase == PHASE_COMPLETED else None
        )
        return {
            "seq": self.seq,
            "table_size": self.table_size,
            "phase": self.phase,
            "phase_text": PHASE_TEXT[self.phase],
            "stream_ids": list(self.stream_ids),
            "streams": per_stream,
            "total_header_block_bytes": total,
            "incomplete_reason": self.incomplete_reason,
            "settings_sent_at": self.settings_sent_at,
            "acked_at": self.acked_at,
            "finished_at": self.finished_at,
            "late_ack_at": self.late_ack_at,
            "ack_timeout_seconds": SETTINGS_ACK_TIMEOUT,
        }


PHASE_TEXT = {
    PHASE_IDLE: "空闲",
    PHASE_WAITING_ACK: "已发 SETTINGS，等待 ACK",
    PHASE_RUNNING: "ACK 已确认，三次请求测量中",
    PHASE_TIMEOUT: "SETTINGS 确认超时，可重测",
    PHASE_COMPLETED: "测量完成",
    PHASE_INCOMPLETE: "测量未完成",
}


class H2ClientManager:
    """单条 h2 连接的管理器；线程模型：1 个读帧线程 + Flask 工作线程调用动作。"""

    def __init__(self, host: str, port: int, download_dir: str) -> None:
        self._host = host
        self._port = port
        self._download_dir = download_dir
        os.makedirs(download_dir, exist_ok=True)
        self._lock = threading.RLock()
        self._wakeup = threading.Event()
        self._conn: H2Connection | None = None
        self._sock: socket.socket | None = None
        self._reader: threading.Thread | None = None
        self._streams: dict[int, StreamState] = {}
        self._next_stream_id = 1
        self._connected = False
        self._connect_error: str | None = None
        self._log: list[str] = []
        self._demo_started = False
        # HPACK 测量相关
        self._sniffer = InboundFrameSniffer(self._on_header_block_sniffed)
        self._measurement: Measurement | None = None
        self._measurements: list[Measurement] = []
        self._measure_seq = 0
        # 已发出、等待 ACK 的 SETTINGS 批次（FIFO，元素为测量序号或 None）
        self._pending_settings: list[int | None] = []
        # 测量流 ID -> 测量序号，头块到达时据此归属
        self._measure_streams: dict[int, int] = {}

    # ------------------------------------------------------------------ 日志
    def _note(self, msg: str) -> None:
        line = f"{time.strftime('%H:%M:%S')} {msg}"
        LOG.info(msg)
        with self._lock:
            self._log.append(line)
            del self._log[:-200]

    def logs(self) -> list[str]:
        with self._lock:
            return list(self._log)

    # ------------------------------------------------------------------ 连接
    def _ensure_connection(self) -> None:
        """调用方须持锁。建立 TCP + h2 连接，流窗口 64 KiB、连接窗口 1 MiB。"""
        if self._connected and self._sock is not None:
            return
        self._connect_error = None
        try:
            sock = socket.create_connection((self._host, self._port), timeout=5)
            sock.settimeout(None)
        except OSError as exc:
            self._connect_error = f"连接发送端 {self._host}:{self._port} 失败: {exc}"
            raise
        config = H2Configuration(
            client_side=True,
            header_encoding="utf-8",
            validate_outbound_headers=False,
            normalize_outbound_headers=True,
        )
        conn = H2Connection(config=config)
        conn.initiate_connection()
        # 让后续新建流的初始流窗口恰为 64 KiB（设置只影响之后打开的流），
        # 这样每路流最多暂存 64 KiB 未消费正文，由流级流控硬性保证
        conn.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: MAX_BUFFERED})
        # 连接级窗口抬高到 1 MiB：多路共享，避免与单流 64 KiB 上限互相挤占
        conn.increment_flow_control_window(CONNECTION_WINDOW - 65535, None)
        # 初始 SETTINGS 也会收到一个 ACK，先入队；它不属于任何测量（None）
        self._pending_settings.append(None)
        self._sniffer.reset()
        sock.sendall(conn.data_to_send())

        self._sock = sock
        self._conn = conn
        self._connected = True
        self._next_stream_id = 1
        self._reader = threading.Thread(
            target=self._read_loop, name="h2-reader", daemon=True
        )
        self._reader.start()
        self._note(f"已建立到 {self._host}:{self._port} 的单条 h2 连接，"
                   f"初始流窗口={MAX_BUFFERED}，连接窗口={CONNECTION_WINDOW}")

    def _flush_locked(self) -> None:
        data = self._conn.data_to_send()
        if data:
            self._sock.sendall(data)

    # ------------------------------------------------------------------ 开流
    def _open_stream_locked(self, file_name: str, paused: bool) -> int:
        stream_id = self._next_stream_id
        self._next_stream_id += 2
        state = StreamState(stream_id=stream_id, file_name=file_name, paused=paused)
        if not paused:
            # 运行态：立即打开落盘文件句柄并开始增量哈希
            state.output_path = os.path.join(
                self._download_dir, f"stream-{stream_id}-{file_name}"
            )
            state._fh = open(state.output_path, "wb")
            state._hasher = hashlib.sha256()
        self._streams[stream_id] = state
        self._conn.send_headers(
            stream_id,
            [
                (":method", "GET"),
                (":path", f"/files/{file_name}"),
                (":scheme", "http"),
                (":authority", f"{self._host}:{self._port}"),
            ],
            end_stream=True,
        )
        self._flush_locked()
        self._note(f"流 {stream_id} 请求 {file_name}（"
                   f"{'暂停启动' if paused else '自动消费'}）")
        return stream_id

    def start_demo(self) -> dict:
        """在同一条连接上开两路：file-a 自动消费，file-b 暂停启动。"""
        with self._lock:
            if self._demo_started:
                return self.status()
            self._ensure_connection()
            self._open_stream_locked(DEMO_FILES[0], paused=False)
            self._open_stream_locked(DEMO_FILES[1], paused=True)
            self._demo_started = True
            return self.status()

    def open_stream(self, file_name: str) -> dict:
        """取消后验证连接仍可用：在同一连接上再开一路新流。"""
        with self._lock:
            if file_name not in DEMO_FILES:
                raise ValueError(f"未知文件 {file_name}")
            self._ensure_connection()
            stream_id = self._open_stream_locked(file_name, paused=False)
            state = self._streams[stream_id]
            return state.snapshot(
                self._stream_inbound_window_locked(state)
            )

    # ------------------------------------------------------------ HPACK 测量
    def start_measurement(self, table_size: int) -> dict:
        """发起一组 HPACK 头块测量：每次只测一组，表容量只能 0 或 4096。

        流程：沿现有 h2 连接发 SETTINGS_HEADER_TABLE_SIZE，等本次 SETTINGS
        的 ACK 到达后才连发三次 file-a；等待与测量期间其它流照常收发。
        """
        if table_size not in MEASURE_TABLE_SIZES:
            raise ValueError(
                f"表容量仅支持 {MEASURE_TABLE_SIZES}，收到 {table_size}"
            )
        with self._lock:
            if self._measurement is not None and \
                    self._measurement.phase not in TERMINAL_PHASES:
                raise RuntimeError("已有一组测量正在进行，每次只能测一组")
            self._ensure_connection()
            # 上一组已处于终态（完成/未完成/超时）；其定时器早已结束，
            # 这里仅做兜底取消，随后本组成为新的当前测量
            if self._measurement is not None:
                self._archive_measurement_locked(self._measurement)
            self._measure_seq += 1
            measurement = Measurement(
                seq=self._measure_seq,
                table_size=table_size,
                settings_sent_at=time.time(),
            )
            self._measurement = measurement
            self._measurements.append(measurement)
            del self._measurements[:-10]
            self._conn.update_settings(
                {SettingCodes.HEADER_TABLE_SIZE: table_size}
            )
            self._pending_settings.append(measurement.seq)
            self._flush_locked()
            timer = threading.Timer(
                SETTINGS_ACK_TIMEOUT, self._on_settings_timeout,
                kwargs={"seq": measurement.seq},
            )
            timer.daemon = True
            measurement.timer = timer
            timer.start()
            self._note(
                f"测量 #{measurement.seq} 开始：已发 SETTINGS "
                f"HEADER_TABLE_SIZE={table_size}，等待 ACK（"
                f"{SETTINGS_ACK_TIMEOUT:g} 秒超时）"
            )
            return self.status()

    def _on_settings_timeout(self, seq: int) -> None:
        """SETTINGS 发出 3 秒仍未 ACK：标记超时，允许重测。"""
        with self._lock:
            m = self._measurement
            if m is None or m.seq != seq or m.phase != PHASE_WAITING_ACK:
                return
            m.phase = PHASE_TIMEOUT
            m.finished_at = time.time()
            m.timer = None
            self._note(
                f"测量 #{seq} 超时：SETTINGS 发出 {SETTINGS_ACK_TIMEOUT:g} "
                f"秒仍未收到 ACK，可重测；迟到的 ACK 仍只对应原设置"
            )

    def _archive_measurement_locked(self, m: Measurement) -> None:
        if m.timer is not None:
            m.timer.cancel()
            m.timer = None

    # ------------------------------------------------------------------ 动作
    def resume(self, stream_id: int) -> dict:
        """继续一路暂停的流：先消费已缓冲数据，再沿原流接收剩余部分。"""
        with self._lock:
            state = self._streams.get(stream_id)
            if state is None:
                raise KeyError(stream_id)
            if not state.paused:
                return self.status()
            state.paused = False
            state.output_path = os.path.join(
                self._download_dir, f"stream-{stream_id}-{state.file_name}"
            )
            state._fh = open(state.output_path, "wb")
            state._hasher = hashlib.sha256()
            self._note(f"流 {stream_id} 继续：先消费缓冲 {len(state.buffered)} 字节")
            self._consume_buffer_locked(state)
            # 暂停期间对端可能已经发完 END_STREAM，直接收尾
            if state.ended and state.status == "open":
                self._finalize_locked(state)
            return self.status()

    def cancel(self, stream_id: int) -> dict:
        """取消一路流：RST_STREAM + 释放缓冲和文件句柄，连接保持。"""
        with self._lock:
            state = self._streams.get(stream_id)
            if state is None:
                raise KeyError(stream_id)
            if state.status != "open":
                # 已完成或已取消的流不能再取消
                return self.status()
            try:
                self._conn.reset_stream(stream_id, error_code=ErrorCodes.CANCEL)
                self._flush_locked()
            except StreamClosedError:
                pass
            # 若取消的是测量流，该组头块不可能再收齐，整组标记未完成
            self._on_measurement_stream_ended_badly_locked(
                stream_id,
                f"流 {stream_id} 被手动 RST_STREAM 取消，头块未收齐",
            )
            self._release_stream_locked(state, canceled=True)
            self._note(f"流 {stream_id} 已取消：RST_STREAM 已发送，缓冲/句柄已释放，"
                       f"连接保持可用")
            return self.status()

    def reset_demo(self) -> dict:
        """彻底复位：关连接、释放所有流，下一次 start_demo 会新建连接。"""
        with self._lock:
            self._teardown_locked()
            self._streams.clear()
            self._demo_started = False
            self._note("演示已复位")
            return self.status()
    def _release_stream_locked(self, state: StreamState, canceled: bool) -> None:
        if state._fh is not None:
            state._fh.close()
            state._fh = None
        buffered_len = len(state.buffered)
        state.buffered.clear()
        state._hasher = None
        if canceled:
            state.status = "canceled"
        self._note(f"流 {state.stream_id} 释放 {buffered_len} 字节缓冲"
                   + ("及文件句柄" if canceled else ""))

    def _teardown_locked(self) -> None:
        # 断线会让进行中的测量无法收齐头块：标记未完成，整组总数留空
        self._fail_measurement_on_disconnect_locked(
            self._connect_error or "连接已断开"
        )
        for state in self._streams.values():
            if state._fh is not None:
                state._fh.close()
                state._fh = None
        self._connected = False
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None
        self._conn = None
        self._pending_settings.clear()
        self._measure_streams.clear()
        self._sniffer.reset()
        self._wakeup.set()

    # ------------------------------------------------------------------ 消费
    def _consume_buffer_locked(self, state: StreamState) -> None:
        """把缓冲 DATA 落盘、更新哈希，并按消费量回 WINDOW_UPDATE。

        调 h2 的 acknowledge_received_data 会同时补充连接级与流级接收窗口。
        """
        if not state.buffered:
            return
        payload = bytes(state.buffered)
        state.buffered.clear()
        state._fh.write(payload)
        state._fh.flush()
        state._hasher.update(payload)
        state.consumed += len(payload)
        self._conn.acknowledge_received_data(len(payload), state.stream_id)
        self._flush_locked()
        self._note(f"流 {state.stream_id} 消费 {len(payload)} 字节，"
                   f"累计 {state.consumed}，窗口已归还")

    def _finalize_locked(self, state: StreamState) -> None:
        """流正常结束后的收尾：关句柄、整文件 SHA-256 比对。"""
        if state._fh is not None:
            state._fh.close()
            state._fh = None
        digest = state._hasher.hexdigest() if state._hasher else ""
        state._hasher = None
        state.sha256_match = (
            state.expected_sha256 is not None
            and digest == state.expected_sha256
        )
        state.status = "completed"
        self._note(
            f"流 {state.stream_id} 完成：消费 {state.consumed} 字节，"
            f"SHA-256 {'一致' if state.sha256_match else '不一致'} "
            f"({digest[:16]}…)"
        )

    # ------------------------------------------------------------------ 读循环
    def _read_loop(self) -> None:
        while True:
            with self._lock:
                sock = self._sock
                conn = self._conn
            if sock is None:
                return
            try:
                data = sock.recv(65535)
            except OSError as exc:
                with self._lock:
                    self._connect_error = f"socket 读取失败: {exc}"
                    self._teardown_locked()
                return
            if not data:
                with self._lock:
                    self._connect_error = "对端关闭了连接"
                    self._teardown_locked()
                return
            with self._lock:
                if self._conn is None:
                    return
                # 先做帧级切分：仅用于统计 HPACK 头块字节，不影响 h2 状态机
                try:
                    self._sniffer.feed(data)
                except Exception:
                    LOG.exception("frame sniffer failed")
                try:
                    events = self._conn.receive_data(data)
                except Exception as exc:
                    self._connect_error = f"h2 解析失败: {exc}"
                    self._teardown_locked()
                    return
                for event in events:
                    try:
                        self._handle_event_locked(event)
                    except Exception:
                        LOG.exception("event handling failed: %s", event)
                try:
                    self._flush_locked()
                except OSError as exc:
                    self._connect_error = f"socket 写入失败: {exc}"
                    self._teardown_locked()
                    return

    def _handle_event_locked(self, event) -> None:
        if isinstance(event, SettingsAcknowledged):
            self._on_settings_ack_locked(event)
        elif isinstance(event, ResponseReceived):
            headers = {k: v for k, v in event.headers}
            state = self._streams.get(event.stream_id)
            if state is None:
                return
            state.total = int(headers.get("content-length", "0")) or None
            state.expected_sha256 = headers.get("x-sha256")
            status = headers.get(":status")
            if status != "200":
                state.status = "failed"
                state.error = f"发送端返回 HTTP {status}"
            self._note(f"流 {event.stream_id} 收到响应头 :status={status} "
                       f"大小={state.total}")
        elif isinstance(event, DataReceived):
            state = self._streams.get(event.stream_id)
            if state is None or state.status in ("canceled",):
                return
            if state.paused:
                # 暂停：只暂存，不 ack，对端的流窗口随之收缩
                state.buffered.extend(event.data)
                if len(state.buffered) > MAX_BUFFERED:
                    # h2 流窗口本身会卡住对端，这里是兜底保护
                    state.error = "缓冲超过 64 KiB 上限"
                    LOG.error("stream %s buffer overflow", state.stream_id)
            else:
                state._fh.write(event.data)
                state._fh.flush()
                state._hasher.update(event.data)
                state.consumed += len(event.data)
                self._conn.acknowledge_received_data(
                    event.flow_controlled_length, event.stream_id
                )
        elif isinstance(event, StreamEnded):
            state = self._streams.get(event.stream_id)
            if state is None or state.status == "canceled":
                return
            state.ended = True
            if state.paused:
                # 边暂停边收到了 END_STREAM：数据仍躺在缓冲里，等继续时消费
                self._note(f"流 {event.stream_id} 数据已到齐（暂停态），"
                           f"缓冲 {len(state.buffered)} 字节等待继续")
                return
            self._finalize_locked(state)
        elif isinstance(event, StreamReset):
            state = self._streams.get(event.stream_id)
            if state is not None and state.status != "canceled":
                self._release_stream_locked(state, canceled=True)
                state.error = f"对端重置流 (error_code={event.error_code})"
            # 测量流提前终止：该流头块不可能再收齐
            self._on_measurement_stream_ended_badly_locked(
                event.stream_id,
                f"流 {event.stream_id} 被 RST_STREAM 提前终止 "
                f"(error_code={event.error_code})，头块未收齐",
            )
        elif isinstance(event, WindowUpdated):
            # 窗口变化仅用于唤醒可能的等待者；本客户端的发送动作都在锁内完成
            self._wakeup.set()
            self._wakeup.clear()
        elif isinstance(event, ConnectionTerminated):
            self._connect_error = (
                f"对端终止连接 (error_code={event.error_code})"
            )
            self._teardown_locked()

    def _stream_inbound_window_locked(self, state: StreamState) -> int:
        """本端作为接收方，该流还能接收多少 DATA（真正的流控余量）。

        注意 h2 的 local_flow_control_window() 是「出站」窗口（本端发送用），
        接收余量要读流对象上的 inbound_flow_control_window。
        """
        if self._conn is None or state.status in ("canceled", "completed"):
            return 0
        h2_stream = self._conn.streams.get(state.stream_id)
        if h2_stream is None:
            return 0
        return h2_stream.inbound_flow_control_window

    # ------------------------------------------------------ 测量：ACK / 头块
    def _on_settings_ack_locked(self, event: SettingsAcknowledged) -> None:
        """把 ACK 对应回当初发出的那批测量 SETTINGS。

        h2 在两种情况下会给出 SettingsAcknowledged：
        - 对端确认本端发出的 SETTINGS（changed_settings 非空，含被确认项）；
        - 本端确认对端初始 SETTINGS 后，库里也抛一个空 changed_settings 事件。
        后者与任何测量无关，直接忽略。对测量 ACK 再用其中被确认的
        HEADER_TABLE_SIZE 做一次校验，避免错配。
        """
        changed = event.changed_settings or {}
        if not changed:
            # 对端（发送端）初始 SETTINGS 的 ACK，或无参数确认，与测量无关
            self._consume_pending_none_locked()
            return
        hts_code = int(SettingCodes.HEADER_TABLE_SIZE)
        if hts_code not in {int(k) for k in changed}:
            # 被确认的是本端其它设置（如初始流窗口），不属于测量
            self._consume_pending_none_locked()
            self._note("非测量 SETTINGS 的 ACK 已收到（不含 HEADER_TABLE_SIZE）")
            return
        acked_size = changed[SettingCodes.HEADER_TABLE_SIZE].new_value
        seq = self._pop_pending_measurement_locked()
        m = self._measurement
        if seq is None or m is None or m.seq != seq or m.table_size != acked_size:
            self._note(
                f"收到 HEADER_TABLE_SIZE={acked_size} 的 ACK，但无匹配的进行中"
                f"测量（seq={seq}），忽略"
            )
            return
        if m.phase == PHASE_WAITING_ACK:
            if m.timer is not None:
                m.timer.cancel()
                m.timer = None
            m.acked_at = time.time()
            m.phase = PHASE_RUNNING
            self._note(
                f"测量 #{seq} 的 SETTINGS ACK 已收到"
                f"（HEADER_TABLE_SIZE={acked_size}），"
                f"开始连发 {MEASURE_REQUESTS} 次 {MEASURE_FILE} 请求"
            )
            # ACK 确认后才发出三次请求；测量流自动消费，不干扰暂停中的老流
            for _ in range(MEASURE_REQUESTS):
                sid = self._open_stream_locked(MEASURE_FILE, paused=False)
                m.stream_ids.append(sid)
                self._measure_streams[sid] = m.seq
        elif m.phase == PHASE_TIMEOUT:
            # 迟到的 ACK 仍只对应原设置：记录但不触发任何请求
            m.late_ack_at = time.time()
            self._note(
                f"测量 #{seq} 的 ACK 迟到（已超时），仅记录，不补发 "
                f"{MEASURE_FILE} 请求"
            )

    def _consume_pending_none_locked(self) -> None:
        """消费/跳过等待队列里的非测量 SETTINGS 占位（None）。"""
        if self._pending_settings and self._pending_settings[0] is None:
            self._pending_settings.pop(0)

    def _pop_pending_measurement_locked(self) -> int | None:
        """弹出队首的测量序号；跳过其前面的非测量占位。"""
        while self._pending_settings:
            item = self._pending_settings.pop(0)
            if item is not None:
                return item
        return None

    def _on_header_block_sniffed(self, stream_id: int, size: int) -> None:
        """帧切分器回调：某流的一个完整 HPACK 头块（HEADERS[+CONTINUATION]）收齐。"""
        with self._lock:
            seq = self._measure_streams.get(stream_id)
            if seq is None:
                return  # 非本组测量流的头块一律不计
            m = self._measurement
            if m is None or m.seq != seq or m.phase in TERMINAL_PHASES:
                return
            m.header_block_bytes[stream_id] = size
            self._note(
                f"测量 #{seq} 流 {stream_id} 收齐 HPACK 头块：{size} 字节"
            )
            if len(m.header_block_bytes) == len(m.stream_ids):
                m.phase = PHASE_COMPLETED
                m.finished_at = time.time()
                total = sum(m.header_block_bytes.values())
                self._note(
                    f"测量 #{seq} 完成：表容量 {m.table_size}，"
                    f"{MEASURE_REQUESTS} 路流头块合计 {total} 字节"
                )

    def _on_measurement_stream_ended_badly_locked(self, stream_id: int,
                                                  reason: str) -> None:
        """测量流被 RST / 连接异常：头块未收齐 -> 整组标记未完成、总数留空。"""
        seq = self._measure_streams.get(stream_id)
        if seq is None:
            return
        m = self._measurement
        if m is None or m.seq != seq or m.phase in TERMINAL_PHASES:
            return
        self._sniffer.drop_stream(stream_id)
        m.phase = PHASE_INCOMPLETE
        m.finished_at = time.time()
        m.incomplete_reason = reason
        if m.timer is not None:
            m.timer.cancel()
            m.timer = None
        self._note(f"测量 #{seq} 未完成：{reason}，整组总数留空")

    def _fail_measurement_on_disconnect_locked(self, reason: str) -> None:
        """断线（对端关连接 / GOAWAY / socket 异常）时测量一律未完成。"""
        if self._measurement is None:
            return
        m = self._measurement
        if m.phase in TERMINAL_PHASES:
            return
        m.phase = PHASE_INCOMPLETE
        m.finished_at = time.time()
        m.incomplete_reason = reason
        if m.timer is not None:
            m.timer.cancel()
            m.timer = None
        for sid in m.stream_ids:
            self._sniffer.drop_stream(sid)
        self._note(f"测量 #{m.seq} 未完成：{reason}，整组总数留空")

    # ------------------------------------------------------------------ 状态
    def status(self) -> dict:
        with self._lock:
            streams = []
            for state in self._streams.values():
                window = self._stream_inbound_window_locked(state)
                streams.append(state.snapshot(window))
            return {
                "connected": self._connected,
                "connect_error": self._connect_error,
                "demo_started": self._demo_started,
                "max_buffered_per_stream": MAX_BUFFERED,
                "connection_inbound_window": (
                    self._conn.inbound_flow_control_window
                    if self._conn is not None else None
                ),
                "streams": streams,
                "measurement": (
                    self._measurement.snapshot()
                    if self._measurement is not None else None
                ),
                "measure_table_sizes": list(MEASURE_TABLE_SIZES),
                "measure_requests": MEASURE_REQUESTS,
                "measure_file": MEASURE_FILE,
                "logs": list(self._log),
            }
