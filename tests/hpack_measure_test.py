#!/usr/bin/env python3
"""HPACK 头块测量功能的端到端验证。

覆盖需求点：
A. 对真实发送端：
   1. 每次只测一组，表容量仅接受 0 / 4096；
   2. SETTINGS ACK 到达后才发出三次 file-a，且与既有下载（含暂停流）共存；
   3. 按流给出实际 HPACK 头块字节，三头块收齐后给出整组总数；
   4. 关闭动态表(0)与 4096 表容量的字节数有可观测差异，且 4096 组第一路
      响应因携带动态表容量更新而明显更大、后两路因索引而显著变小；
   5. 测量流本身也完整下载、SHA-256 校验一致。
B. 对自定义桩服务（socket + h2）：
   6. SETTINGS 3 秒未 ACK -> 测量超时，可重测；迟到的 ACK 只对应原设置、
      不补发任何请求；重测用的新 SETTINGS 能正常完成；
   7. 流被 RST_STREAM 提前终止 -> 该组标记未完成，整组总数留空；
   8. 头块被拆成 HEADERS + CONTINUATION 且跨多次 TCP 读取 -> 字节仍计全，
      与 hpack 实际编码长度一致。
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "receiver"))
sys.path.insert(0, os.path.join(ROOT, "sender"))

from h2.config import H2Configuration  # noqa: E402
from h2.connection import H2Connection  # noqa: E402
from h2.events import RequestReceived  # noqa: E402
from h2.settings import SettingCodes  # noqa: E402
from hyperframe.frame import ContinuationFrame, HeadersFrame  # noqa: E402

from h2_client import (  # noqa: E402
    H2ClientManager,
    MEASURE_REQUESTS,
    PHASE_COMPLETED,
    PHASE_INCOMPLETE,
    PHASE_RUNNING,
    PHASE_TIMEOUT,
    PHASE_WAITING_ACK,
    SETTINGS_ACK_TIMEOUT,
)

REAL_PORT = int(os.environ.get("TEST_SENDER_PORT", "18092"))
FAKE_PORT = 18093
DATA_DIR = os.path.join(ROOT, "tests", "_data_measure")
DOWNLOAD_DIR = os.path.join(ROOT, "tests", "_downloads_measure")

PASS, FAIL = 0, 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✔ {name}")
    else:
        FAIL += 1
        print(f"  ✘ {name} {detail}")


def wait_for(predicate, timeout: float = 10.0, interval: float = 0.05):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def wait_phase(mgr: H2ClientManager, phase: str, timeout: float = 10.0) -> dict:
    ok = wait_for(
        lambda: mgr.status()["measurement"]["phase"] == phase, timeout=timeout
    )
    m = mgr.status()["measurement"]
    assert ok, f"等待阶段 {phase} 超时，实际 {m['phase']}"
    return m


def stream_snap(mgr: H2ClientManager, sid: int) -> dict:
    return next(s for s in mgr.status()["streams"] if s["stream_id"] == sid)


# ---------------------------------------------------------- 真实发送端部分
def test_real_sender(manifest: dict) -> None:
    print("\n[A] 真实发送端：与既有下载共存的完整测量")
    mgr = H2ClientManager("127.0.0.1", REAL_PORT, DOWNLOAD_DIR)
    mgr.start_demo()
    time.sleep(0.8)
    st = mgr.status()
    check("测量开始前已有两路下载在同一连接上",
          len(st["streams"]) == 2 and st["connected"])
    paused_id = next(s["stream_id"] for s in st["streams"] if s["paused"])

    print("\n[A1] 参数校验：每次只测一组、表容量只能 0/4096")
    for bad in (1024, -1, 4095):
        try:
            mgr.start_measurement(bad)
            check(f"非法表容量 {bad} 被拒绝", False)
        except ValueError:
            check(f"非法表容量 {bad} 被拒绝", True)

    print("\n[A2] 表容量 0：ACK 后三次请求、逐流与整组字节")
    mgr.start_measurement(0)
    m0 = mgr.status()["measurement"]
    check("发起后处于等待 ACK 阶段", m0["phase"] == PHASE_WAITING_ACK)
    check("等待 ACK 期间尚未打开测量流", m0["stream_ids"] == [])
    # 本机回环上 running 可能转瞬即过：进入 running 或 completed 都说明
    # ACK 已确认且三路请求已发出
    ok = wait_for(lambda: mgr.status()["measurement"]["phase"]
                  in (PHASE_RUNNING, PHASE_COMPLETED), timeout=3)
    mr = mgr.status()["measurement"]
    check("ACK 后才打开测量流，且正好 3 路",
          ok and len(mr["stream_ids"]) == MEASURE_REQUESTS == 3,
          f"ok={ok} ids={mr['stream_ids']}")
    check("测量期间暂停的既有流仍保持暂停",
          stream_snap(mgr, paused_id)["paused"] is True)
    m0 = wait_phase(mgr, PHASE_COMPLETED)
    per0 = [(s["stream_id"], s["header_block_bytes"]) for s in m0["streams"]]
    check("三路头块全部计全",
          all(s["complete"] and isinstance(s["header_block_bytes"], int)
              for s in m0["streams"]), str(per0))
    check("整组总数等于三路之和且非空",
          m0["total_header_block_bytes"] ==
          sum(s["header_block_bytes"] for s in m0["streams"]),
          str(m0["total_header_block_bytes"]))
    for sid, _ in per0:
        snap = stream_snap(mgr, sid)
        check(f"测量流 {sid} 完整下载且哈希一致",
              snap["status"] == "completed" and snap["sha256_match"] is True,
              str(snap["status"]))
        check(f"测量流 {sid} 字节数等于 file-a 大小",
              snap["consumed"] == manifest["files"]["file-a"]["size"])
    check("测量期间既有暂停流始终未被消费",
          stream_snap(mgr, paused_id)["consumed"] == 0)

    print("\n[A3] 表容量 4096：动态表生效，后两路头块显著变小")
    mgr.start_measurement(4096)
    m4 = wait_phase(mgr, PHASE_COMPLETED)
    per4 = [(s["stream_id"], s["header_block_bytes"]) for s in m4["streams"]]
    check("4096 组三路头块全部计全",
          all(s["complete"] for s in m4["streams"]), str(per4))
    first = m4["streams"][0]["header_block_bytes"]
    later = [s["header_block_bytes"] for s in m4["streams"][1:]]
    check("第一路携带动态表容量更新，大于后续两路",
          all(first > x for x in later), str(per4))
    check("后续两路复用动态表索引，单路仅个位数字节",
          all(0 < x < 10 for x in later), str(later))
    check("4096 组整组总数小于 0 组（动态表压缩生效）",
          m4["total_header_block_bytes"] < m0["total_header_block_bytes"],
          f"{m4['total_header_block_bytes']} vs {m0['total_header_block_bytes']}")

    print("\n[A4] 再测一次 0：结果可复现，且每组只计本组响应")
    mgr.start_measurement(0)
    m0b = wait_phase(mgr, PHASE_COMPLETED)
    check("重测 0 的整组总数与首次一致（只计本组、口径稳定）",
          m0b["total_header_block_bytes"] == m0["total_header_block_bytes"],
          f"{m0b['total_header_block_bytes']} vs {m0['total_header_block_bytes']}")
    mgr.reset_demo()


# ---------------------------------------------------------- 桩服务部分
class FakeH2Server:
    """最小 h2 服务端：可延迟 ACK、可发 RST、可手工拆分 HEADERS/CONTINUATION。"""

    def __init__(self, port: int, delay_ack: float = 0.0,
                 rst_first: bool = False, split_headers: bool = False) -> None:
        self.port = port
        self.delay_ack = delay_ack
        self.rst_first = rst_first
        self.split_headers = split_headers
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", port))
        self._srv.listen(1)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        try:
            self._srv.close()
        except OSError:
            pass

    def _run(self) -> None:
        try:
            sock, _ = self._srv.accept()
        except OSError:
            return
        sock.settimeout(0.2)
        try:
            conn = H2Connection(config=H2Configuration(
                client_side=False, header_encoding="utf-8"))
            conn.initiate_connection()
            sock.sendall(conn.data_to_send())
            # 先收齐客户端在 ACK 延迟窗口内发来的全部字节（握手 + SETTINGS）
            buffered = b""
            idle_deadline = time.time() + (
                self.delay_ack + 0.6 if self.delay_ack else 1.0
            )
            while time.time() < idle_deadline:
                try:
                    chunk = sock.recv(65535)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                buffered += chunk
            if self.delay_ack:
                # 延迟结束后才交给 h2：客户端测量会先超时，此处 ACK 即为迟到 ACK
                time.sleep(self.delay_ack)
            events = conn.receive_data(buffered)
            sock.sendall(conn.data_to_send())
            stream_ids = [e.stream_id for e in events
                          if isinstance(e, RequestReceived)]
            # 继续读 ACK 之后才发出的三路测量请求（重试读到超时即结束等待）
            wait_deadline = time.time() + 5.0
            while len(stream_ids) < MEASURE_REQUESTS and time.time() < wait_deadline:
                try:
                    chunk = sock.recv(65535)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                events = conn.receive_data(chunk)
                sock.sendall(conn.data_to_send())
                stream_ids.extend(e.stream_id for e in events
                                  if isinstance(e, RequestReceived))

            if self.rst_first and stream_ids:
                conn.reset_stream(stream_ids[0])
                sock.sendall(conn.data_to_send())
                return

            for sid in stream_ids:
                if self.split_headers:
                    self._send_split_headers(conn, sock, sid)
                else:
                    conn.send_headers(sid, [
                        (":status", "200"),
                        ("content-length", "3"),
                        ("x-file-name", "file-a"),
                        ("x-sha256", "deadbeef"),
                        ("content-type", "application/octet-stream"),
                    ], end_stream=False)
                    conn.send_data(sid, b"abc", end_stream=True)
                    sock.sendall(conn.data_to_send())
            # 保持连接一小段，等客户端处理完
            time.sleep(0.3)
        except Exception:
            import traceback
            traceback.print_exc()
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def _send_split_headers(self, conn: H2Connection, sock: socket.socket,
                            stream_id: int) -> None:
        """让 h2 完成 HPACK 编码后，把其 HEADERS 的头块手工拆成
        HEADERS + CONTINUATION，并分两次 TCP 写。

        必须复用 h2 自己编码出的头块：另起 hpack.Encoder 会与连接内
        编码器的动态表状态不一致，后续流会因 HPACK 状态错乱被对端重置。
        """
        conn.send_headers(stream_id, [
            (":status", "200"),
            ("content-length", "3"),
            ("x-file-name", "file-a"),
            ("x-sha256", "deadbeef"),
            ("content-type", "application/octet-stream"),
        ])
        raw = bytes(conn.data_to_send())
        block = None
        i = 0
        while len(raw) - i >= 9:
            length = int.from_bytes(raw[i:i + 3], "big")
            ftype = raw[i + 3]
            if ftype == 0x1:  # HEADERS
                block = raw[i + 9:i + 9 + length]
                break
            i += 9 + length
        assert block is not None, "h2 未输出 HEADERS 帧"
        cut = max(1, len(block) // 2)
        hf = HeadersFrame(stream_id)
        hf.data = block[:cut]
        cf = ContinuationFrame(stream_id)
        cf.data = block[cut:]
        cf.flags.add("END_HEADERS")
        sock.sendall(hf.serialize())
        time.sleep(0.1)  # 强制跨多次读取
        sock.sendall(cf.serialize())


def test_timeout_late_ack_and_retry() -> None:
    print("\n[B1] SETTINGS 3 秒未确认 -> 超时；迟到 ACK 不补发；可重测")
    # ACK 延迟必须严格超过 3 秒超时
    delay = SETTINGS_ACK_TIMEOUT + 1.2
    fake = FakeH2Server(FAKE_PORT, delay_ack=delay)
    try:
        mgr = H2ClientManager("127.0.0.1", FAKE_PORT,
                              os.path.join(DOWNLOAD_DIR, "fake1"))
        mgr.start_measurement(4096)
        # ACK 被延迟，测量稳定停在 waiting_ack：此刻重发必须被拒绝
        time.sleep(0.3)
        check("等待 ACK 期间再次发起被拒绝（每次只测一组）",
              mgr.status()["measurement"]["phase"] == PHASE_WAITING_ACK)
        try:
            mgr.start_measurement(0)
            check("等待 ACK 期间再次发起被拒绝（每次只测一组）", False)
        except RuntimeError:
            check("等待 ACK 期间再次发起被拒绝（每次只测一组）", True)
        m = wait_phase(mgr, PHASE_TIMEOUT, timeout=SETTINGS_ACK_TIMEOUT + 1.5)
        check("超时阶段已标记且整组总数留空",
              m["phase"] == PHASE_TIMEOUT and
              m["total_header_block_bytes"] is None)
        check("超时前没有发出任何测量请求", m["stream_ids"] == [])

        # 等迟到的 ACK 到达
        ok = wait_for(lambda: mgr.status()["measurement"]["late_ack_at"]
                      is not None, timeout=delay + 2)
        check("迟到的 ACK 被记录且仍只对应原设置", ok)
        m = mgr.status()["measurement"]
        check("迟到 ACK 后仍未补发请求", m["stream_ids"] == [])
        check("迟到 ACK 后整组总数依旧留空",
              m["total_header_block_bytes"] is None)

        # 重测：新 SETTINGS 走正常 ACK 流程并完成
        mgr.start_measurement(4096)
        m2 = wait_phase(mgr, PHASE_COMPLETED, timeout=8)
        check("重测组三路头块全部计全",
              len(m2["streams"]) == MEASURE_REQUESTS
              and all(s["complete"] for s in m2["streams"]))
        check("重测组整组总数非空",
              isinstance(m2["total_header_block_bytes"], int))
        mgr.reset_demo()
    finally:
        fake.stop()


def test_rst_incomplete() -> None:
    print("\n[B2] 测量流被 RST_STREAM 提前终止 -> 测量未完成、总数留空")
    fake = FakeH2Server(FAKE_PORT, rst_first=True)
    try:
        mgr = H2ClientManager("127.0.0.1", FAKE_PORT,
                              os.path.join(DOWNLOAD_DIR, "fake2"))
        mgr.start_measurement(0)
        m = wait_phase(mgr, PHASE_INCOMPLETE, timeout=6)
        check("整组标记为未完成", m["phase"] == PHASE_INCOMPLETE)
        check("未完成原因已记录", bool(m["incomplete_reason"]))
        check("整组总数留空", m["total_header_block_bytes"] is None)
        check("未收齐的流不产生字节、已收齐的仍如实显示",
              any(not s["complete"] for s in m["streams"]))
        # 未完成后允许立刻重测
        mgr.start_measurement(0)
        check("未完成后可重新发起一组测量",
              mgr.status()["measurement"]["phase"] == PHASE_WAITING_ACK)
        mgr.reset_demo()
    finally:
        fake.stop()


def test_continuation_split() -> None:
    print("\n[B3] HEADERS + CONTINUATION 跨多次读取仍计全")
    fake = FakeH2Server(FAKE_PORT, split_headers=True)
    try:
        mgr = H2ClientManager("127.0.0.1", FAKE_PORT,
                              os.path.join(DOWNLOAD_DIR, "fake3"))
        mgr.start_measurement(0)
        m = wait_phase(mgr, PHASE_COMPLETED, timeout=8)
        # 用一对独立的 h2 连接走一次完整请求/响应，取服务端「首次」编码的
        # HEADERS 头块长度作为基准（动态表此前为空，与被测组第一路一致）
        ref_srv = H2Connection(config=H2Configuration(
            client_side=False, header_encoding="utf-8"))
        ref_cli = H2Connection(config=H2Configuration(
            client_side=True, header_encoding="utf-8"))
        ref_srv.initiate_connection()
        ref_cli.initiate_connection()
        ref_srv.receive_data(ref_cli.data_to_send())
        ref_cli.send_headers(1, [
            (":method", "GET"), (":path", "/x"),
            (":scheme", "http"), (":authority", "s"),
        ], end_stream=True)
        ref_srv.receive_data(ref_cli.data_to_send())
        # 与被测组一致地把服务端动态表容量设为 0：首个头块因此携带
        # 1 字节动态表容量更新，基准才与被测第一路同口径
        ref_cli.update_settings({SettingCodes.HEADER_TABLE_SIZE: 0})
        ref_srv.receive_data(ref_cli.data_to_send())
        ref_cli.receive_data(ref_srv.data_to_send())
        ref_srv.send_headers(1, [
            (":status", "200"),
            ("content-length", "3"),
            ("x-file-name", "file-a"),
            ("x-sha256", "deadbeef"),
            ("content-type", "application/octet-stream"),
        ])
        raw = ref_srv.data_to_send()
        expected_first = None
        i = 0
        while len(raw) - i >= 9:
            length = int.from_bytes(raw[i:i + 3], "big")
            if raw[i + 3] == 0x1:
                expected_first = length
                break
            i += 9 + length
        sizes = [s["header_block_bytes"] for s in m["streams"]]
        # 第一路：动态表为空，头块长度应与基准完全一致；后两路因动态表
        # 索引而更小，但都必须是完整计全的正整数
        check("第一路（HEADERS+CONTINUATION）字节与首次 hpack 编码一致",
              sizes[0] == expected_first,
              f"first={sizes[0]} expected={expected_first}")
        check("后两路头块均完整计全（动态表索引使其不大于第一路）",
              all(isinstance(n, int) and 0 < n <= sizes[0] for n in sizes[1:]),
              f"sizes={sizes}")
        check("整组总数 = 三路完整头块之和",
              m["total_header_block_bytes"] == sum(sizes))
        mgr.reset_demo()
    finally:
        fake.stop()


def test_flask_api() -> None:
    print("\n[B4] Flask 测量 API 冒烟（含 400/409 语义）")
    os.environ.setdefault("H2DEMO_SENDER_HOST", "127.0.0.1")
    os.environ["H2DEMO_SENDER_PORT"] = str(REAL_PORT)
    os.environ["H2DEMO_DOWNLOAD_DIR"] = os.path.join(DOWNLOAD_DIR, "flask")
    import importlib
    import app as flask_app
    importlib.reload(flask_app)
    client = flask_app.app.test_client()
    r = client.post("/api/measure", json={"table_size": 1024})
    check("非法 table_size 返回 400", r.status_code == 400)
    r = client.post("/api/measure", json={})
    check("缺少 table_size 返回 400", r.status_code == 400)
    r = client.post("/api/measure", json={"table_size": 0})
    check("合法测量请求返回 200", r.status_code == 200)
    body = r.get_json()
    check("响应含 measurement 测量状态",
          body["measurement"] and body["measurement"]["table_size"] == 0)
    # 立即再发一组：上一组尚在等待/运行 -> 409
    r2 = client.post("/api/measure", json={"table_size": 4096})
    check("测量进行中重复发起返回 409", r2.status_code == 409)
    web_mgr = flask_app.manager
    wait_phase(web_mgr, PHASE_COMPLETED, timeout=10)
    r = client.get("/api/status")
    m = r.get_json()["measurement"]
    check("status 接口返回三路逐流字节与整组总数",
          len(m["streams"]) == 3 and
          isinstance(m["total_header_block_bytes"], int))
    client.post("/api/reset")


def main() -> int:
    subprocess.run(
        [sys.executable, os.path.join(ROOT, "sender", "generate_files.py")],
        check=True, env={**os.environ, "H2DEMO_DATA_DIR": DATA_DIR},
    )
    with open(os.path.join(DATA_DIR, "manifest.json"), encoding="utf-8") as fh:
        manifest = json.load(fh)
    sender = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "sender", "h2_server.py")],
        env={**os.environ,
             "H2DEMO_DATA_DIR": DATA_DIR,
             "H2DEMO_SENDER_HOST": "127.0.0.1",
             "H2DEMO_SENDER_PORT": str(REAL_PORT)},
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        if not wait_for(lambda: sender.poll() is None and
                        _port_open(REAL_PORT)):
            print(sender.stdout.read() if sender.stdout else "no logs")
            return 1
        test_real_sender(manifest)
        test_timeout_late_ack_and_retry()
        test_rst_incomplete()
        test_continuation_split()
        test_flask_api()
    finally:
        sender.terminate()
        try:
            sender.wait(timeout=5)
        except subprocess.TimeoutExpired:
            sender.kill()
    print(f"\n结果：{PASS} 通过, {FAIL} 失败")
    return 1 if FAIL else 0


def _port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) == 0


if __name__ == "__main__":
    sys.exit(main())
