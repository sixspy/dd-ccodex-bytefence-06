"""从 fixtures 冷灌库。"""

import json
import zlib
from pathlib import Path

from backend.bytefence.auth import hash_password
from backend.bytefence.clock import now_text
from backend.bytefence.codec.frame import (
    TAG_DEFLATE,
    TAG_DICT_ENTRY,
    TAG_DICT_REF,
    TAG_NESTED,
    TAG_PAYLOAD,
    encode_container,
    encode_payload_record,
    encode_with_dict_entry,
    pack_tlv,
)
from backend.bytefence.codec.endian_len_trap import SAMPLE_CODE as ENDIAN_SAMPLE_CODE
from backend.bytefence.codec.endian_len_trap import build_endian_trap_sample
from backend.bytefence.perf.snapshot import capture_snapshot

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"


def _load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _build_sample_hex(sample_code: str) -> str:
    if sample_code == "SMP-VALID-01":
        return encode_payload_record("REC-VALID-01", "合法单载荷", "整包一次解码").hex()
    if sample_code == "SMP-NEST-02":
        inner_json = json.dumps(
            {"record_id": "REC-NEST-01", "title": "嵌套内层", "body": "一层 0x0002 包裹"},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        inner_body = pack_tlv(TAG_PAYLOAD, inner_json)
        outer_payload = json.dumps(
            {"record_id": "REC-NEST-02", "title": "嵌套外框", "body": "外层"},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return encode_container(
            1,
            [(TAG_NESTED, inner_body), (TAG_PAYLOAD, outer_payload)],
        ).hex()
    if sample_code == "SMP-DEFL-03":
        inner_payload = json.dumps(
            {"record_id": "REC-DEFL-01", "title": "压缩内层", "body": "deflate 展开"},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        inner_tlv = pack_tlv(TAG_PAYLOAD, inner_payload)
        compressed = zlib.compress(inner_tlv)
        return encode_container(1, [(TAG_DEFLATE, compressed)]).hex()
    if sample_code == "SMP-STRESS-07":
        return encode_with_dict_entry(
            1,
            b"dict-bytes",
            {"record_id": "REC-DICT-01", "title": "字典引用样例", "body": "0x0005 指向 0x0004"},
        ).hex()
    if sample_code == ENDIAN_SAMPLE_CODE:
        # 切口 6：同一长度字节 BE/LE 双读的端序陷阱固定样本（约 64KB 重叠构造）。
        return build_endian_trap_sample().hex()
    return ""


def ensure_cut6_sample(conn) -> None:
    """老库升级兜底：users 已存在时 bootstrap 会跳过全量 seed，

    但切口 6 的固定复现样本 SMP-ENDIAN-LEN-06 必须始终在样本目录中。
    """
    row = conn.execute(
        "SELECT id FROM sample_catalog WHERE sample_code = ?",
        (ENDIAN_SAMPLE_CODE,),
    ).fetchone()
    if row is not None:
        return
    conn.execute(
        """
        INSERT INTO sample_catalog (sample_code, title, kind, note, hex_preview)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            ENDIAN_SAMPLE_CODE,
            "大小端长度误读陷阱",
            "endian",
            "同一长度字节 00010000：BE=65536 得正确帧 REC-ENDIAN-06，"
            "LE=256 错位拼出诱饵 REC-ENDIAN-LE-06；误读禁并入确认窗",
            build_endian_trap_sample().hex(),
        ),
    )


def seed_all(conn) -> None:
    for user in _load("users.json"):
        conn.execute(
            """
            INSERT INTO users (username, password_hash, display_name, role_name, bench_lane)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                user["username"],
                hash_password(user["password"]),
                user["display_name"],
                user["role_name"],
                user["bench_lane"],
            ),
        )

    for sess in _load("decode_sessions.json"):
        conn.execute(
            """
            INSERT INTO decode_sessions (session_code, label, operator_name, opened_at, closed_at, status)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                sess["session_code"],
                sess["label"],
                sess["operator_name"],
                sess["opened_at"],
                sess.get("closed_at"),
                sess["status"],
            ),
        )

    for sample in _load("samples.json"):
        hex_preview = sample.get("hex_preview") or ""
        if not hex_preview:
            hex_preview = _build_sample_hex(sample["sample_code"])
        conn.execute(
            """
            INSERT INTO sample_catalog (sample_code, title, kind, note, hex_preview)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                sample["sample_code"],
                sample["title"],
                sample["kind"],
                sample.get("note", ""),
                # 存完整 hex：前端“载入样本”要把完整正文填入投喂台；
                # 列表里的截断展示由前端 hexPreview() 负责。
                hex_preview,
            ),
        )

    for rec in _load("official_records.json"):
        conn.execute(
            """
            INSERT INTO official_records (
              session_code, record_id, title, body, payload_json, decoded_at, container_version, official
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                rec["session_code"],
                rec["record_id"],
                rec["title"],
                rec["body"],
                rec["payload_json"],
                rec["decoded_at"],
                rec["container_version"],
            ),
        )

    for draft in _load("isolated_drafts.json"):
        conn.execute(
            """
            INSERT INTO isolated_drafts (session_code, reason, hex_preview, isolated_at, byte_len)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                draft["session_code"],
                draft["reason"],
                draft["hex_preview"],
                draft["isolated_at"],
                draft["byte_len"],
            ),
        )

    for buf in _load("ingest_buffers.json"):
        raw = bytes.fromhex(buf["hex"])
        conn.execute(
            """
            INSERT INTO ingest_buffer (session_code, stream_id, raw_bytes, updated_at)
            VALUES (?, ?, ?, ?)
            """,
            (buf["session_code"], buf["stream_id"], raw, buf["updated_at"]),
        )

    capture_snapshot(
        conn,
        decode_heap_kb=1980.0,
        peak_heap_kb=3520.0,
        samples_decoded=9,
        rejects_count=2,
        budget_green=False,
        ttfb_ms=248.0,
        notes="seed-bytefence",
    )

    conn.execute(
        """
        INSERT INTO ingest_rejects (session_code, stream_id, reason, rejected_at, byte_len)
        VALUES (?, ?, ?, ?, ?)
        """,
        ("DEC-2508A", "seed-bad-magic", "魔数不是 BF02", now_text(), 8),
    )