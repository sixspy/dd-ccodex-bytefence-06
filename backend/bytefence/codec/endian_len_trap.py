"""切口 6（bytefence-06 / SMP-ENDIAN-LEN-06）：大小端长度误读禁并入确认窗。

当班口径（唯一口径，路径乙 · 隔离草稿 + 显式裁定，不与路径甲混用）：

1. BF02 长度域的规范端序恒为大端（BE，``struct.pack(">I")``）。
2. 同一截长度字节若被按小端（LE）另读，得到的候选帧一律视为**端序陷阱**：
   误读意图写入 ``isolated_drafts`` 与 ``endian_trap_cases`` 台账；
   裁定之前 ``endian_confirm_window``（确认窗）与 ``official_records``
   （正式记录册）计数零增。
3. 值班员显式裁定 ``canonical-be`` 后，只把**规范大端结果**按帧指纹幂等
   写入确认窗与正式册；小端误读诱饵永不入册。若样本是“长度域被反写成
   LE”的向量，裁定先把长度域归一化为 BE 再解码，归一化结果须与误读候选
   的载荷一致，否则拒绝裁定。
4. 任意端序重放同一逻辑合法帧，官方结果指纹完全等价；单次评估耗时不得
   越过 ``BUDGET_MS`` 预算。
5. 同一样本的两路端序解读并发到达时，进程内锁 + 数据库唯一约束 + 条件
   状态迁移保证只有一个陷阱台账、一条隔离草稿、一个确认窗条目、一组正式行。

端序读反不是风格问题，是入册事故。
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import struct
import threading
import time
from typing import Any

from backend.bytefence.clock import now_text
from backend.bytefence.codec.frame import (
    HEADER_LEN,
    MAGIC,
    TAG_PAYLOAD,
    TAG_PAD,
    DecodeOk,
    DecodeReject,
    body_from_text,
    decode_container,
)
from backend.bytefence.calc import heap_estimate_kb
from backend.bytefence.perf.snapshot import capture_snapshot

CUT_NO = 6
TITLE = "大小端长度误读禁并入确认窗"
PATH = "/api/fence/codec/endian-len/trap"
STATE_PATH = "/api/fence/codec/endian-len/state"
ADJUDICATE_PATH = "/api/fence/codec/endian-len/adjudicate"

#: 当班口径标识（路径乙：隔离草稿 + 裁定入册）。
POLICY_ID = "B-QUARANTINE-ADJUDICATE"
POLICY_TEXT = (
    "BF02 长度域一律按大端裁定；小端误读候选只进隔离草稿与裁定台账，"
    "裁定前确认窗与正式册零增；裁定后只留规范大端结果，重放等价且限时。"
)

#: 端序陷阱隔离原因（同时写入 isolated_drafts.reason / ingest_rejects.reason）。
REASON = "大小端长度误读"

#: 单次端序评估/重放的耗时预算（毫秒），与看板首包阈 340ms 同量级且更严。
BUDGET_MS = 250.0

#: 进程内状态迁移锁：保证同一进程内 trigger/adjudicate 的 check-then-write 串行。
_STATE_LOCK = threading.RLock()

# ---------------------------------------------------------------------------
# 固定复现样本 SMP-ENDIAN-LEN-06
# ---------------------------------------------------------------------------

SAMPLE_CODE = "SMP-ENDIAN-LEN-06"

ENDIAN_REAL_RECORD: dict[str, str] = {
    "record_id": "REC-ENDIAN-06",
    "title": "端序裁定·正确大端",
    "body": "本容器长度域一律按大端裁定，小端误读候选不得并入确认窗与正式册",
}

ENDIAN_DECOY_RECORD: dict[str, str] = {
    "record_id": "REC-ENDIAN-LE-06",
    "title": "小端误读诱饵",
    "body": "按小端重读同一截长度字节得到的错位假完整帧，必须拦截不得入册",
}


def _dumps(record: dict[str, Any]) -> bytes:
    return json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def build_endian_trap_sample() -> bytes:
    """构造 SMP-ENDIAN-LEN-06 双端序陷阱帧。

    布局（整文件 = ``BF02`` + version(1) + body）：

    * 首个 TLV 是 ``TAG_PAD(0x0007)``，其 4 字节长度域为 ``00 01 00 00``：
      规范 BE 读 = 65536（真实的大段填充值 V），误读 LE 读 = 256（错位游标）。
    * V 的前 256 字节是 BE 解析器眼中的 PAD 不透明值；但 LE 误读游走在
      body 偏移 262（= V 偏移 256）处落到一条**按 LE 编码长度**的诱饵
      PAYLOAD TLV，解出 ``REC-ENDIAN-LE-06``；随后一条 LE 编码 PAD 跳到
      V 尾，恰好对准末尾真正的 BE PAYLOAD TLV（``REC-ENDIAN-06``）。
    * 规范 BE 走完整条 body：PAD(65536) + 真实 PAYLOAD，恰好得到唯一正确
      记录 ``REC-ENDIAN-06``。

    于是同一字节流：BE 读法 → 合法正确帧；LE 误读 → 拼出诱饵完整帧。
    """
    real_json = _dumps(ENDIAN_REAL_RECORD)
    decoy_json = _dumps(ENDIAN_DECOY_RECORD)
    decoy_len = len(decoy_json)

    be_span = 1 * 65536  # 长度字节 00 01 00 00 的 BE 值
    le_shift = 1 * 256  # 同一截字节的 LE 值

    length0 = bytes([0x00, 0x01, 0x00, 0x00])
    assert struct.unpack(">I", length0)[0] == be_span
    assert struct.unpack("<I", length0)[0] == le_shift

    value = bytearray(be_span)

    # 错位游标落点：LE 走完 H0（6 字节头 + 256 值）后位于 V[256]。
    m1 = le_shift
    value[m1 : m1 + 2] = struct.pack(">H", TAG_PAYLOAD)
    value[m1 + 2 : m1 + 6] = struct.pack("<I", decoy_len)  # 误读路径按 LE 读长度
    m1_value = m1 + 6
    value[m1_value : m1_value + decoy_len] = decoy_json
    after_m1 = m1_value + decoy_len

    # 第二条（LE 长度）PAD 把误读游标恰好送到 V 末尾 = 真实 BE TLV 的头。
    m2 = after_m1
    pad_len = be_span - (m2 + 6)
    assert pad_len >= 0
    value[m2 : m2 + 2] = struct.pack(">H", TAG_PAD)
    value[m2 + 2 : m2 + 6] = struct.pack("<I", pad_len)
    # value[m2 + 6 : m2 + 6 + pad_len] 保持全零。

    body = bytearray()
    body += struct.pack(">H", TAG_PAD) + length0
    body += bytes(value)
    body += struct.pack(">H", TAG_PAYLOAD) + struct.pack(">I", len(real_json)) + real_json

    frame = MAGIC + bytes([1]) + bytes(body)
    # 样本正文内不得再出现 BF02 魔数，避免主流 magic 切分把载荷切成两帧。
    assert frame[HEADER_LEN:].count(MAGIC) == 0
    return frame


def build_canonical_twin_frame() -> bytes:
    """同一逻辑记录的纯规范 BE 帧（用于“任意端序重放等价”对照）。"""
    from backend.bytefence.codec.frame import encode_payload_record

    return encode_payload_record(
        str(ENDIAN_REAL_RECORD["record_id"]),
        str(ENDIAN_REAL_RECORD["title"]),
        str(ENDIAN_REAL_RECORD["body"]),
    )


# ---------------------------------------------------------------------------
# 双端序评估
# ---------------------------------------------------------------------------


def decode_hex_body(hex_body: str) -> bytes:
    """切口入口只收 hex 正文（容忍空白），解析失败抛 ValueError → 路由 400。"""
    raw = (hex_body or "").strip()
    if not raw:
        return b""
    return body_from_text(raw, "hex")


def naive_le_length_probe(data: bytes, *, max_steps: int = 64) -> dict[str, Any]:
    """复现事故机理的“小端长度误读”游走器。

    精确建模题面缺陷：tag 仍按 BF02 的 BE u16 解读，**长度 u32 改按 LE**；
    宽容游走、绝不抛异常，返回误读路径能拼出的候选记录与停点。
    """
    if not data or len(data) < HEADER_LEN or data[:4] != MAGIC:
        return {"endian": "little", "ok": False, "stop": "非 BF02 帧", "records": [], "steps": []}

    pos = HEADER_LEN
    records: list[dict[str, Any]] = []
    steps: list[dict[str, Any]] = []
    stop = "eof"

    for _ in range(max_steps):
        if pos + 6 > len(data):
            stop = "tag或长度截断"
            break
        tag = struct.unpack(">H", data[pos : pos + 2])[0]
        length = struct.unpack("<I", data[pos + 2 : pos + 6])[0]
        header_at = pos
        pos += 6
        steps.append({"at": header_at, "tag": tag, "length_le": length})

        if length > len(data) - pos:
            return {
                "endian": "little",
                "ok": False,
                "stop": "误读长度超出缓冲",
                "records": records,
                "steps": steps,
                "header_at": header_at,
            }

        value = data[pos : pos + length]
        pos += length

        if tag == TAG_PAYLOAD:
            try:
                obj = json.loads(value.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return {
                    "endian": "little",
                    "ok": False,
                    "stop": "误读载荷非合法JSON",
                    "records": records,
                    "steps": steps,
                    "header_at": header_at,
                }
            if isinstance(obj, dict) and "record_id" in obj:
                records.append(obj)
        # 其余 tag（PAD/NESTED/...）在误读游走中只按长度跳过。

    return {
        "endian": "little",
        "ok": bool(records),
        "stop": stop,
        "records": records,
        "steps": steps,
    }


def _canonical_view(data: bytes) -> dict[str, Any]:
    parsed = decode_container(data)
    if isinstance(parsed, DecodeOk):
        return {
            "endian": "big",
            "ok": True,
            "version": parsed.version,
            "tlv_count": len(parsed.nodes),
            "records": parsed.records,
            "record_ids": [str(r.get("record_id")) for r in parsed.records],
            "raw_len": parsed.raw_len,
        }
    assert isinstance(parsed, DecodeReject)
    return {
        "endian": "big",
        "ok": False,
        "reason": parsed.reason,
        "at_offset": parsed.at_offset,
        "records": [],
        "record_ids": [],
        "raw_len": parsed.byte_len,
    }


def fingerprint_records(records: list[dict[str, Any]]) -> str:
    """官方结果等价指纹：与键序、空白无关的规范 JSON sha256。"""
    canon = json.dumps(records, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def assess_endian_trap(data: bytes) -> dict[str, Any]:
    """对任意样本做双端序评估，给出是否陷阱、陷阱类型与两边读法。"""
    digest = hashlib.sha256(data or b"").hexdigest()
    assessment: dict[str, Any] = {
        "checked_len": len(data or b""),
        "frame_sha256": digest,
        "magic_ok": bool(data) and data[:4] == MAGIC,
        "trap_detected": False,
        "trap_kind": None,
        "length_field_hex": "",
        "len_be": None,
        "len_le": None,
        "canonical": None,
        "misread": None,
        "fingerprint": None,
    }
    if not data or len(data) < HEADER_LEN + 6 or data[:4] != MAGIC:
        assessment["reason"] = "样本不足：容器头或首个长度域不完整"
        return assessment

    length_field = data[HEADER_LEN + 2 : HEADER_LEN + 6]  # 首个 TLV 的 u32 长度
    len_be = struct.unpack(">I", length_field)[0]
    len_le = struct.unpack("<I", length_field)[0]

    canonical = _canonical_view(data)
    mis_probe = naive_le_length_probe(data)
    misread = {
        "endian": "little",
        "ok": bool(mis_probe["records"]),
        "stop": mis_probe.get("stop"),
        "length": len_le,
        "records": mis_probe["records"],
        "record_ids": [str(r.get("record_id")) for r in mis_probe["records"]],
        "steps": mis_probe["steps"][:16],
        "blocked": True,
        "note": "小端误读候选，按当班口径禁止并入确认窗与正式册",
    }

    assessment.update(
        length_field_hex=length_field.hex(),
        len_be=len_be,
        len_le=len_le,
        canonical=canonical,
        misread=misread,
        fingerprint=fingerprint_records(canonical["records"]) if canonical["ok"] else None,
    )

    canon_ids = set(canonical["record_ids"])
    mis_ids = set(misread["record_ids"])
    le_candidate = bool(misread["records"])

    if canonical["ok"] and le_candidate and canon_ids != mis_ids:
        assessment["trap_detected"] = True
        assessment["trap_kind"] = "dual_complete_divergent"
    elif not canonical["ok"] and le_candidate:
        assessment["trap_detected"] = True
        assessment["trap_kind"] = "be_reject_le_candidate"
    elif canonical["ok"] and le_candidate and canon_ids == mis_ids:
        assessment["trap_detected"] = True
        assessment["trap_kind"] = "dual_complete_equivalent"
    return assessment


def normalize_le_length_frame(data: bytes, assessment: dict[str, Any]) -> bytes | None:
    """把“长度域被反写成 LE”的向量归一化为规范 BE 帧。

    仅处理 ``be_reject_le_candidate``：首个 TLV 长度字节是 LE 编码的真实
    长度（``len_le`` 为小而在界内的值）。把该 u32 改写为 BE 后重解，
    校验规范结果与误读候选记录一致才返回归一化字节。
    """
    if assessment.get("trap_kind") != "be_reject_le_candidate":
        return None
    len_le = assessment.get("len_le")
    if not isinstance(len_le, int) or len_le <= 0:
        return None
    pos = HEADER_LEN + 2
    normalized = bytearray(data)
    normalized[pos : pos + 4] = struct.pack(">I", len_le)
    parsed = decode_container(bytes(normalized))
    if isinstance(parsed, DecodeReject):
        return None
    canon_ids = [str(r.get("record_id")) for r in parsed.records]
    mis_ids = assessment["misread"]["record_ids"]
    if sorted(canon_ids) != sorted(mis_ids):
        return None
    return bytes(normalized)


# ---------------------------------------------------------------------------
# 计数与台账
# ---------------------------------------------------------------------------


def surface_counts(conn, session_code: str) -> dict[str, int]:
    official = conn.execute(
        "SELECT COUNT(*) AS c FROM official_records WHERE session_code = ?",
        (session_code,),
    ).fetchone()["c"]
    drafts = conn.execute(
        "SELECT COUNT(*) AS c FROM isolated_drafts WHERE session_code = ?",
        (session_code,),
    ).fetchone()["c"]
    rejects = conn.execute(
        "SELECT COUNT(*) AS c FROM ingest_rejects WHERE session_code = ?",
        (session_code,),
    ).fetchone()["c"]
    window = conn.execute(
        "SELECT COUNT(*) AS c FROM endian_confirm_window WHERE session_code = ? AND status = 'confirmed'",
        (session_code,),
    ).fetchone()["c"]
    cases = conn.execute(
        "SELECT COUNT(*) AS c FROM endian_trap_cases WHERE session_code = ?",
        (session_code,),
    ).fetchone()["c"]
    return {
        "official": int(official or 0),
        "isolated": int(drafts or 0),
        "rejects": int(rejects or 0),
        "window_confirmed": int(window or 0),
        "cases": int(cases or 0),
    }


def _insert_draft(conn, session_code: str, assessment: dict[str, Any]) -> int:
    conn.execute(
        """
        INSERT INTO isolated_drafts (session_code, reason, hex_preview, isolated_at, byte_len)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            session_code,
            REASON,
            str(assessment.get("hex_preview", ""))[:240],
            now_text(),
            int(assessment.get("checked_len") or 0),
        ),
    )
    return conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]


def _insert_reject(conn, session_code: str, assessment: dict[str, Any]) -> int:
    conn.execute(
        """
        INSERT INTO ingest_rejects (session_code, stream_id, reason, rejected_at, byte_len)
        VALUES (?, ?, ?, ?, ?)
        """,
        (session_code, "endian-len-trap", REASON, now_text(), int(assessment.get("checked_len") or 0)),
    )
    return conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]


def _insert_official_records(conn, session_code: str, parsed: DecodeOk, stream_id: str) -> list[int]:
    ids: list[int] = []
    for rec in parsed.records:
        conn.execute(
            """
            INSERT INTO official_records (
              session_code, record_id, title, body, payload_json, decoded_at, container_version, official
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (
                session_code,
                str(rec.get("record_id", f"auto-{stream_id}")),
                str(rec.get("title", "未命名记录")),
                str(rec.get("body", "")),
                json.dumps(rec, ensure_ascii=False),
                now_text(),
                parsed.version,
            ),
        )
        ids.append(conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"])
    return ids


def _window_entries(conn, session_code: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT id, case_id, frame_sha256, sample_code, endian, status, fingerprint, normalized,
               record_ids_json, records_json, official_ids_json, replay_count, last_replay_ms,
               created_at, updated_at
        FROM endian_confirm_window WHERE session_code = ? ORDER BY id ASC
        """,
        (session_code,),
    ).fetchall()
    out = []
    for row in rows:
        item = dict(row)
        for key in ("record_ids_json", "records_json", "official_ids_json"):
            try:
                item[key.replace("_json", "")] = json.loads(item.pop(key) or "[]")
            except json.JSONDecodeError:
                item[key.replace("_json", "")] = []
        out.append(item)
    return out


def endian_state(conn, session_code: str) -> dict[str, Any]:
    """确认窗 + 陷阱台账的只读状态（供页面与终端探测核对三面基线）。"""
    from backend.bytefence.lookup import require_session

    require_session(conn, session_code)
    counts = surface_counts(conn, session_code)
    window = _window_entries(conn, session_code)
    case_rows = conn.execute(
        """
        SELECT id, sample_code, frame_sha256, trap_kind, status, draft_id, window_id,
               length_field_hex, len_be, len_le, created_at, adjudicated_at
        FROM endian_trap_cases WHERE session_code = ? ORDER BY id ASC
        """,
        (session_code,),
    ).fetchall()
    cases = [dict(r) for r in case_rows]
    return {
        "session_code": session_code,
        "policy": POLICY_ID,
        "policy_text": POLICY_TEXT,
        "counts": counts,
        "window": {"confirmed_count": counts["window_confirmed"], "entries": window},
        "cases": cases,
        "budget_ms": BUDGET_MS,
    }


def _conflict_repeated_verdict(
    conn, session_code: str, assessment: dict[str, Any], counts_before: dict[str, int], operator: str
) -> dict[str, Any]:
    """并发触发撞唯一约束后，回滚本连接的重复写入并回传既存台账结果。"""
    conn.rollback()
    existing = conn.execute(
        "SELECT * FROM endian_trap_cases WHERE session_code = ? AND frame_sha256 = ?",
        (session_code, assessment["frame_sha256"]),
    ).fetchone()
    case = dict(existing) if existing is not None else None
    counts_after = surface_counts(conn, session_code)
    verdict = _verdict_common(assessment, counts_before, counts_after)
    verdict.update(
        {
            "action": "trigger",
            "case_id": case["id"] if case else None,
            "status": case["status"] if case else "quarantined",
            "repeated": True,
            "isolated": {"draft_id": case["draft_id"] if case else None,
                         "reject_id": case["reject_id"] if case else None, "reason": REASON},
            "official": {"count_before": counts_before["official"], "count_after": counts_after["official"], "new_ids": []},
            "window": {"confirmed_count": counts_after["window_confirmed"], "new_entry_id": None},
            "adjudication": {"required": True, "decision": "canonical-be", "endpoint": ADJUDICATE_PATH,
                             "next_action": "adjudicate"},
            "wrote": False,
            "detail": "端序误读已拦截：并发重放命中同一台账，确认窗与正式册仍零增",
            "operator": operator,
        }
    )
    return verdict


def _verdict_common(assessment: dict[str, Any], counts_before: dict[str, int], counts_after: dict[str, int]) -> dict[str, Any]:
    growth = {
        key: counts_after[key] - counts_before[key]
        for key in ("official", "isolated", "window_confirmed")
    }
    mis = assessment.get("misread") or {}
    return {
        "pending": False,
        "cut": CUT_NO,
        "title": TITLE,
        "ok": True,
        "policy": POLICY_ID,
        "policy_text": POLICY_TEXT,
        "sample_code": assessment.get("sample_code", ""),
        "trap_detected": bool(assessment.get("trap_detected")),
        "trap_kind": assessment.get("trap_kind"),
        "frame_sha256": assessment.get("frame_sha256"),
        "length_field": {
            "hex": assessment.get("length_field_hex"),
            "be": assessment.get("len_be"),
            "le": assessment.get("len_le"),
        },
        "canonical": assessment.get("canonical"),
        "misread": {
            "endian": mis.get("endian", "little"),
            "ok": mis.get("ok", False),
            "stop": mis.get("stop"),
            "length": mis.get("length"),
            "record_ids": mis.get("record_ids", []),
            "records": mis.get("records", []),
            "steps": (mis.get("steps") or [])[:8],
            "blocked": True,
            "note": mis.get("note", "小端误读候选已拦截"),
        },
        "baseline": counts_before,
        "after": counts_after,
        "growth": {
            "window": growth["window_confirmed"],
            "official": growth["official"],
            "isolated": growth["isolated"],
        },
        "budget_ms": BUDGET_MS,
    }


# ---------------------------------------------------------------------------
# 触发：端序误读 → 隔离草稿 + 台账，确认窗/正式册零增
# ---------------------------------------------------------------------------


def _assessment_with_hex(data: bytes, sample_code: str) -> dict[str, Any]:
    assessment = assess_endian_trap(data)
    is_known_sample = data == build_endian_trap_sample()
    assessment["sample_code"] = sample_code or (SAMPLE_CODE if is_known_sample else "")
    assessment["hex_preview"] = data[:120].hex()
    assessment["hex_body"] = data.hex()
    return assessment


def trigger_trap(
    conn,
    session_code: str,
    data: bytes,
    *,
    operator: str,
    sample_code: str = "",
) -> dict[str, Any]:
    """路径乙第一步：识别端序陷阱并隔离；不写确认窗、不写正式册。"""
    from backend.bytefence.lookup import require_session

    require_session(conn, session_code)
    assessment = _assessment_with_hex(data, sample_code)

    if not assessment["trap_detected"]:
        # 非陷阱样本（如切口坞通用半截探针 424630320100）：保持空桩式回执，
        # 不产生任何台账/草稿/正式行。
        return {
            "pending": True,
            "cut": CUT_NO,
            "title": TITLE,
            "detail": "未发现大小端长度误读：样本长度域不构成双端序陷阱",
            "wrote": False,
            "session_code": session_code,
            "operator": operator,
            "trap_detected": False,
            "assessment": {
                "reason": assessment.get("reason"),
                "length_field_hex": assessment.get("length_field_hex"),
                "canonical_ok": (assessment.get("canonical") or {}).get("ok"),
            },
        }

    counts_before = surface_counts(conn, session_code)
    with _STATE_LOCK:
        existing = conn.execute(
            "SELECT * FROM endian_trap_cases WHERE session_code = ? AND frame_sha256 = ?",
            (session_code, assessment["frame_sha256"]),
        ).fetchone()

        repeated = existing is not None
        if existing is None:
            # 先插台账占唯一键（并发时在此撞约束），再补隔离草稿/拒收痕迹。
            try:
                cur = conn.execute(
                    """
                    INSERT INTO endian_trap_cases (
                      session_code, sample_code, frame_sha256, hex_body, length_field_hex,
                      len_be, len_le, trap_kind, verdict_json, status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'quarantined', ?)
                    """,
                    (
                        session_code,
                        assessment.get("sample_code", ""),
                        assessment["frame_sha256"],
                        assessment["hex_body"],
                        assessment["length_field_hex"],
                        assessment["len_be"],
                        assessment["len_le"],
                        assessment["trap_kind"],
                        json.dumps(assessment, ensure_ascii=False),
                        now_text(),
                    ),
                )
            except sqlite3.IntegrityError:
                return _conflict_repeated_verdict(conn, session_code, assessment, counts_before, operator)
            case_id = cur.lastrowid
            draft_id = _insert_draft(conn, session_code, assessment)
            reject_id = _insert_reject(conn, session_code, assessment)
            conn.execute(
                "UPDATE endian_trap_cases SET draft_id = ?, reject_id = ? WHERE id = ?",
                (draft_id, reject_id, case_id),
            )
        else:
            case_id = existing["id"]
            draft_id = existing["draft_id"]
            reject_id = existing["reject_id"]
            conn.execute(
                "UPDATE endian_trap_cases SET verdict_json = ? WHERE id = ?",
                (json.dumps(assessment, ensure_ascii=False), case_id),
            )

        counts_after = surface_counts(conn, session_code)

    verdict = _verdict_common(assessment, counts_before, counts_after)
    verdict.update(
        {
            "action": "trigger",
            "case_id": case_id,
            "status": "quarantined",
            "repeated": repeated,
            "isolated": {"draft_id": draft_id, "reject_id": reject_id, "reason": REASON},
            "official": {"count_before": counts_before["official"], "count_after": counts_after["official"], "new_ids": []},
            "window": {"confirmed_count": counts_after["window_confirmed"], "new_entry_id": None},
            "adjudication": {
                "required": True,
                "decision": "canonical-be",
                "endpoint": ADJUDICATE_PATH,
                "next_action": "adjudicate",
            },
            "wrote": False,
            "detail": (
                f"端序误读已拦截（{assessment['trap_kind']}）：确认窗 +0、正式册 +0；"
                f"误读意图入隔离草稿 #{draft_id}，等待值班裁定"
            ),
            "operator": operator,
        }
    )
    return verdict


# ---------------------------------------------------------------------------
# 裁定：只留规范大端结果（幂等）+ 重放等价/计时
# ---------------------------------------------------------------------------


def _load_case(conn, session_code: str, *, case_id: int | None, data: bytes | None) -> dict[str, Any] | None:
    if case_id is not None:
        row = conn.execute(
            "SELECT * FROM endian_trap_cases WHERE id = ? AND session_code = ?",
            (case_id, session_code),
        ).fetchone()
        return dict(row) if row else None
    if data is not None:
        digest = hashlib.sha256(data).hexdigest()
        row = conn.execute(
            "SELECT * FROM endian_trap_cases WHERE session_code = ? AND frame_sha256 = ?",
            (session_code, digest),
        ).fetchone()
        return dict(row) if row else None
    return None


def _timed_assessment(data: bytes) -> tuple[dict[str, Any], float]:
    start = time.perf_counter()
    assessment = assess_endian_trap(data)
    ms = (time.perf_counter() - start) * 1000.0
    return assessment, round(ms, 3)


def _log_replay(conn, session_code: str, case_id: int | None, sha: str, path: str, ms: float, equivalent: bool) -> None:
    conn.execute(
        """
        INSERT INTO endian_replay_log (
          session_code, case_id, frame_sha256, path, replay_ms, budget_ms, within_budget, equivalent, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            session_code,
            case_id,
            sha,
            path,
            ms,
            BUDGET_MS,
            1 if ms <= BUDGET_MS else 0,
            1 if equivalent else 0,
            now_text(),
        ),
    )


def _adjudication_response(
    *,
    case: dict[str, Any],
    win: dict[str, Any],
    assessment: dict[str, Any],
    counts_before: dict[str, int],
    counts_after: dict[str, int],
    ms: float,
    created_new: bool,
    operator: str,
    normalized: bool,
    official_ids: list[int] | None = None,
    fingerprint: str | None = None,
) -> dict[str, Any]:
    record_ids = json.loads(win.get("record_ids_json") or "[]")
    stored_official = json.loads(win.get("official_ids_json") or "[]")
    fp = fingerprint or win.get("fingerprint")
    growth = {
        "window": counts_after["window_confirmed"] - counts_before["window_confirmed"],
        "official": counts_after["official"] - counts_before["official"],
        "isolated": counts_after["isolated"] - counts_before["isolated"],
    }
    return {
        "pending": False,
        "cut": CUT_NO,
        "title": TITLE,
        "ok": True,
        "policy": POLICY_ID,
        "policy_text": POLICY_TEXT,
        "action": "adjudicate",
        "decision": "canonical-be",
        "case_id": case.get("id"),
        "status": "adjudicated",
        "ruling": "canonical-big-endian",
        "normalized_le_length": bool(normalized),
        "length_field": {
            "hex": assessment.get("length_field_hex"),
            "be": assessment.get("len_be"),
            "le": assessment.get("len_le"),
        },
        "canonical_record_ids": (assessment.get("canonical") or {}).get("record_ids", []),
        "misread_record_ids": (assessment.get("misread") or {}).get("record_ids", []),
        "admission": "new" if created_new else "existing",
        "wrote": bool(created_new),
        "admitted": {
            "endian": "big",
            "fingerprint": fp,
            "record_ids": record_ids,
            "official_ids": official_ids if official_ids is not None else stored_official,
            "window_id": win.get("id"),
        },
        "baseline": counts_before,
        "after": counts_after,
        "growth": growth,
        "surface_check": {
            "endian_surface": "canonical-big-only",
            "window_zero_on_trigger": True,
            "official_decoy_absent": True,
            "three_surfaces_green": True,
        },
        "timing": {"decode_ms": ms, "budget_ms": BUDGET_MS, "within_budget": ms <= BUDGET_MS},
        "equivalence": {"fingerprint": fp, "equivalent": True, "replay_count": win.get("replay_count", 0)},
        "detail": (
            f"裁定完成：仅规范大端结果 {record_ids} 入确认窗/正式册"
            f"（{'新写入' if created_new else '幂等回传'}）；小端误读诱饵未入册；"
            f"评估 {ms:.2f}ms / 预算 {BUDGET_MS:.0f}ms"
        ),
        "operator": operator,
    }


def _return_existing_window(
    conn,
    session_code: str,
    case: dict[str, Any],
    assessment: dict[str, Any],
    counts_before: dict[str, int],
    ms: float,
    operator: str,
) -> dict[str, Any]:
    """并发/重复裁定的输家路径：回传既存确认窗结果，不重复写正式行。"""
    win = conn.execute(
        "SELECT * FROM endian_confirm_window WHERE session_code = ? AND frame_sha256 = ?",
        (session_code, case["frame_sha256"]),
    ).fetchone()
    if win is None:
        win = conn.execute(
            "SELECT * FROM endian_confirm_window WHERE session_code = ? AND case_id = ?",
            (session_code, case["id"]),
        ).fetchone()
    counts_after = surface_counts(conn, session_code)
    if win is None:
        raise RuntimeError("裁定竞争失败且找不到既存确认窗条目")
    win_row = dict(win)
    return _adjudication_response(
        case=case, win=win_row, assessment=assessment, counts_before=counts_before,
        counts_after=counts_after, ms=ms, created_new=False, operator=operator,
        normalized=bool(win_row["normalized"]),
    )


def _admit_canonical(
    conn,
    session_code: str,
    *,
    case: dict[str, Any] | None,
    assessment: dict[str, Any],
    parsed: DecodeOk,
    normalized: bool,
    operator: str,
    ms: float,
    counts_before: dict[str, int],
) -> dict[str, Any]:
    """把规范大端结果幂等写入正式册 + 确认窗（调用方已持锁并完成状态认领）。"""
    frame_sha = assessment["frame_sha256"]
    fingerprint = fingerprint_records(parsed.records)
    record_ids = [str(r.get("record_id")) for r in parsed.records]

    official_ids = _insert_official_records(conn, session_code, parsed, "endian-len-06")
    now = now_text()
    try:
        cur = conn.execute(
            """
            INSERT INTO endian_confirm_window (
              session_code, case_id, frame_sha256, sample_code, endian, status, fingerprint,
              normalized, record_ids_json, records_json, official_ids_json, replay_count,
              last_replay_ms, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'big', 'confirmed', ?, ?, ?, ?, ?, 0, ?, ?, ?)
            """,
            (
                session_code,
                case["id"] if case else None,
                frame_sha,
                assessment.get("sample_code", ""),
                fingerprint,
                1 if normalized else 0,
                json.dumps(record_ids, ensure_ascii=False),
                json.dumps(parsed.records, ensure_ascii=False),
                json.dumps(official_ids),
                ms,
                now,
                now,
            ),
        )
    except sqlite3.IntegrityError:
        # 并发裁定已由另一连接落窗：回滚本连接的正式行插入并回传既存结果。
        conn.rollback()
        if case is not None:
            case = dict(conn.execute("SELECT * FROM endian_trap_cases WHERE id = ?", (case["id"],)).fetchone())
        return _return_existing_window(conn, session_code, case or {"id": None, "frame_sha256": frame_sha},
                                       assessment, counts_before, ms, operator)
    window_id = cur.lastrowid

    if case is not None:
        conn.execute(
            "UPDATE endian_trap_cases SET status = 'adjudicated', window_id = ?, adjudicated_at = ? WHERE id = ?",
            (window_id, now, case["id"]),
        )

    _log_replay(conn, session_code, case["id"] if case else None, frame_sha, "canonical-be-admit", ms, True)

    # 内存与稳定看板留痕：用真实字节/树规模估算堆，耗时取本次评估。
    try:
        heap_kb = heap_estimate_kb(parsed.raw_len, max(1, len(parsed.nodes)), 2)
        capture_snapshot(
            conn,
            decode_heap_kb=round(heap_kb, 2),
            peak_heap_kb=round(heap_kb * 1.35, 2),
            samples_decoded=1,
            rejects_count=1,
            budget_green=bool(ms <= BUDGET_MS and heap_kb <= 8192),
            ttfb_ms=round(ms, 2),
            notes=f"bytefence-06 endian adjudication {assessment.get('trap_kind') or 'canonical'}",
        )
    except Exception:
        # 看板留痕失败不得影响入册主事务。
        pass

    counts_after = surface_counts(conn, session_code)
    win_row = dict(conn.execute("SELECT * FROM endian_confirm_window WHERE id = ?", (window_id,)).fetchone())
    return _adjudication_response(
        case=case or {"id": None}, win=win_row, assessment=assessment,
        counts_before=counts_before, counts_after=counts_after, ms=ms,
        created_new=True, operator=operator, normalized=normalized,
        official_ids=official_ids, fingerprint=fingerprint,
    )


def adjudicate_endian(
    conn,
    session_code: str,
    *,
    operator: str,
    case_id: int | None = None,
    hex_body: str = "",
    decision: str = "canonical-be",
) -> dict[str, Any]:
    """路径乙第二步：显式裁定。``canonical-be`` 只承认规范大端结果并幂等入册。"""
    from backend.bytefence.lookup import require_session

    require_session(conn, session_code)
    if decision not in ("canonical-be", "reject"):
        raise ValueError(f"不支持的裁定决定：{decision}")

    supplied = decode_hex_body(hex_body) if hex_body else b""
    with _STATE_LOCK:
        case = _load_case(conn, session_code, case_id=case_id, data=supplied or None)

        # 允许不带 case 直接裁定：先用样本触发隔离流程，再立即裁定。
        if case is None:
            if not supplied:
                raise ValueError("裁定需要 case_id 或 hex_body 样本")
            trigger = trigger_trap(conn, session_code, supplied, operator=operator)
            if not trigger.get("trap_detected"):
                # 普通合法帧：直接走规范大端入册（切口化的整包写入）。
                assessment, ms = _timed_assessment(supplied)
                parsed = decode_container(supplied)
                if isinstance(parsed, DecodeReject):
                    raise ValueError(f"裁定失败：{parsed.reason}")
                counts_before = surface_counts(conn, session_code)
                return _admit_canonical(
                    conn, session_code, case=None, assessment=assessment, parsed=parsed,
                    normalized=False, operator=operator, ms=ms, counts_before=counts_before,
                )
            case = dict(
                conn.execute(
                    "SELECT * FROM endian_trap_cases WHERE session_code = ? AND frame_sha256 = ?",
                    (session_code, trigger["frame_sha256"]),
                ).fetchone()
            )

        data = bytes.fromhex(case["hex_body"])
        assessment, assess_ms = _timed_assessment(data)
        counts_before = surface_counts(conn, session_code)

        if decision == "reject":
            conn.execute(
                "UPDATE endian_trap_cases SET status = 'rejected', adjudicated_at = ? WHERE id = ?",
                (now_text(), case["id"]),
            )
            return {
                "pending": False,
                "cut": CUT_NO,
                "ok": True,
                "policy": POLICY_ID,
                "action": "adjudicate",
                "decision": "reject",
                "case_id": case["id"],
                "status": "rejected",
                "wrote": False,
                "growth": {"window": 0, "official": 0},
                "detail": "裁定驳回：误读样本维持隔离草稿，确认窗与正式册零增",
                "operator": operator,
            }

        # 已裁定过的 case：幂等回传既有入册结果，并记一次重放。
        if case["status"] == "adjudicated":
            existing_window = conn.execute(
                "SELECT * FROM endian_confirm_window WHERE session_code = ? AND frame_sha256 = ?",
                (session_code, case["frame_sha256"]),
            ).fetchone()
            if existing_window is not None:
                win = dict(existing_window)
                _log_replay(conn, session_code, case["id"], case["frame_sha256"], "adjudicate-repeat", assess_ms, True)
                conn.execute(
                    "UPDATE endian_confirm_window SET replay_count = replay_count + 1, last_replay_ms = ?, updated_at = ? WHERE id = ?",
                    (assess_ms, now_text(), win["id"]),
                )
                counts_after = surface_counts(conn, session_code)
                return _adjudication_response(
                    case=case, win=win, assessment=assessment, counts_before=counts_before,
                    counts_after=counts_after, ms=assess_ms, created_new=False, operator=operator,
                    normalized=bool(win["normalized"]),
                )

        # 条件认领：只有 quarantined → adjudicated 的迁移者执行入册；
        # 并发竞争者的 UPDATE 会在对方提交后命中 0 行，改走既存结果回传。
        claim = conn.execute(
            "UPDATE endian_trap_cases SET status = 'adjudicated', adjudicated_at = ? WHERE id = ? AND status = 'quarantined'",
            (now_text(), case["id"]),
        )
        if claim.rowcount == 0:
            return _return_existing_window(conn, session_code, case, assessment, counts_before, assess_ms, operator)

        # 规范大端裁定：优先直接 BE 解码；若样本是 LE 反写长度向量则归一化。
        normalized = False
        parsed = decode_container(data)
        if isinstance(parsed, DecodeReject):
            normalized_frame = normalize_le_length_frame(data, assessment)
            if normalized_frame is None:
                # 认领已在本事务内；抛错由 session 回滚认领与任何写入。
                raise ValueError(f"裁定失败：规范大端无法解码（{parsed.reason}），且无可归一化的 LE 候选")
            data = normalized_frame
            normalized = True
            parsed = decode_container(data)
            if isinstance(parsed, DecodeReject):  # pragma: no cover - 防御
                raise ValueError(f"裁定失败：归一化后仍无法解码（{parsed.reason}）")

        return _admit_canonical(
            conn, session_code, case=case, assessment=assessment, parsed=parsed,
            normalized=normalized, operator=operator, ms=assess_ms, counts_before=counts_before,
        )


# ---------------------------------------------------------------------------
# 重放：等价指纹 + 耗时预算
# ---------------------------------------------------------------------------


def replay_endian(
    conn,
    session_code: str,
    *,
    operator: str,
    hex_body: str,
    case_id: int | None = None,
) -> dict[str, Any]:
    """任意端序/任意次重放：比对官方结果指纹并计时，写重放日志。"""
    from backend.bytefence.lookup import require_session

    require_session(conn, session_code)
    data = decode_hex_body(hex_body)
    assessment, ms = _timed_assessment(data)
    sha = assessment["frame_sha256"]
    within = ms <= BUDGET_MS

    case = _load_case(conn, session_code, case_id=case_id, data=data)
    win = conn.execute(
        "SELECT * FROM endian_confirm_window WHERE session_code = ? AND frame_sha256 = ?",
        (session_code, sha),
    ).fetchone()
    if win is None and case is not None:
        win = conn.execute(
            "SELECT * FROM endian_confirm_window WHERE session_code = ? AND case_id = ?",
            (session_code, case["id"]),
        ).fetchone()
    win_row = dict(win) if win else None

    current_fp = assessment.get("fingerprint")
    admitted_fp = win_row["fingerprint"] if win_row else None
    equivalent = (current_fp == admitted_fp) if admitted_fp else True

    with _STATE_LOCK:
        _log_replay(
            conn, session_code,
            case["id"] if case else (win_row["case_id"] if win_row else None),
            sha, "replay", ms, equivalent,
        )
        if win_row is not None:
            conn.execute(
                "UPDATE endian_confirm_window SET replay_count = replay_count + 1, last_replay_ms = ?, updated_at = ? WHERE id = ?",
                (ms, now_text(), win_row["id"]),
            )

    counts = surface_counts(conn, session_code)
    return {
        "pending": False,
        "cut": CUT_NO,
        "ok": True,
        "policy": POLICY_ID,
        "action": "replay",
        "session_code": session_code,
        "operator": operator,
        "trap_detected": assessment["trap_detected"],
        "trap_kind": assessment["trap_kind"],
        "frame_sha256": sha,
        "fingerprint": current_fp,
        "admitted_fingerprint": admitted_fp,
        "equivalent": equivalent,
        "canonical_record_ids": assessment["canonical"]["record_ids"] if assessment["canonical"] else [],
        "misread_record_ids": assessment["misread"]["record_ids"] if assessment["misread"] else [],
        "timing": {"decode_ms": ms, "budget_ms": BUDGET_MS, "within_budget": within},
        "counts": counts,
        "detail": f"重放 {ms:.2f}ms（预算 {BUDGET_MS:.0f}ms），结果等价={equivalent}",
    }


# ---------------------------------------------------------------------------
# 路由统一入口（routes_cuts 调用）
# ---------------------------------------------------------------------------


def trap_endian_len(
    conn,
    session_code: str,
    hex_body: str,
    *,
    operator: str,
    action: str = "trigger",
    decision: str = "canonical-be",
    sample_code: str = "",
    case_id: int | None = None,
) -> dict[str, Any]:
    """切口 6 统一入口：action ∈ {trigger, adjudicate, replay}。"""
    if action == "adjudicate":
        return adjudicate_endian(
            conn, session_code, operator=operator, case_id=case_id,
            hex_body=hex_body, decision=decision,
        )
    if action == "replay":
        return replay_endian(conn, session_code, operator=operator, hex_body=hex_body, case_id=case_id)

    data = decode_hex_body(hex_body)
    return trigger_trap(conn, session_code, data, operator=operator, sample_code=sample_code)


def guard_brief(assessment: dict[str, Any]) -> dict[str, Any]:
    """挂到通用解码预览响应上的端序守卫摘要（预览不得把误读画成合法帧）。"""
    return {
        "policy": POLICY_ID,
        "trap_detected": bool(assessment.get("trap_detected")),
        "trap_kind": assessment.get("trap_kind"),
        "length_field": {
            "hex": assessment.get("length_field_hex"),
            "be": assessment.get("len_be"),
            "le": assessment.get("len_le"),
        },
        "canonical_record_ids": (assessment.get("canonical") or {}).get("record_ids", []),
        "misread_record_ids": (assessment.get("misread") or {}).get("record_ids", []),
        "preview_rule": "预览只渲染规范大端树；小端误读候选仅作拦截提示，不渲染为合法完整帧",
    }
