"""切口 6（bytefence-06 / SMP-ENDIAN-LEN-06）验收测试。

覆盖题面全部硬目标：
- 同一长度字节 BE/LE 双读可复现，误读候选与正确结果互斥；
- 触发时确认窗与正式册零增（路径乙：误读意图进隔离草稿）；
- 裁定后只留规范大端结果，且幂等（并发不双成）；
- 任意重放同一逻辑合法帧结果指纹完全等价且耗时不越预算；
- 通用预览只渲染大端树，不把误读长度画成合法完整帧；
- 主链路 chunk/oneshot 对陷阱样本仍走规范大端。
"""

import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from backend.bytefence.codec.endian_len_trap import (
    BUDGET_MS,
    POLICY_ID,
    REASON,
    assess_endian_trap,
    build_canonical_twin_frame,
    build_endian_trap_sample,
    fingerprint_records,
    build_endian_trap_sample as build_sample,
)
from backend.bytefence.codec.frame import (
    TAG_PAYLOAD,
    encode_payload_record,
    pack_tlv,
)

SESSION = "DEC-2508A"
WRONG_RECORD_ID = "REC-ENDIAN-LE-06"
RIGHT_RECORD_ID = "REC-ENDIAN-06"


# ---------------------------------------------------------------------------
# 向量与机理
# ---------------------------------------------------------------------------


def test_trap_vector_dual_endian_reading_is_reproducible():
    data = build_sample()
    assessment = assess_endian_trap(data)

    assert assessment["trap_detected"] is True
    assert assessment["trap_kind"] == "dual_complete_divergent"
    assert assessment["length_field_hex"] == "00010000"
    assert assessment["len_be"] == 65536
    assert assessment["len_le"] == 256

    # 规范大端：唯一正确记录。
    assert assessment["canonical"]["ok"] is True
    assert assessment["canonical"]["record_ids"] == [RIGHT_RECORD_ID]

    # 小端误读：拼出诱饵完整候选。
    assert assessment["misread"]["record_ids"] == [WRONG_RECORD_ID]
    assert assessment["misread"]["blocked"] is True


def test_plain_legal_frame_has_no_le_candidate():
    frame = encode_payload_record("REC-PLAIN-06", "普通合法", "无陷阱")
    assessment = assess_endian_trap(frame)
    assert assessment["trap_detected"] is False
    assert assessment["canonical"]["record_ids"] == ["REC-PLAIN-06"]
    assert assessment["misread"]["record_ids"] == []


def test_le_length_encoded_vector_is_classified_be_reject_le_candidate():
    """题面另一可行形态：长度域本身按 LE 书写，BE 直读越界、LE 得完整帧。"""
    record = {"record_id": RIGHT_RECORD_ID, "title": "LE反写长度", "body": "归一化后裁定"}
    payload = json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    import struct

    le_tlv = struct.pack(">H", TAG_PAYLOAD) + struct.pack("<I", len(payload)) + payload
    data = b"BF02" + bytes([1]) + le_tlv

    assessment = assess_endian_trap(data)
    assert assessment["trap_detected"] is True
    assert assessment["trap_kind"] == "be_reject_le_candidate"
    assert assessment["canonical"]["ok"] is False
    assert assessment["misread"]["record_ids"] == [RIGHT_RECORD_ID]


def test_canonical_twin_fingerprint_matches_trap_canonical_result():
    trap = assess_endian_trap(build_sample())
    twin = assess_endian_trap(build_canonical_twin_frame())
    assert twin["trap_detected"] is False
    assert trap["fingerprint"] == twin["fingerprint"]
    assert fingerprint_records(trap["canonical"]["records"]) == trap["fingerprint"]


# ---------------------------------------------------------------------------
# HTTP 主流程（路径乙：触发隔离 → 三面零增 → 裁定入册）
# ---------------------------------------------------------------------------


def _counts(client, headers):
    records = client.get(f"/api/fence/records?session_code={SESSION}", headers=headers).json()
    drafts = client.get(f"/api/fence/isolated?session_code={SESSION}", headers=headers).json()
    state = client.get(f"/api/fence/codec/endian-len/state?session_code={SESSION}", headers=headers).json()
    return records, drafts, state


def test_cut6_generic_truncated_probe_keeps_stub_contract(authed):
    client, headers = authed
    response = client.post(
        "/api/fence/codec/endian-len/trap",
        headers=headers,
        json={"session_code": SESSION, "hex_body": "424630320100"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["pending"] is True
    assert data["wrote"] is False
    assert data["trap_detected"] is False


def test_trigger_blocks_window_and_registry_and_quarantines_misread(authed):
    client, headers = authed
    hex_body = build_sample().hex()

    before_records, before_drafts, before_state = _counts(client, headers)
    before_official = len(before_records)
    before_draft_count = len(before_drafts)
    before_window = before_state["counts"]["window_confirmed"]

    response = client.post(
        "/api/fence/codec/endian-len/trap",
        headers=headers,
        json={"session_code": SESSION, "hex_body": hex_body, "action": "trigger"},
    )
    assert response.status_code == 200, response.text
    verdict = response.json()

    assert verdict["policy"] == POLICY_ID
    assert verdict["trap_detected"] is True
    assert verdict["wrote"] is False
    # 三面之确认窗面 / 正式记录册面：触发瞬间零增。
    assert verdict["growth"]["window"] == 0
    assert verdict["growth"]["official"] == 0
    assert verdict["after"]["window_confirmed"] == before_window
    assert verdict["after"]["official"] == before_official
    # 路径乙：误读意图进隔离草稿（恰好一条新草稿）。
    assert verdict["growth"]["isolated"] == 1
    assert verdict["isolated"]["draft_id"] is not None

    after_records, after_drafts, after_state = _counts(client, headers)
    assert len(after_records) == before_official
    assert len(after_drafts) == before_draft_count + 1
    assert after_state["counts"]["window_confirmed"] == before_window
    assert after_state["cases"][-1]["status"] == "quarantined"

    record_ids = {r["record_id"] for r in after_records}
    assert RIGHT_RECORD_ID not in record_ids
    assert WRONG_RECORD_ID not in record_ids
    # 隔离草稿原因可读。
    new_draft = after_drafts[0]
    assert new_draft["reason"] == REASON
    assert "端序" in new_draft["reason_label"]


def test_adjudicate_admits_only_canonical_once_and_is_idempotent(authed):
    client, headers = authed
    hex_body = build_sample().hex()

    trigger = client.post(
        "/api/fence/codec/endian-len/trap",
        headers=headers,
        json={"session_code": SESSION, "hex_body": hex_body},
    ).json()
    case_id = trigger["case_id"]

    adj = client.post(
        "/api/fence/codec/endian-len/adjudicate",
        headers=headers,
        json={"session_code": SESSION, "case_id": case_id, "decision": "canonical-be"},
    )
    assert adj.status_code == 200, adj.text
    ruling = adj.json()
    assert ruling["status"] == "adjudicated"
    assert ruling["wrote"] is True
    assert ruling["admission"] == "new"
    assert ruling["admitted"]["record_ids"] == [RIGHT_RECORD_ID]
    assert len(ruling["admitted"]["official_ids"]) == 1
    assert ruling["growth"]["window"] == 1
    assert ruling["growth"]["official"] == 1
    assert ruling["timing"]["within_budget"] is True

    records = client.get(f"/api/fence/records?session_code={SESSION}", headers=headers).json()
    endian_rows = [r for r in records if r["record_id"] in (RIGHT_RECORD_ID, WRONG_RECORD_ID)]
    assert [r["record_id"] for r in endian_rows] == [RIGHT_RECORD_ID]

    state = client.get(f"/api/fence/codec/endian-len/state?session_code={SESSION}", headers=headers).json()
    assert state["counts"]["window_confirmed"] == 1
    assert len(state["window"]["entries"]) == 1
    window = state["window"]["entries"][0]
    assert window["record_ids"] == [RIGHT_RECORD_ID]
    assert window["fingerprint"] == trigger["frame_sha256"] or len(window["fingerprint"]) == 64

    # 重复裁定：幂等回传，不产生第二行正式记录/第二个窗条目。
    again = client.post(
        "/api/fence/codec/endian-len/adjudicate",
        headers=headers,
        json={"session_code": SESSION, "case_id": case_id},
    ).json()
    assert again["admission"] == "existing"
    assert again["wrote"] is False
    assert again["admitted"]["official_ids"] == ruling["admitted"]["official_ids"]

    records2 = client.get(f"/api/fence/records?session_code={SESSION}", headers=headers).json()
    assert sum(1 for r in records2 if r["record_id"] == RIGHT_RECORD_ID) == 1
    state2 = client.get(f"/api/fence/codec/endian-len/state?session_code={SESSION}", headers=headers).json()
    assert state2["counts"]["window_confirmed"] == 1


def test_replay_equivalence_and_time_budget(authed):
    client, headers = authed
    hex_body = build_sample().hex()
    trigger = client.post(
        "/api/fence/codec/endian-len/trap",
        headers=headers,
        json={"session_code": SESSION, "hex_body": hex_body},
    ).json()
    client.post(
        "/api/fence/codec/endian-len/adjudicate",
        headers=headers,
        json={"session_code": SESSION, "case_id": trigger["case_id"]},
    )

    fingerprints = set()
    max_ms = 0.0
    for _ in range(20):
        rr = client.post(
            "/api/fence/codec/endian-len/trap",
            headers=headers,
            json={"session_code": SESSION, "hex_body": hex_body, "action": "replay"},
        ).json()
        assert rr["ok"] is True
        assert rr["timing"]["within_budget"] is True
        assert rr["equivalent"] is True
        fingerprints.add(rr["fingerprint"])
        max_ms = max(max_ms, rr["timing"]["decode_ms"])
    assert len(fingerprints) == 1
    assert max_ms <= BUDGET_MS

    # 同一逻辑记录的纯 BE 孪生帧重放 → 完全等价指纹。
    twin_hex = build_canonical_twin_frame().hex()
    twin = client.post(
        "/api/fence/codec/endian-len/trap",
        headers=headers,
        json={"session_code": SESSION, "hex_body": twin_hex, "action": "replay"},
    ).json()
    assert twin["fingerprint"] == next(iter(fingerprints))

    # 重放不得再涨正式册/确认窗。
    state = client.get(f"/api/fence/codec/endian-len/state?session_code={SESSION}", headers=headers).json()
    assert state["counts"]["window_confirmed"] == 1
    records = client.get(f"/api/fence/records?session_code={SESSION}", headers=headers).json()
    assert sum(1 for r in records if r["record_id"] == RIGHT_RECORD_ID) == 1


def test_le_length_vector_can_be_adjudicated_with_normalization(authed):
    client, headers = authed
    record = {"record_id": RIGHT_RECORD_ID, "title": "LE反写长度", "body": "归一化后裁定"}
    payload = json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    import struct

    le_frame = b"BF02" + bytes([1]) + struct.pack(">H", TAG_PAYLOAD) + struct.pack("<I", len(payload)) + payload
    hex_body = le_frame.hex()

    trigger = client.post(
        "/api/fence/codec/endian-len/trap",
        headers=headers,
        json={"session_code": SESSION, "hex_body": hex_body},
    ).json()
    assert trigger["trap_kind"] == "be_reject_le_candidate"
    ruling = client.post(
        "/api/fence/codec/endian-len/adjudicate",
        headers=headers,
        json={"session_code": SESSION, "case_id": trigger["case_id"]},
    ).json()
    assert ruling["status"] == "adjudicated"
    assert ruling["normalized_le_length"] is True
    assert ruling["admitted"]["record_ids"] == [RIGHT_RECORD_ID]

    records = client.get(f"/api/fence/records?session_code={SESSION}", headers=headers).json()
    row = next(r for r in records if r["record_id"] == RIGHT_RECORD_ID)
    assert "归一化后裁定" in row["body"]


# ---------------------------------------------------------------------------
# 通用预览与主链路
# ---------------------------------------------------------------------------


def test_decode_preview_flags_trap_but_renders_only_canonical_tree(authed):
    client, headers = authed
    hex_body = build_sample().hex()

    preview = client.post(
        "/api/fence/decode/preview",
        headers=headers,
        json={"session_code": SESSION, "body": hex_body, "encoding": "hex"},
    ).json()
    assert preview["ok"] is True
    guard = preview["endian_guard"]
    assert guard["trap_detected"] is True
    assert guard["misread_record_ids"] == [WRONG_RECORD_ID]
    assert guard["canonical_record_ids"] == [RIGHT_RECORD_ID]

    # 渲染树只含规范大端记录，诱饵 id 不出现在树节点 JSON 中。
    tree_blob = json.dumps(preview["tree"], ensure_ascii=False)
    assert RIGHT_RECORD_ID in tree_blob
    assert WRONG_RECORD_ID not in tree_blob

    raw_preview = client.post(
        "/api/fence/decode/preview-raw",
        headers=headers,
        json={"body": hex_body, "encoding": "hex"},
    ).json()
    assert raw_preview["endian_guard"]["trap_detected"] is True


def test_mainline_oneshot_and_chunk_feed_accept_canonical_frame(authed):
    client, headers = authed
    frame = build_sample()
    hex_body = frame.hex()

    # 整包一次写入（主链路）：规范大端 → 正确记录，无诱饵。
    oneshot = client.post(
        "/api/fence/ingest/oneshot",
        headers=headers,
        json={"session_code": SESSION, "body": hex_body, "encoding": "hex"},
    )
    assert oneshot.status_code == 200, oneshot.text
    body = oneshot.json()
    assert body["ok"] is True
    assert body["records"][0]["record_id"] == RIGHT_RECORD_ID

    records = client.get(f"/api/fence/records?session_code={SESSION}", headers=headers).json()
    ids = {r["record_id"] for r in records}
    assert RIGHT_RECORD_ID in ids
    assert WRONG_RECORD_ID not in ids

    # 流式追加：在 TLV 头内/值区内多处切分重放同一帧，最终等价落正式册。
    # （恰好切在第 5 字节容器头边界属于切口 12 的半标签机理，不在本刀范围。）
    from backend.bytefence.codec.frame import split_arbitrary

    stream_id = "endian06-chunk"
    parts = split_arbitrary(frame, [7, 11, 267, 4096, 40000])
    last = None
    for part in parts:
        resp = client.post(
            "/api/fence/ingest/chunk",
            headers=headers,
            json={"session_code": SESSION, "stream_id": stream_id, "body": part.hex(), "encoding": "hex"},
        )
        assert resp.status_code == 200, resp.text
        last = resp.json()
    assert last["frames_ok"] >= 1
    records2 = client.get(f"/api/fence/records?session_code={SESSION}", headers=headers).json()
    assert any(r["record_id"] == RIGHT_RECORD_ID and r["session_code"] == SESSION for r in records2)
    assert not any(r["record_id"] == WRONG_RECORD_ID for r in records2)


def test_bad_hex_returns_400(authed):
    client, headers = authed
    resp = client.post(
        "/api/fence/codec/endian-len/trap",
        headers=headers,
        json={"session_code": SESSION, "hex_body": "zzzz"},
    )
    assert resp.status_code == 400


def test_endian_state_requires_auth(client):
    resp = client.get(f"/api/fence/codec/endian-len/state?session_code={SESSION}")
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# 并发争用：两路同样本不同端序解读不得双成
# ---------------------------------------------------------------------------


def test_concurrent_trigger_and_adjudicate_single_outcome(tmp_path, monkeypatch):
    monkeypatch.setenv("BYTEFENCE_DB", str(tmp_path / "endian-race.sqlite"))
    from backend.bytefence.app import bootstrap
    from backend.bytefence.db import session
    from backend.bytefence.codec.endian_len_trap import adjudicate_endian, trap_endian_len

    bootstrap()
    hex_body = build_sample().hex()
    errors: list[Exception] = []

    def trigger(_idx):
        try:
            with session() as conn:
                return trap_endian_len(
                    conn, SESSION, hex_body, operator="race", action="trigger"
                )
        except Exception as exc:  # pragma: no cover - 失败路径收集
            errors.append(exc)
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        triggers = list(pool.map(trigger, range(8)))

    assert not errors, errors
    assert all(t is not None and t["trap_detected"] for t in triggers)
    case_ids = {t["case_id"] for t in triggers}
    assert len(case_ids) == 1

    case_id = triggers[0]["case_id"]

    def adjudicate(_idx):
        try:
            with session() as conn:
                return adjudicate_endian(
                    conn, SESSION, operator="race", case_id=case_id, decision="canonical-be"
                )
        except Exception as exc:  # pragma: no cover
            errors.append(exc)
            return None

    with ThreadPoolExecutor(max_workers=6) as pool:
        rulings = list(pool.map(adjudicate, range(6)))

    assert not errors, errors
    assert all(r is not None and r["status"] == "adjudicated" for r in rulings)

    with session() as conn:
        cases = conn.execute(
            "SELECT COUNT(*) AS c FROM endian_trap_cases WHERE session_code=?", (SESSION,)
        ).fetchone()["c"]
        drafts = conn.execute(
            "SELECT COUNT(*) AS c FROM isolated_drafts WHERE session_code=? AND reason=?",
            (SESSION, REASON),
        ).fetchone()["c"]
        windows = conn.execute(
            "SELECT COUNT(*) AS c FROM endian_confirm_window WHERE session_code=? AND status='confirmed'",
            (SESSION,),
        ).fetchone()["c"]
        right_rows = conn.execute(
            "SELECT COUNT(*) AS c FROM official_records WHERE session_code=? AND record_id=?",
            (SESSION, RIGHT_RECORD_ID),
        ).fetchone()["c"]
        wrong_rows = conn.execute(
            "SELECT COUNT(*) AS c FROM official_records WHERE session_code=? AND record_id=?",
            (SESSION, WRONG_RECORD_ID),
        ).fetchone()["c"]

    assert cases == 1
    assert drafts == 1
    assert windows == 1
    assert right_rows == 1
    assert wrong_rows == 0
    # 至少一个裁定者是新写入，其余幂等回传。
    assert sum(1 for r in rulings if r["admission"] == "new") == 1
    assert sum(1 for r in rulings if r["admission"] == "existing") == 5
