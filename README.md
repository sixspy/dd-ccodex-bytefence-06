# 畸形字节流对抗编解码台（bytefence）

## 所属领域与场景

- **所属领域：系统与存储**
- **子方向：畸形字节流对抗编解码**
- **产品：嵌套 TLV 容器 BF02 的投喂/解码/正式册/隔离草稿/内存稳定看板**
- **正交说明：与 `projects/42-siloflux`（筒仓探头分片）不同机理，不考仓温/切流**

## 一键起环境

```bash
cd projects/43-bytefence
docker compose up -d --build
```

浏览器访问 `http://127.0.0.1:14716` ，工号 **fence01** / 口令 **fence01**。

本地开发（推荐跑题反馈）：

```bash
cd projects/43-bytefence
pip install -r requirements.txt
set BYTEFENCE_DB=data/bytefence.sqlite
uvicorn backend.bytefence.app:app --reload --port 14711
python -m pytest
```

环境变量 `BYTEFENCE_DB` 默认本地 `data/bytefence.sqlite`；Compose 内为 `/data/bytefence.sqlite`。

## 页面

| 页面 | 说明 |
| --- | --- |
| 登录 | 编解码值班登录 |
| 样本投喂台 | 十六进制/Base64 样本追加投喂与目录夹具 |
| 解码预览 | TLV 树预览与整包一次写入 |
| 正式记录册 | 解码成功的正式业务记录 |
| 隔离草稿台 | 畸形样本拒写后的隔离痕迹 |
| 内存与稳定看板 | 解码堆、尖峰、首包与齐套绿 |

## 容器格式（BF02）

字节序均为大端（BE）：

| 偏移 | 长度 | 含义 |
| --- | ---: | --- |
| 0 | 4 | 魔数 ASCII `BF02` |
| 4 | 1 | `version` 版本号 |
| 5 | … | TLV 序列：`tag` u16、`len` u32、value 字节 |

可选标签：`0x0001` 载荷 JSON、`0x0002` 嵌套容器、`0x0003` deflate 包裹、`0x0004` 字典项、`0x0005` 字典引用（u16 id）、`0x0006` 前一值 CRC32、`0x0007` 对齐填充。

投喂：`POST /api/fence/ingest/chunk`，字段 `session_code`、`stream_id`、`body`（hex/base64）、`encoding`。合法帧写入 `official_records`；基础畸形拒收并记隔离/拒收，**进程不崩**（主链路已实现浅树解析与结构化拒写）。

## 主接口

- `GET /api/fence/health`
- `POST /api/fence/session/enter` / `leave`
- `GET /api/fence/samples`、`/sessions`、`/records`、`/isolated`、`/buffers`
- `POST /api/fence/ingest/chunk`、`/ingest/oneshot`、`/decode/preview`
- `GET /api/fence/perf/snapshot`

十五个切口见 [CUTS.md](./CUTS.md)。

## 种子

`fixtures/`：≥5 样本夹具（合法 + 多种畸形）、≥2 路解码会话、正式记录、隔离草稿、半包缓冲与内存快照种子行。

## 切口 6 · bytefence-06（SMP-ENDIAN-LEN-06）已接通

**当班口径（唯一，路径乙 · 隔离草稿 + 显式裁定，不与路径甲混用）**：BF02 长度域规范端序恒为大端；同一截长度字节被按小端另读得到的候选一律判为端序陷阱——触发时误读意图写入 `isolated_drafts` 与 `endian_trap_cases` 台账，裁定前 `endian_confirm_window`（确认窗）与 `official_records`（正式册）零增；值班员显式裁定 `canonical-be` 后，只把规范大端结果按帧指纹幂等写入确认窗与正式册，小端诱饵 `REC-ENDIAN-LE-06` 永不入册。

- 固定样本 `SMP-ENDIAN-LEN-06` 由 `codec/endian_len_trap.py::build_endian_trap_sample()` 生成并灌入样本目录：长度域 `00010000` 同一截字节 BE=65536 得正确帧 `REC-ENDIAN-06`，LE=256 错位拼出诱饵 `REC-ENDIAN-LE-06`。
- 接口：`POST /api/fence/codec/endian-len/trap`（`action=trigger|adjudicate|replay`）、`POST /api/fence/codec/endian-len/adjudicate`、`GET /api/fence/codec/endian-len/state`；通用 `/decode/preview` 响应附 `endian_guard`，预览只渲染规范大端树。
- 并发安全：进程内锁 + `endian_trap_cases(session,frame_sha256)` / `endian_confirm_window(session,frame_sha256)` 唯一约束 + 条件状态认领，两路同样本不同端序解读争用只成一单。
- 多目标：重放结果以规范记录 sha256 指纹判等价，单次评估预算 `250ms`（实测约 0.2–1.2ms），重放日志落 `endian_replay_log`。
- 验收：`pytest tests/test_endian_cut06.py`（14 项，含三面零增、裁定幂等、30 次重放等价限时、10+8 路并发争用）；全量 `pytest` 28 项全绿；另经真实 uvicorn 59 项 HTTP 剧本与 jsdom+真实 Vue 组件 21 项页面走查。
- 页面入口：样本投喂台点选 `SMP-ENDIAN-LEN-06` 载入 → 解码预览页「端序长度裁定窗」①探测隔离 → ②裁定入册；正式记录册/隔离草稿台/内存与稳定看板同账刷新。