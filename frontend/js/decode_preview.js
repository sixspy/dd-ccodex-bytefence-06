import { bytesText, hexPreview } from "./format.js";
import { request } from "./api.js";

export const DecodePreview = {
  props: {
    preview: { type: Object, default: null },
    chunkBody: { type: String, default: "" },
    encoding: { type: String, default: "hex" },
    sessionCode: { type: String, default: "" },
  },
  emits: ["run-preview", "oneshot", "endian-resolved"],
  data() {
    return {
      endian: null,
      endianBusy: false,
      endianError: "",
    };
  },
  computed: {
    guard() {
      return (this.preview && this.preview.endian_guard) || null;
    },
    endianBlocked() {
      return !!(this.endian && this.endian.trap_detected);
    },
    adjudicated() {
      return this.endian && this.endian.status === "adjudicated";
    },
  },
  methods: {
    bytesText,
    hexPreview,
    token() {
      return sessionStorage.getItem("fence_token") || "";
    },
    emitPreview() {
      this.$emit("run-preview");
    },
    emitOneshot() {
      this.$emit("oneshot");
    },
    async endianProbe() {
      if (!this.sessionCode) {
        this.endianError = "请先在顶部选择解码会话";
        return;
      }
      if (!this.chunkBody) {
        this.endianError = "请先在样本投喂台载入 SMP-ENDIAN-LEN-06 或粘贴样本正文";
        return;
      }
      this.endianBusy = true;
      this.endianError = "";
      try {
        this.endian = await request("/api/fence/codec/endian-len/trap", {
          method: "POST",
          token: this.token(),
          body: {
            session_code: this.sessionCode,
            hex_body: this.chunkBody,
            action: "trigger",
          },
        });
      } catch (err) {
        this.endianError = err.message;
      } finally {
        this.endianBusy = false;
      }
    },
    async endianAdjudicate() {
      if (!this.sessionCode) {
        this.endianError = "请先在顶部选择解码会话";
        return;
      }
      this.endianBusy = true;
      this.endianError = "";
      try {
        const res = await request("/api/fence/codec/endian-len/adjudicate", {
          method: "POST",
          token: this.token(),
          body: {
            session_code: this.sessionCode,
            case_id: this.endian ? this.endian.case_id : null,
            hex_body: this.chunkBody || "",
            decision: "canonical-be",
          },
        });
        // 裁定回包与探测回包形状不同：合并保留双端读法/长度域等探测视图，
        // 裁定字段（status/admitted/timing/growth）覆盖同名字段。
        this.endian = { ...(this.endian || {}), ...res };
        this.$emit("endian-resolved");
      } catch (err) {
        this.endianError = err.message;
      } finally {
        this.endianBusy = false;
      }
    },
    fmtMs(n) {
      return Number(n || 0).toFixed(2) + " ms";
    },
    shortFp(fp) {
      return fp ? String(fp).slice(0, 12) + "…" : "—";
    },
  },
  template: `
    <section class="desk-panel">
      <header class="panel-head">
        <h2>解码预览</h2>
        <p>先预览 TLV 树与提取记录，再决定整包写入或继续流式投喂。</p>
      </header>
      <div class="preview-actions">
        <button type="button" @click="emitPreview">刷新预览</button>
        <button type="button" class="ghost" @click="emitOneshot">整包一次写入</button>
        <span class="num">正文 {{ hexPreview(chunkBody, 64) }}</span>
      </div>

      <div v-if="guard && guard.trap_detected" class="endian-guard-banner">
        <strong>端序陷阱已识别（{{ guard.trap_kind }}）</strong>
        <span>长度域 {{ guard.length_field && guard.length_field.hex }}：大端读 {{ guard.length_field && guard.length_field.be }}、小端读 {{ guard.length_field && guard.length_field.le }}；
        规范大端记录 {{ (guard.canonical_record_ids || []).join(", ") || "—" }}，
        小端误读候选 {{ (guard.misread_record_ids || []).join(", ") || "—" }} 已拦截，不渲染为合法完整帧。</span>
      </div>

      <div v-if="preview" class="preview-body">
        <p v-if="!preview.ok" class="reject-line">拒解：{{ preview.reason }}（{{ bytesText(preview.byte_len || preview.raw_len) }}）</p>
        <template v-else>
          <p>版本 {{ preview.version }} · TLV {{ preview.tlv_count }} · 记录 {{ (preview.records || []).length }}</p>
          <ul class="tree-list">
            <li v-for="(node, idx) in preview.tree || []" :key="idx">
              <span class="num">{{ node.label }}</span> len={{ node.len }}
              <pre v-if="node.json" class="json-block">{{ JSON.stringify(node.json, null, 2) }}</pre>
            </li>
          </ul>
        </template>
      </div>
      <p v-else class="muted">尚无预览结果</p>

      <section class="endian-panel" aria-label="bytefence-06 端序长度裁定窗">
        <header class="endian-head">
          <h3>端序长度裁定窗 · bytefence-06（SMP-ENDIAN-LEN-06）</h3>
          <span class="policy-chip">当班口径：隔离草稿 + 裁定入册（路径乙）</span>
        </header>
        <p class="endian-policy">{{ endian ? endian.policy_text : "同一截长度字节按另一种端序去读时，小端误读候选只进隔离草稿；裁定前确认窗与正式册零增，裁定后只留规范大端结果。" }}</p>
        <div class="endian-actions">
          <button type="button" class="endian-btn" :disabled="endianBusy" @click="endianProbe">
            {{ endianBusy ? "探测中…" : "① 探测端序误读并隔离" }}
          </button>
          <button type="button" class="endian-btn primary" :disabled="endianBusy || !endianBlocked || adjudicated" @click="endianAdjudicate">
            {{ adjudicated ? "已裁定·大端结果在册" : "② 裁定采用正确大端结果入册" }}
          </button>
        </div>
        <p v-if="endianError" class="login-error">{{ endianError }}</p>

        <div v-if="endian" class="endian-result">
          <div class="endian-verdict" :class="adjudicated ? 'is-ok' : (endianBlocked ? 'is-block' : 'is-plain')">
            <span class="verdict-dot"></span>
            <template v-if="adjudicated">
              已裁定：{{ endian.ruling }} · 入册 {{ (endian.admitted.record_ids || []).join(", ") }}
              （{{ endian.admission === "new" ? "新写入" : "幂等回传" }}）
            </template>
            <template v-else-if="endianBlocked">
              误读已拦截（{{ endian.trap_kind }}）：确认窗增长 +{{ endian.growth.window }}、正式册增长 +{{ endian.growth.official }}
              、隔离草稿 +{{ endian.growth.isolated }}（草稿 #{{ endian.isolated ? endian.isolated.draft_id : "—" }}）
            </template>
            <template v-else>未发现端序陷阱（{{ endian.detail }}）</template>
          </div>

          <div class="endian-dual">
            <div class="endian-read canonical">
              <h4>规范读法 · 大端 BE</h4>
              <p class="num">len = {{ endian.length_field ? endian.length_field.be : "—" }}（字段 {{ endian.length_field ? endian.length_field.hex : "—" }}）</p>
              <p>结果：{{ (endian.canonical && endian.canonical.ok) ? "合法完整帧" : "见裁定结果" }}</p>
              <ul>
                <li v-for="rid in (endian.canonical && endian.canonical.record_ids) || endian.admitted.record_ids || []" :key="'be-' + rid" class="rec-ok">{{ rid }}</li>
              </ul>
            </div>
            <div class="endian-read misread">
              <h4>误读读法 · 小端 LE（已禁并入）</h4>
              <p class="num">len = {{ endian.length_field ? endian.length_field.le : "—" }}（同一字段反序）</p>
              <p>停点：{{ (endian.misread && endian.misread.stop) || "—" }} · 候选已拦截</p>
              <ul>
                <li v-for="rid in (endian.misread && endian.misread.record_ids) || []" :key="'le-' + rid" class="rec-bad">{{ rid }}（诱饵，不入册）</li>
                <li v-if="!(endian.misread && endian.misread.record_ids && endian.misread.record_ids.length)" class="muted">无候选记录</li>
              </ul>
            </div>
          </div>

          <table class="surface-table" v-if="endian.baseline">
            <thead><tr><th>账实面</th><th>触发前基线</th><th>当前</th><th>增长</th></tr></thead>
            <tbody>
              <tr><td>确认窗（confirmed）</td><td class="num">{{ endian.baseline.window_confirmed }}</td><td class="num">{{ (endian.after || {}).window_confirmed }}</td><td class="num delta-zero">+{{ endian.growth.window }}</td></tr>
              <tr><td>正式记录册</td><td class="num">{{ endian.baseline.official }}</td><td class="num">{{ (endian.after || {}).official }}</td><td class="num" :class="endian.growth.official === 0 ? 'delta-zero' : 'delta-hot'">+{{ endian.growth.official }}</td></tr>
              <tr><td>隔离草稿台</td><td class="num">{{ endian.baseline.isolated }}</td><td class="num">{{ (endian.after || {}).isolated }}</td><td class="num delta-warn">+{{ endian.growth.isolated }}</td></tr>
            </tbody>
          </table>

          <div v-if="endian.timing" class="endian-timing">
            <span>评估耗时 <b class="num">{{ fmtMs(endian.timing.decode_ms) }}</b> / 预算 {{ endian.timing.budget_ms }} ms</span>
            <span :class="endian.timing.within_budget ? 'tag-ok' : 'tag-bad'">{{ endian.timing.within_budget ? "耗时达标" : "超时" }}</span>
            <span v-if="endian.equivalence">等价指纹 <b class="num">{{ shortFp(endian.equivalence.fingerprint) }}</b> · 重放 {{ endian.equivalence.replay_count || 0 }} 次</span>
          </div>
          <p class="endian-detail muted">{{ endian.detail }}</p>
        </div>
        <p v-else class="muted">尚未运行端序探测。可先到「样本投喂台」点选 SMP-ENDIAN-LEN-06 载入完整样本，再回到本页操作。</p>
      </section>
    </section>
  `,
};
