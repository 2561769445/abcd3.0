<template>
  <div class="page">
    <h2 class="page-title">系统设置</h2>
    <div class="card" style="max-width:720px;padding:24px">
      <h3 style="color:#00d4aa;font-size:15px;margin-bottom:6px">🔔 通知推送(企业微信 / 钉钉机器人)</h3>
      <p style="color:var(--muted);font-size:12px;margin-bottom:16px">
        高危/严重漏洞实时推送(10分钟防抖合并) + 任务完成通知。填群机器人的 Webhook 地址,保存即生效无需重启;留空=关闭推送。
      </p>
      <el-form label-width="90px">
        <el-form-item label="Webhook">
          <el-input v-model="wh" placeholder="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=xxx 或 https://oapi.dingtalk.com/robot/send?access_token=xxx" clearable />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="saving" @click="save">保存</el-button>
          <el-button :loading="testing" @click="test">发送测试消息</el-button>
        </el-form-item>
      </el-form>
      <h3 style="color:#00d4aa;font-size:15px;margin:28px 0 6px">🗺️ 资产测绘引擎 Key(节点共用)</h3>
      <p style="color:var(--muted);font-size:12px;margin-bottom:16px">
        保存后全节点即配即用(执行任务时自动拉取)。扫描目标含域名时, 自动调用 Hunter+Fofa 收集资产补全子域名 — 正好补上砍掉子域爆破后的缺口。
      </p>
      <el-form label-width="110px">
        <el-form-item label="Hunter(鹰图)">
          <div style="display:flex;gap:8px;width:100%">
            <el-input v-model="form.hunter_key" placeholder="鹰图平台 https://hunter.qianxin.com 的 API Key" clearable />
            <el-button size="small" :loading="tk==='hunter'" @click="tk && tk==='hunter' ? null : testKey('hunter')">验证</el-button>
          </div>
        </el-form-item>
        <el-form-item label="FOFA">
          <div style="display:flex;gap:8px;width:100%">
            <el-input v-model="form.fofa_key" placeholder="格式: 邮箱:key (如 xxx@qq.com:abcdef)" clearable />
            <el-button size="small" :loading="tk==='fofa'" @click="testKey('fofa')">验证</el-button>
          </div>
        </el-form-item>
        <el-form-item label="Quake(360)">
          <div style="display:flex;gap:8px;width:100%">
            <el-input v-model="form.quake_key" placeholder="Quake API Key" clearable />
            <el-button size="small" :loading="tk==='quake'" @click="testKey('quake')">验证</el-button>
          </div>
        </el-form-item>
        <el-form-item label="POC自动分发">
          <el-switch v-model="form.poc_auto_deploy" />
          <span style="margin-left:8px;color:var(--muted);font-size:12px">POC/映射入库后1分钟自动推送到全部在线节点(关掉则手动点分发)</span>
        </el-form-item>
        <el-form-item label="GitHub代理">
          <el-input v-model="form.github_proxy" placeholder="如 https://ghproxy.net/ 留空=直连" clearable style="max-width:340px" />
        </el-form-item>
        <el-form-item label="master地址">
          <el-input v-model="form.master_url" placeholder="节点curl下载POC包用的地址, 如 http://36.134.185.96:6379" clearable style="max-width:340px" />
        </el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="saving" @click="save">保存全部</el-button>
        </el-form-item>
        <div v-if="keyResult" class="mono" style="font-size:12px;color:#67e8f9;margin:-6px 0 8px">{{ keyResult }}</div>
      </el-form>
      <h3 style="color:#00d4aa;font-size:15px;margin:28px 0 6px">🤖 AI智能更新(大模型自动收集POC)</h3>
      <p style="color:var(--muted);font-size:12px;margin-bottom:16px">
        配置任意 OpenAI 兼容大模型接口, 由 AI 自动分析 POC 库覆盖缺口并收集新漏洞 POC 入库分发。保存后即生效; 点「AI智能更新」立即跑一轮, 进度与日志实时展示。
      </p>
      <el-form label-width="110px">
        <el-form-item label="API地址">
          <el-input v-model="aiForm.ai_api_url" placeholder="https://open.bigmodel.cn/api/paas/v4 或其他OpenAI兼容地址" clearable />
        </el-form-item>
        <el-form-item label="API Key">
          <el-input v-model="aiForm.ai_api_key" type="password" show-password placeholder="大模型平台申请的 API Key" clearable />
        </el-form-item>
        <el-form-item label="模型名">
          <el-input v-model="aiForm.ai_model" placeholder="glm-4.7-flash" clearable style="max-width:340px" />
        </el-form-item>
        <el-form-item label="更新间隔(小时)">
          <div style="display:flex;align-items:center;gap:8px;width:100%">
            <el-input-number v-model="aiHours" :min="0" :max="8760" :step="1" controls-position="right" style="width:140px" />
            <span style="color:var(--muted);font-size:12px">设为0关闭自动更新;大于0则每N小时自动AI收集一次</span>
          </div>
        </el-form-item>
        <el-form-item label="立即更新">
          <el-button type="success" class="glow-btn" :loading="aiStarting" :disabled="aiRunning" @click="startAI">
            {{ aiRunning ? 'AI更新运行中…' : '🤖 AI智能更新' }}
          </el-button>
          <el-button :loading="aiTesting" @click="testAI">测试连通</el-button>
        </el-form-item>
      </el-form>
      <p style="color:var(--muted);font-size:11px;margin:0 0 10px">提示: 清空任一 AI 配置输入框(地址 / Key / 模型名 / 间隔)后点「保存全部」即可清除该配置。</p>
      <div v-if="aiRunning || aiProgress > 0" style="display:flex;align-items:center;gap:12px;margin:2px 0 10px">
        <el-progress :percentage="aiProgress" :stroke-width="14" striped :striped-flow="aiRunning" :status="aiFailed ? 'exception' : undefined" style="flex:1" />
        <span class="mono" :style="(aiFailed ? 'color:#f87171' : 'color:#00d4aa') + ';min-width:110px;text-align:right'">{{ aiStep || '等待中' }}</span>
      </div>
      <div ref="logBox" class="mono" style="background:#0b0f14;border:1px solid var(--line);border-radius:6px;height:200px;overflow-y:auto;padding:10px;color:#7ee787;line-height:1.6">
        <div v-if="!aiLog.length" style="color:#4b5f7a">日志区 — 启动AI智能更新后实时输出…</div>
        <div v-for="(l, i) in aiLog" :key="i" style="white-space:pre-wrap;word-break:break-all">{{ l }}</div>
      </div>
      <div v-if="lastReport" style="margin-top:14px">
        <h4 style="color:#00d4aa;font-size:13px;margin:0 0 8px">📄 最近一次AI更新报告</h4>
        <pre class="mono" style="background:var(--bg-input);border:1px solid var(--line);border-radius:6px;padding:12px;margin:0;max-height:320px;overflow-y:auto;white-space:pre-wrap;word-break:break-all;color:#cbd5e1">{{ lastReport }}</pre>
      </div>
      <h3 style="color:#00d4aa;font-size:15px;margin:28px 0 6px">🔑 修改登录密码</h3>
      <p style="color:var(--muted);font-size:12px;margin-bottom:16px">改完立即生效且持久化(重启不丢), 无需改配置文件。</p>
      <el-form label-width="90px" style="max-width:420px">
        <el-form-item label="旧密码"><el-input v-model="pw.old" type="password" show-password /></el-form-item>
        <el-form-item label="新密码"><el-input v-model="pw.new1" type="password" show-password placeholder="至少6位" /></el-form-item>
        <el-form-item label="确认新密码"><el-input v-model="pw.new2" type="password" show-password /></el-form-item>
        <el-form-item>
          <el-button type="primary" :loading="changing" @click="changePw">修改密码</el-button>
        </el-form-item>
      </el-form>
            <el-alert type="info" :closable="false" style="margin-top:8px"
        title="机器人配置指引"
        description="企业微信: 群设置→添加群机器人→复制Webhook地址(markdown类型)。钉钉: 群设置→智能群助手→自定义机器人→安全设置选'自定义关键词'填 ABCD 或加IP白名单。" />
    </div>
  </div>
</template>
<script setup>
import { ref, reactive, onMounted, onUnmounted, watch, nextTick } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '../api'
const wh = ref(''), saving = ref(false), testing = ref(false)
const form = reactive({ hunter_key: '', fofa_key: '', quake_key: '', poc_auto_deploy: true, poc_auto_general: false, github_proxy: '', master_url: '' })

// ── AI智能更新 ────────────────────────────────────────────────
const aiForm = reactive({ ai_api_url: '', ai_api_key: '', ai_model: '' })
const aiHours = ref(0)
const aiTesting = ref(false), aiStarting = ref(false)
const aiRunning = ref(false), aiFailed = ref(false), aiStep = ref(''), aiProgress = ref(0)
const aiLog = ref([]), lastReport = ref('')
const logBox = ref(null)
let aiTimer = null

async function loadSettings() {
  try {
    const r = await api.get('/settings')
    wh.value = r.webhook_url || ''
    form.hunter_key = r.hunter_key || ''
    form.fofa_key = r.fofa_key || ''
    form.quake_key = r.quake_key || ''
    form.poc_auto_deploy = r.poc_auto_deploy !== '0'
    form.poc_auto_general = r.poc_auto_general === '1'
    form.github_proxy = r.github_proxy || ''
    form.master_url = r.master_url || ''
    aiForm.ai_api_url = r.ai_api_url || ''
    aiForm.ai_api_key = r.ai_api_key || ''
    aiForm.ai_model = r.ai_model || ''
    aiHours.value = parseInt(r.ai_update_hours) || 0
  } catch {}
}
onMounted(() => { loadSettings(); pollAI(false) })
onUnmounted(stopPoll)

// 空值 → __CLEAR__(后端契约: 识别后写空串, 实现 AI 配置可清除)
function clearOrVal(v) { return v === '' ? '__CLEAR__' : v }

async function save() {
  saving.value = true
  try {
    await api.put('/settings', {
      webhook_url: wh.value.trim(),
      ...form,
      poc_auto_deploy: form.poc_auto_deploy ? '1' : '0',
      poc_auto_general: form.poc_auto_general ? '1' : '0',
      ai_api_url: clearOrVal(aiForm.ai_api_url.trim()),
      ai_api_key: clearOrVal(aiForm.ai_api_key.trim()),
      ai_model: clearOrVal(aiForm.ai_model.trim()),
      ai_update_hours: (aiHours.value == null || aiHours.value === '') ? '__CLEAR__' : String(aiHours.value)
    })
    ElMessage.success('已保存, 全节点即配即用')
  } catch { ElMessage.error('保存失败') } finally { saving.value = false }
}

// ── AI智能更新: 测试连通 / 启动 / 轮询 ────────────────────────
async function testAI() {
  aiTesting.value = true
  try {
    // 只测不落库: 当前表单配置随 body 直传, 保存需用户手动点「保存全部」
    const r = await api.post('/ai-update/test', {
      ai_api_url: aiForm.ai_api_url.trim(),
      ai_api_key: aiForm.ai_api_key.trim(),
      ai_model: aiForm.ai_model.trim()
    }, { timeout: 30000 })
    if (r && r.ok) ElMessage.success('连通正常: ' + (r.reply || 'OK') + ' (仅测试未保存, 保存后才生效)')
    else ElMessage.error((r && r.error) || '测试失败, 请检查API地址/Key/模型名')
  } catch (e) {
    ElMessage.error(e?.response?.data?.error || '测试失败, 请检查API地址/Key/模型名')
  } finally { aiTesting.value = false }
}

async function startAI() {
  aiStarting.value = true
  try {
    await save()
    const r = await api.post('/ai-update/start')
    if (r && r.ok) {
      aiRunning.value = true
      aiFailed.value = false
      aiStep.value = '启动中'
      aiProgress.value = 0
      aiLog.value = []
      lastReport.value = ''
      stopPoll()
      aiTimer = setInterval(() => pollAI(true), 3000)
      pollAI(true)
      ElMessage.success('AI智能更新已启动')
    } else {
      ElMessage.error((r && r.error) || '启动失败')
    }
  } catch (e) {
    ElMessage.error(e?.response?.data?.error || '启动失败')
  } finally { aiStarting.value = false }
}

function stopPoll() {
  if (aiTimer) { clearInterval(aiTimer); aiTimer = null }
}

function applyProgress(r) {
  aiRunning.value = !!r.running
  aiFailed.value = false
  if (r.step) aiStep.value = r.step
  if (typeof r.progress === 'number') aiProgress.value = Math.max(0, Math.min(100, Math.round(r.progress)))
  if (Array.isArray(r.log) && r.log.length) aiLog.value = r.log
}

// isTick=true 表示由轮询定时器/启动流程调用(运行结束要收尾); false 表示页面刚打开的静默探测
async function pollAI(isTick) {
  let r
  try { r = await api.get('/ai-update/progress') } catch { return }
  if (r && r.running) {
    applyProgress(r)
    if (!aiTimer) aiTimer = setInterval(() => pollAI(true), 3000)
    return
  }
  const wasRunning = aiRunning.value || !!isTick
  stopPoll()
  aiRunning.value = false
  if (r && r.status === 'failed') { // 失败行: 明确报错, 不误报"已完成"
    if (Array.isArray(r.log) && r.log.length) aiLog.value = r.log
    aiFailed.value = true // 进度条置为异常态(红), 不再呈"进行中"
    if (wasRunning) {
      aiStep.value = '失败'
      ElMessage.error('AI智能更新失败: ' + ((r && r.msg) || '未知原因'))
    }
    return
  }
  if (r && r.report) {
    const firstShow = r.report !== lastReport.value
    lastReport.value = r.report
    aiFailed.value = false
    if (Array.isArray(r.log) && r.log.length) aiLog.value = r.log
    if (wasRunning) {
      aiProgress.value = 100
      aiStep.value = '已完成'
      ElMessage.success('AI智能更新已完成')
      loadSettings()
    } else {
      aiProgress.value = Math.max(aiProgress.value, 100)
      aiStep.value = aiStep.value || '上次更新已完成'
    }
    if (firstShow && isTick && logBox.value) logBox.value.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
  } else if (wasRunning) {
    aiStep.value = '已结束'
    loadSettings()
  }
}

// 日志自动滚到底
watch(() => aiLog.value.length, async () => {
  await nextTick()
  if (logBox.value) logBox.value.scrollTop = logBox.value.scrollHeight
})
const tk = ref(''), keyResult = ref('')
const pw = reactive({ old: '', new1: '', new2: '' }), changing = ref(false)
async function changePw() {
  if (!pw.old || pw.new1.length < 6) return ElMessage.warning('旧密码必填, 新密码至少6位')
  if (pw.new1 !== pw.new2) return ElMessage.warning('两次新密码不一致')
  changing.value = true
  try {
    const r = await api.post('/settings/password', { old_pass: pw.old, new_pass: pw.new1 })
    ElMessage.success(r.note || '修改成功, 请用新密码重新登录')
    pw.old = pw.new1 = pw.new2 = ''
  } catch (e) { ElMessage.error(e?.response?.data?.error || '修改失败') } finally { changing.value = false }
}
async function testKey(engine) {
  tk.value = engine
  try {
    await save()
    const r = await api.post('/settings/map-test', { engine }, { timeout: 20000 })
    keyResult.value = (engine.toUpperCase()) + ': ' + (r.ok ? '✅ ' : '❌ ') + r.msg
    ElMessage[r.ok ? 'success' : 'warning'](engine.toUpperCase() + ' ' + r.msg)
  } catch (e) {
    keyResult.value = engine + ': ' + (e?.response?.data?.error || '请求失败')
    ElMessage.error(keyResult.value)
  } finally { tk.value = '' }
}
async function test() {
  testing.value = true
  try {
    await save()
    const r = await api.post('/settings/webhook-test', {}, { timeout: 15000 })
    ElMessage.success(r.note || '已发送')
  } catch (e) { ElMessage.error(e?.response?.data?.error || '测试失败') } finally { testing.value = false }
}
</script>
