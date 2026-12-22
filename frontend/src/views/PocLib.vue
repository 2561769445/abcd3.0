<template>
  <div class="page">
    <h2 class="page-title">漏洞库管理</h2>
    <el-tabs v-model="tab">
      <!-- ============ Tab1: POC 库 ============ -->
      <el-tab-pane label="POC 库" name="list">
        <div class="toolbar">
          <el-input v-model="q.search" placeholder="搜索 名称 / 模板ID / tags" clearable style="width:230px" @keyup.enter="load" />
          <el-select v-model="q.poc_type" placeholder="类型" clearable style="width:110px" @change="load">
            <el-option value="nuclei" label="nuclei" /><el-option value="xray" label="xray" /><el-option value="other" label="other" />
          </el-select>
          <el-select v-model="q.severity" placeholder="等级" clearable style="width:110px" @change="load">
            <el-option v-for="s in ['critical','high','medium','low','info']" :key="s" :value="s" :label="s" />
          </el-select>
          <el-select v-model="q.source" placeholder="来源" clearable filterable style="width:150px" @change="load">
            <el-option v-for="s in sourceOptions" :key="s" :value="s" :label="s" />
          </el-select>
          <el-select v-model="q.mapped" placeholder="映射状态" clearable style="width:120px" @change="load">
            <el-option value="1" label="已映射" /><el-option value="0" label="未映射(不会跑)" />
          </el-select>
          <el-button type="primary" @click="load">查询</el-button>
          <el-button type="success" plain @click="dlg = true">添加 POC</el-button>
          <el-upload :show-file-list="false" :auto-upload="true" :http-request="uploadPocs" accept=".yaml,.yml" style="display:inline-block">
            <el-button size="default" type="success" plain :loading="uploading">批量上传</el-button>
          </el-upload>
          <el-button type="warning" plain :loading="deduping" @click="dedupe">一键去重</el-button>
          <el-button type="danger" plain :loading="automapping" @click="automap">自动挂指纹</el-button>
          <span class="count-tip">共 {{ total }} 条 · 启用 {{ stats.enabled || 0 }} · <b style="color:#34d399">已映射 {{ stats.mapped || 0 }}</b>
            <template v-if="stats.unmapped > 0"> / <b style="color:#f87171">未映射 {{ stats.unmapped }}</b>(引擎不会跑, 点自动挂指纹)</template>
            <template v-if="stats.by_severity">
              · 严重{{ stats.by_severity.critical || 0 }} / 高{{ stats.by_severity.high || 0 }}
            </template>
          </span>
        </div>
        <div class="card">
          <el-table :data="rows" size="small" :height="tableH" :fit="true" style="width:100%">
            <el-table-column prop="id" label="#" width="70" />
            <el-table-column label="文件名" min-width="240" show-overflow-tooltip>
              <template #default="{row}"><span class="mono" :style="row.enabled ? '' : 'opacity:.4'">{{ row.name }}</span></template>
            </el-table-column>
            <el-table-column label="类型" width="90">
              <template #default="{row}"><el-tag size="small" effect="plain" class="mono">{{ row.poc_type }}</el-tag></template>
            </el-table-column>
            <el-table-column label="模板ID" width="220" show-overflow-tooltip>
              <template #default="{row}"><span class="mono" style="font-size:11px">{{ row.template_id || '-' }}</span></template>
            </el-table-column>
            <el-table-column label="等级" width="90">
              <template #default="{row}">
                <span class="sev-tag" :style="sevStyle(row.severity)">{{ row.severity }}</span>
              </template>
            </el-table-column>
            <el-table-column label="映射" width="90">
              <template #default="{row}">
                <el-tag v-if="row.poc_type && row.poc_type.includes('workflow')" size="small" type="info" effect="plain">组合</el-tag>
                <el-tag v-else-if="mappedSet[row.template_id]" size="small" type="success" effect="dark">已挂</el-tag>
                <el-tag v-else size="small" type="danger" effect="plain">未挂</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="来源" width="120" show-overflow-tooltip>
              <template #default="{row}"><el-tag size="small" type="info" effect="plain">{{ row.source }}</el-tag></template>
            </el-table-column>
            <el-table-column label="启用" width="70">
              <template #default="{row}">
                <el-switch :model-value="row.enabled === 1" @change="v => toggle(row, v)" />
              </template>
            </el-table-column>
            <el-table-column label="大小" width="80">
              <template #default="{row}">{{ (row.size / 1024).toFixed(1) }}K</template>
            </el-table-column>
            <el-table-column label="更新时间" width="145"><template #default="{row}">{{ fmtTime(row.updated_at) }}</template></el-table-column>
            <el-table-column label="操作" width="150" fixed="right">
              <template #default="{row}">
                <el-button size="small" text type="primary" @click="view(row)">查看</el-button>
                <el-button size="small" text type="danger" @click="del(row)">删除</el-button>
              </template>
            </el-table-column>
          </el-table>
          <div style="display:flex;justify-content:flex-end;padding:10px 4px">
            <el-pagination v-model:current-page="page" :page-size="ps" :total="total" layout="total, prev, pager, next, jumper" @current-change="load" />
          </div>
        </div>
      </el-tab-pane>

      <!-- ============ Tab2: GitHub 源 ============ -->
      <el-tab-pane label="GitHub 更新源" name="sources">
        <div class="toolbar">
          <el-button type="primary" @click="srcDlg = true">添加源</el-button>
          <span class="count-tip">拉取时自动三层去重: 同内容跳过 / 同模板ID更新版本 / 全新入库</span>
        </div>
        <div class="card">
          <el-table :data="sources" size="small" :height="tableH - 60" :fit="true" style="width:100%">
            <el-table-column prop="id" label="#" width="50" />
            <el-table-column label="名称" min-width="120" show-overflow-tooltip>
              <template #default="{row}"><b>{{ row.name }}</b></template>
            </el-table-column>
            <el-table-column label="仓库 / 子目录" min-width="200" show-overflow-tooltip>
              <template #default="{row}">
                <div class="mono" style="font-size:11px;line-height:1.5">
                  <div>{{ row.repo_url }}</div>
                  <div style="color:#888">{{ row.sub_path ? '↳ ' + row.sub_path : '↳ 全部' }} · {{ row.branch || '默认分支' }}</div>
                  <div v-if="row.last_error" style="color:#f87171" :title="row.last_error">⚠ {{ row.last_error.slice(0, 60) }}</div>
                </div>
              </template>
            </el-table-column>
            <el-table-column label="同步" width="80">
              <template #default="{row}">
                <el-tag v-if="row.auto_sync" size="small" type="success">每{{ row.sync_hours }}h</el-tag>
                <el-tag v-else size="small" type="info" effect="plain">手动</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="上次拉取" min-width="170">
              <template #default="{row}">
                <div v-if="row.last_sync" style="line-height:1.5">
                  <div style="font-size:12px">{{ fmtTime(row.last_sync) }}</div>
                  <div style="font-size:11px;color:#34d399">+{{ row.last_added }}新 ~{{ row.last_updated }}更新 ={{ row.last_skipped }}跳过</div>
                </div>
                <span v-else style="color:#888">未拉取</span>
              </template>
            </el-table-column>
            <el-table-column label="操作" width="235" fixed="right">
              <template #default="{row}">
                <div style="display:inline-flex;gap:6px;align-items:center">
                  <el-button size="small" type="success" style="margin:0" :loading="pulling === row.id" @click="pull(row, false)">拉取</el-button>
                  <el-button size="small" type="warning" plain style="margin:0" @click="pull(row, true)">异步</el-button>
                  <el-button size="small" text type="primary" style="margin:0" @click="editSrc(row)">编辑</el-button>
                  <el-button size="small" text type="danger" style="margin:0" @click="delSrc(row)">删</el-button>
                </div>
              </template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>

      <!-- ============ Tab4: 指纹映射 ============ -->
      <el-tab-pane label="指纹映射" name="mappings">
        <div class="toolbar">
          <el-input v-model="mq" placeholder="搜索 指纹 / POC / 备注" clearable style="width:230px" @keyup.enter="searchMappings" />
          <el-button type="primary" @click="searchMappings">查询</el-button>
          <el-button type="success" plain @click="mapDlg = true">添加映射</el-button>
          <el-button plain @click="builtinDlg = true">内置映射参考</el-button>
          <span class="count-tip">共 {{ mappingTotal }} 条自定义映射 · 分发时自动同步到节点 workflow.yaml</span>
        </div>
        <el-alert type="info" :closable="false" style="margin-bottom:10px">
          <b>映射机制</b>: 指纹识别命中「指纹名」→ 自动只跑该指纹挂的 POC(精准扫描, 不全量打)。
          <b>指纹名</b>必须与指纹库识别结果一致(输入框自动补全)。
          <b>类型</b>: root=主站根URL / dir=URL逐级目录 / base=当前URL。
          指纹名以 <span class="mono">General-Poc-</span> 开头 = 通用POC, 不看指纹全目标跑(如 General-Poc-Log4j2)。
        </el-alert>
        <div class="card">
          <el-table :data="mappings" size="small" :height="tableH - 100" :fit="true" style="width:100%">
            <el-table-column prop="id" label="#" width="60" />
            <el-table-column label="指纹名" min-width="200" show-overflow-tooltip>
              <template #default="{row}"><b class="mono">{{ row.finger }}</b></template>
            </el-table-column>
            <el-table-column label="类型" width="120">
              <template #default="{row}">
                <el-tag v-for="t in row.types.split(',')" :key="t" size="small" effect="plain" style="margin-right:4px">{{ t }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="POC 列表" min-width="300">
              <template #default="{row}">
                <span v-if="row.poc_count <= 5">
                  <el-tag v-for="p in row.pocs.split(',')" :key="p" size="small" class="mono" style="margin:1px 3px 1px 0">{{ p }}</el-tag>
                </span>
                <el-tooltip v-else :content="pocsPreview(row)" placement="top">
                  <span><el-tag size="small" class="mono">{{ (row.pocs || '').split(',')[0].split('|N=')[0] }}</el-tag> +{{ row.poc_count - 1 }} 个…</span>
                </el-tooltip>
              </template>
            </el-table-column>
            <el-table-column prop="remark" label="备注" width="140" show-overflow-tooltip />
            <el-table-column label="操作" width="130" fixed="right">
              <template #default="{row}">
                <el-button size="small" text type="primary" @click="editMap(row)">编辑</el-button>
                <el-button size="small" text type="danger" @click="delMap(row)">删</el-button>
              </template>
            </el-table-column>
          </el-table>
          <div style="display:flex;justify-content:flex-end;padding:10px 4px">
            <el-pagination v-model:current-page="mappingPage" :page-size="200" :total="mappingTotal" layout="total, prev, pager, next, jumper" @current-change="loadMappings" />
          </div>
        </div>
      </el-tab-pane>

      <!-- ============ Tab3: 分发 ============ -->
      <el-tab-pane label="分发到节点" name="deploy">
        <div class="toolbar">
          <el-radio-group v-model="deployMode">
            <el-radio-button value="merge">合并(追加到节点现有POC)</el-radio-button>
            <el-radio-button value="replace">替换(节点库=master库)</el-radio-button>
          </el-radio-group>
          <el-button type="primary" :loading="deploying" @click="deploy">分发到全部在线节点</el-button>
          <el-button plain :loading="exporting" @click="exportLocal">导出到 master 本地</el-button>
        </div>
        <div class="card" style="padding:14px">
          <p style="font-size:13px;color:#aaa;line-height:1.8">
            分发流程: 打包全部 <b>启用</b> 的 POC → master /dl/ → 在线节点自动 curl 下载并解压到 <span class="mono">/opt/config/pocs</span>(节点 WorkingDirectory=/opt, 扫描时 -t config/pocs 立即生效, <b>节点无需升级重启</b>)。<br>
            分发后新任务即用新 POC;在途任务的 POC 集在任务启动时已锁定。<br>
            若节点 curl 不到 master, 到「系统设置」确认 master_url 与节点可达地址一致(默认用浏览器访问地址)。
          </p>
          <el-table v-if="deployResults.length" :data="deployResults" size="small">
            <el-table-column prop="node" label="节点" width="220"><template #default="{row}"><span class="mono">{{ row.node }}</span></template></el-table-column>
            <el-table-column label="状态" width="100">
              <template #default="{row}">
                <el-tag v-if="row.ok" size="small" type="success">成功</el-tag>
                <el-tag v-else size="small" type="danger">失败</el-tag>
              </template>
            </el-table-column>
            <el-table-column prop="output" label="输出" min-width="400" show-overflow-tooltip>
              <template #default="{row}"><span class="mono" style="font-size:11px">{{ row.output }}</span></template>
            </el-table-column>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>

    <!-- 查看/编辑弹窗 -->
    <el-dialog v-model="viewDlg" :title="'POC #' + (viewRow?.id || '') + ' ' + (viewRow?.name || '')" width="760px" destroy-on-close>
      <el-input v-model="viewContent" type="textarea" :rows="22" class="mono" />
      <template #footer>
        <el-button @click="viewDlg = false">关闭</el-button>
        <el-button type="primary" :loading="saving" @click="saveView">保存修改</el-button>
      </template>
    </el-dialog>

    <!-- 添加POC弹窗(增强: 可同时挂指纹映射=一键上传即扫描) -->
    <el-dialog v-model="dlg" title="添加 POC" width="680px" destroy-on-close>
      <el-form label-width="80px">
        <el-form-item label="快速模板">
          <el-button size="small" @click="fillTpl('detect')">nuclei·检测型</el-button>
          <el-button size="small" @click="fillTpl('exploit')">nuclei·Payload验证型</el-button>
          <el-button size="small" @click="fillTpl('xray')">xray格式</el-button>
          <span style="margin-left:6px;color:#888;font-size:12px">点选自动填骨架, 改路径/特征词/模板ID即可</span>
        </el-form-item>
        <el-form-item label="文件名">
          <el-input v-model="form.name" placeholder="如 cves/2026/CVE-2026-xxxx.yaml(可带子目录)" class="mono" />
        </el-form-item>
        <el-form-item label="YAML内容">
          <el-input v-model="form.content" type="textarea" :rows="14" placeholder="粘贴 nuclei / xray 格式 POC yaml, 或点上方快速模板" class="mono" />
        </el-form-item>
        <el-form-item label="挂到指纹">
          <el-switch v-model="form.mapOn" />
          <span style="margin-left:8px;color:#888;font-size:12px">上传后自动创建映射, 指纹命中即扫描</span>
        </el-form-item>
        <template v-if="form.mapOn">
          <el-form-item label="指纹名">
            <el-autocomplete v-model="form.finger" :fetch-suggestions="queryFingers" placeholder="输入自动补全(须与指纹库识别结果一致); General-Poc-开头=通用" style="width:100%" class="mono" />
          </el-form-item>
          <el-form-item label="类型">
            <el-checkbox-group v-model="form.types">
              <el-checkbox value="root">root(主站)</el-checkbox>
              <el-checkbox value="dir">dir(逐级目录)</el-checkbox>
              <el-checkbox value="base">base(当前URL)</el-checkbox>
            </el-checkbox-group>
          </el-form-item>
        </template>
      </el-form>
      <template #footer>
        <el-button @click="dlg = false">取消</el-button>
        <el-button type="primary" :loading="saving" @click="save">入库(自动去重+映射)</el-button>
      </template>
    </el-dialog>

    <!-- 映射添加/编辑弹窗 -->
    <el-dialog v-model="mapDlg" :title="mapForm.id ? '编辑映射' : '添加指纹映射'" width="640px" destroy-on-close>
      <el-form label-width="90px">
        <el-form-item label="指纹名">
          <el-autocomplete v-model="mapForm.finger" :fetch-suggestions="queryFingers" placeholder="输入自动补全; General-Poc-开头=通用POC" style="width:100%" class="mono" />
        </el-form-item>
        <el-form-item label="类型">
          <el-checkbox-group v-model="mapForm.types">
            <el-checkbox value="root">root(主站)</el-checkbox>
            <el-checkbox value="dir">dir(逐级目录)</el-checkbox>
            <el-checkbox value="base">base(当前URL)</el-checkbox>
          </el-checkbox-group>
        </el-form-item>
        <el-form-item label="POC列表">
          <el-select v-model="mapForm.pocs" multiple filterable remote allow-create default-first-option
            :remote-method="searchPocIDs" :loading="pocSearching" placeholder="输入模板ID搜索回车选中(可多选, 也可直接粘贴新ID)" style="width:100%" class="mono">
            <el-option v-for="p in pocOptions" :key="p" :value="p" :label="p" />
          </el-select>
        </el-form-item>
        <el-form-item label="备注"><el-input v-model="mapForm.remark" placeholder="如: 致远OA全家桶" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="mapDlg = false">取消</el-button>
        <el-button type="primary" @click="saveMap">保存</el-button>
      </template>
    </el-dialog>

    <!-- 内置映射参考弹窗 -->
    <el-dialog v-model="builtinDlg" title="内置映射参考(只读, 9000+条)" width="720px" destroy-on-close>
      <el-input v-model="builtinQ" placeholder="搜索内置指纹名" clearable style="margin-bottom:10px" @keyup.enter="loadBuiltin" />
      <el-button size="small" type="primary" @click="loadBuiltin">搜索</el-button>
      <el-table :data="builtinRows" size="small" height="420" style="margin-top:10px">
        <el-table-column prop="finger" label="指纹名" min-width="200" show-overflow-tooltip />
        <el-table-column prop="types" label="类型" width="90" />
        <el-table-column prop="poc_count" label="POC数" width="70" />
        <el-table-column label="POC(前5)" min-width="260" show-overflow-tooltip>
          <template #default="{row}">{{ (row.pocs || []).slice(0, 5).join(', ') }}</template>
        </el-table-column>
      </el-table>
    </el-dialog>

    <!-- 添加/编辑源弹窗 -->    <el-dialog v-model="srcDlg" :title="srcForm.id ? '编辑源' : '添加 GitHub 源'" width="560px" destroy-on-close>
      <el-form label-width="100px">
        <el-form-item label="名称"><el-input v-model="srcForm.name" placeholder="如 nuclei-templates" /></el-form-item>
        <el-form-item label="仓库地址">
          <el-input v-model="srcForm.repo_url" placeholder="https://github.com/projectdiscovery/nuclei-templates" class="mono" />
        </el-form-item>
        <el-form-item label="子目录">
          <el-input v-model="srcForm.sub_path" placeholder="只同步该子目录, 留空=整仓库(如 http/cves)" class="mono" />
        </el-form-item>
        <el-form-item label="分支"><el-input v-model="srcForm.branch" placeholder="留空=默认分支" class="mono" /></el-form-item>
        <el-form-item label="自动同步">
          <el-switch v-model="srcForm.auto_sync" />
          <span v-if="srcForm.auto_sync" style="margin-left:10px">每 <el-input-number v-model="srcForm.sync_hours" :min="1" :max="720" size="small" style="width:90px" /> 小时</span>
        </el-form-item>
        <el-form-item label="启用"><el-switch v-model="srcForm.enabled" /></el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="srcDlg = false">取消</el-button>
        <el-button type="primary" @click="saveSrc">保存</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { api, fmtTime } from '../api'
import { ElMessage, ElMessageBox } from 'element-plus'

const tab = ref('list')
const tableH = ref(window.innerHeight - 300)

// ---- Tab1 POC列表 ----
const rows = ref([]), total = ref(0), page = ref(1), ps = ref(50)
const q = reactive({ search: '', poc_type: '', severity: '', source: '', mapped: '' })
const stats = ref({})
const sourceOptions = ref([])
const mappedSet = ref({})
const automapping = ref(false)

async function loadMapped() {
  try { (await api.get('/pocs/mapped')).forEach(t => { mappedSet.value[t] = true }) } catch {}
}
async function load() {
  try {
    const params = { page: page.value, page_size: ps.value, search: q.search, poc_type: q.poc_type, severity: q.severity, source: q.source }
    let r
    if (q.mapped !== '') {
      // 内存过滤映射状态(集合在master侧, 前端拉全量id过滤代价高, 走服务端简化: 未映射=搜索排除法不可行, 用/mapped集合+翻页过滤)
      r = await api.get('/pocs', { params: { ...params, page: 1, page_size: 500, mapped: q.mapped } })
    } else {
      r = await api.get('/pocs', { params })
    }
    rows.value = r.rows || []; total.value = r.total || 0
    if (q.mapped !== '') {
      const want = q.mapped === '1'
      rows.value = rows.value.filter(x => (x.poc_type && x.poc_type.includes('workflow')) ? false : (want ? !!mappedSet.value[x.template_id] : !mappedSet.value[x.template_id]))
    }
  } catch { rows.value = [] }
}
async function loadStats() {
  try {
    stats.value = await api.get('/pocs/stats')
    sourceOptions.value = Object.keys(stats.value.by_source || {})
  } catch {}
}
async function automap() {
  automapping.value = true
  try {
    const r = await api.post('/pocs/automap', {}, { timeout: 300000 })
    ElMessage.success(`扫描${r.scanned}个未映射POC: 新挂${r.mapped_pocs}个, 涉及${r.mappings_touched}条指纹映射 (总映射${r.mappings_total}条)`)
    loadMapped(); loadStats(); loadMappings()
  } catch (e) { ElMessage.error(e?.response?.data?.error || '自动映射失败') } finally { automapping.value = false }
}
const dlg = ref(false), saving = ref(false), uploading = ref(false), deduping = ref(false)
const form = reactive({ name: '', content: '', mapOn: false, finger: '', types: ['root'] })

async function save() {
  if (!form.content.trim()) return ElMessage.warning('内容为空')
  saving.value = true
  try {
    let r
    if (form.mapOn) {
      // 一键: POC入库+挂映射
      if (!form.finger.trim()) return ElMessage.warning('已开启映射, 请填指纹名')
      r = await api.post('/pocs/batch', {
        pocs: [{ name: form.name, content: form.content }],
        finger: form.finger.trim(), types: form.types
      })
      ElMessage.success(`POC ${r.added}新/${r.updated}更/${r.skipped}跳 · 已挂映射 [${form.finger}] · 将自动分发到节点`)
    } else {
      r = await api.post('/pocs', { name: form.name, content: form.content })
      const m = { added: '新入库', updated: '已有同模板, 已更新为新版本', skipped: '重复内容, 已跳过' }
      const auto = (r.auto_mapped || []).join(', ')
      ElMessage.success({ message: (m[r.status] || r.status) + ': ' + r.name + (auto ? ` · 已自动挂指纹: ${auto}` : ' · 未匹配到指纹(可到指纹映射手动挂)') + ' · 1分钟后自动分发节点', duration: 8000 })
    }
    dlg.value = false; form.name = ''; form.content = ''; form.mapOn = false; form.finger = ''; form.types = ['root']
    loadMapped(); load(); loadStats(); loadMappings()
  } catch (e) { ElMessage.error(e?.response?.data?.error || '入库失败') } finally { saving.value = false }
}

async function uploadPocs(opt) {
  uploading.value = true
  try {
    const fd = new FormData(); fd.append('file', opt.file)
    const r = await api.post('/pocs/upload', fd, { headers: { 'Content-Type': 'multipart/form-data' }, timeout: 120000 })
    ElMessage.success(`新增${r.added} 更新${r.updated} 跳过${r.skipped} 无效${r.invalid}`)
    load(); loadStats()
  } catch (e) { ElMessage.error(e?.response?.data?.error || '上传失败') } finally { uploading.value = false }
}

async function dedupe() {
  deduping.value = true
  try {
    const r = await api.post('/pocs/dedupe')
    ElMessage.success(r.removed ? `已清理 ${r.removed} 条重复, 剩余 ${r.remaining}` : `无重复, 当前 ${r.remaining} 条`)
    load(); loadStats()
  } catch (e) { ElMessage.error(e?.response?.data?.error || '去重失败') } finally { deduping.value = false }
}

async function toggle(row, v) {
  await api.put(`/pocs/${row.id}`, { enabled: v ? 1 : 0 })
  row.enabled = v ? 1 : 0; loadStats()
}
async function del(row) {
  await ElMessageBox.confirm(`删除 POC ${row.name}?`, '提示', { type: 'warning' })
  await api.delete(`/pocs/${row.id}`); ElMessage.success('已删除'); load(); loadStats()
}

// 查看/编辑
const viewDlg = ref(false), viewRow = ref(null), viewContent = ref('')
async function view(row) {
  try {
    const r = await api.get('/pocs', { params: { page: 1, page_size: 1, search: row.template_id || row.name, content: 1 } })
    // 精确取: 重新按id拿, 简单起见search命中第一条; 兜底直接用行内无内容模式
    const hit = (r.rows || []).find(x => x.id === row.id)
    viewRow.value = row; viewContent.value = hit?.content ?? ''
    viewDlg.value = true
  } catch { ElMessage.error('读取失败') }
}
async function saveView() {
  saving.value = true
  try {
    await api.put(`/pocs/${viewRow.value.id}`, { content: viewContent.value })
    ElMessage.success('已保存'); viewDlg.value = false; load()
  } catch (e) { ElMessage.error(e?.response?.data?.error || '保存失败') } finally { saving.value = false }
}

// ---- Tab2 GitHub源 ----
const sources = ref([]), pulling = ref(0)
const srcDlg = ref(false)
const srcForm = reactive({ id: 0, name: '', repo_url: '', sub_path: '', branch: '', auto_sync: false, sync_hours: 24, enabled: true })

async function loadSources() {
  try { sources.value = (await api.get('/poc_sources')) || [] } catch { sources.value = [] }
}
function editSrc(row) {
  Object.assign(srcForm, { id: row.id, name: row.name, repo_url: row.repo_url, sub_path: row.sub_path, branch: row.branch, auto_sync: !!row.auto_sync, sync_hours: row.sync_hours || 24, enabled: !!row.enabled })
  srcDlg.value = true
}
async function saveSrc() {
  const payload = { ...srcForm, auto_sync: srcForm.auto_sync ? 1 : 0, enabled: srcForm.enabled ? 1 : 0 }
  try {
    if (srcForm.id) await api.put(`/poc_sources/${srcForm.id}`, payload)
    else await api.post('/poc_sources', payload)
    ElMessage.success('已保存'); srcDlg.value = false
    Object.assign(srcForm, { id: 0, name: '', repo_url: '', sub_path: '', branch: '', auto_sync: false, sync_hours: 24, enabled: true })
    loadSources()
  } catch (e) { ElMessage.error(e?.response?.data?.error || '保存失败') }
}
async function delSrc(row) {
  await ElMessageBox.confirm(`删除源 ${row.name}? (已入库的POC不受影响)`, '提示', { type: 'warning' })
  await api.delete(`/poc_sources/${row.id}`); loadSources()
}
async function pull(row, asyncMode) {
  if (!asyncMode) pulling.value = row.id
  try {
    if (asyncMode) {
      await api.post(`/poc_sources/${row.id}/pull?wait=0`)
      ElMessage.success('已提交异步拉取, 稍后刷新查看结果')
    } else {
      const r = await api.post(`/poc_sources/${row.id}/pull`, {}, { timeout: 600000 })
      ElMessage.success(`拉取完成: 新增${r.added} 更新${r.updated} 跳过${r.skipped}`)
    }
    loadSources(); loadStats()
  } catch (e) {
    ElMessage.error({ message: (e?.response?.data?.error || '拉取失败').slice(0, 200), duration: 8000 })
  } finally { pulling.value = 0 }
}

// ---- Tab3 分发 ----
const deployMode = ref('merge'), deploying = ref(false), exporting = ref(false), deployResults = ref([])

async function deploy() {
  await ElMessageBox.confirm(
    deployMode.value === 'replace' ? '替换模式会先清空节点现有 config/pocs 再解压, 节点POC库将完全等于master库, 确认?' : '将全部启用的POC分发到所有在线节点?',
    '分发确认', { type: 'warning' })
  deploying.value = true; deployResults.value = []
  try {
    const r = await api.post('/pocs/deploy', { mode: deployMode.value }, { timeout: 600000 })
    deployResults.value = r.results || []
    const okN = deployResults.value.filter(x => x.ok).length
    ElMessage.success(`已打包 ${r.pocs} 个POC, ${okN}/${r.nodes} 节点成功`)
  } catch (e) { ElMessage.error(e?.response?.data?.error || '分发失败') } finally { deploying.value = false }
}
async function exportLocal() {
  exporting.value = true
  try {
    const r = await api.post('/pocs/export-local')
    ElMessage.success(`已写 ${r.written} 个到 master ${r.dir}`)
  } catch (e) { ElMessage.error(e?.response?.data?.error || '导出失败') } finally { exporting.value = false }
}

// ---- 快速模板 ----
const TPL = {
  detect: `id: company-product-vuln-name          # 模板ID: 映射引用名, 全库唯一, 必填
info:
  name: 产品名 漏洞名
  author: yourname
  severity: high                         # critical/high/medium/low/info
  description: 一句话描述漏洞
  tags: unauth,cve                       # 标签随意
  reference:
    - https://example.com/advisory
http:
  - method: GET
    path:
      - "{{BaseURL}}/the/vulnerable/path"   # 漏洞路径
    matchers-condition: and
    matchers:
      - type: word                        # 响应体包含特征(选响应里独有字符串)
        part: body
        words:
          - "unique_string_in_response"
      - type: word                        # 可选: 响应头特征
        part: header
        words:
          - "application/json"
      - type: status
        status:
          - 200`,
  exploit: `id: company-product-rce-poc            # 模板ID: 映射引用名, 全库唯一
info:
  name: 产品名 RCE
  author: yourname
  severity: critical
  description: 接口命令执行, 用echo标记验证
http:
  - method: POST
    path:
      - "{{BaseURL}}/api/exec"
    headers:
      Content-Type: application/json
    body: '{"cmd":"echo abcdpoc123"}'    # 无害验证: echo标记
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words:
          - "abcdpoc123"                 # 回显标记=漏洞实锤
      - type: status
        status:
          - 200`,
  xray: `name: poc-yaml-company-product-vuln    # 模板ID(name即映射引用名)
transport: http
rules:
  - method: GET
    path: "/the/vulnerable/path"
    expression: >
      response.status == 200 &&
      response.body.bcontains(b"unique_string")
detail:
  author: yourname
  severity: high
  description: 一句话描述`
}
function fillTpl(kind) {
  form.content = TPL[kind]
  if (!form.name) form.name = kind === 'xray' ? 'custom/xray-poc.yaml' : `custom/${kind}-poc.yaml`
  ElMessage.success('模板已填充, 改路径/特征词/模板ID后保存')
}

// ---- Tab4 指纹映射 ----
const mappings = ref([]), mq = ref(''), mappingTotal = ref(0), mappingPage = ref(1)
const mapDlg = ref(false), builtinDlg = ref(false), builtinQ = ref(''), builtinRows = ref([])
const mapForm = reactive({ id: 0, finger: '', types: ['root'], pocs: [], remark: '' })
const pocOptions = ref([]), pocSearching = ref(false)

function searchMappings() { mappingPage.value = 1; loadMappings() }

async function loadMappings() {
  try {
    const r = await api.get('/poc_mappings', { params: { search: mq.value, page: mappingPage.value, page_size: 200 } })
    mappings.value = r?.rows || []
    mappingTotal.value = r?.total || 0
  } catch { mappings.value = []; mappingTotal.value = 0 }
}
// v80 映射拆表适配: pocs列是截断展示缓存(>50个时以|N=总数结尾, 权威清单在refs表)
// 行内预览串: 去掉|N=计数标记, 大映射追加"完整清单见分发workflow.yaml"提示
function pocsPreview(row) {
  const s = row.pocs || ''
  if (!s.includes('|N=')) return s
  const total = (s.match(/\|N=(\d+)$/) || [])[1]
  return s.split('|N=')[0] + ` …(预览前50个/共${total || row.poc_count}个, 完整清单见分发workflow.yaml)`
}
async function editMap(row) {
  Object.assign(mapForm, { id: row.id, finger: row.finger, types: row.types.split(','), pocs: [], remark: row.remark })
  pocOptions.value = []
  mapDlg.value = true
  // 截断串不能直接回填编辑框(保存会把大映射截成前50个丢数据): 带|N=标记时从refs拉全量清单回填
  if ((row.pocs || '').includes('|N=')) {
    try {
      const r = await api.get('/poc_mappings', { params: { search: row.finger, full: 1 } })
      const full = (r?.rows || []).find(x => x.id === row.id)
      if (full && full.pocs) {
        mapForm.pocs = full.pocs.split(',').filter(Boolean)
        pocOptions.value = [] // 大映射(上万条)不塞下拉选项会卡死弹窗, 选项走远程搜索
      }
    } catch {}
  } else {
    mapForm.pocs = (row.pocs || '').split(',').filter(Boolean)
    pocOptions.value = mapForm.pocs
  }
}
async function saveMap() {
  if (!mapForm.finger.trim()) return ElMessage.warning('指纹名不能为空')
  if (!mapForm.pocs.length) return ElMessage.warning('POC列表不能为空')
  try {
    const r = await api.post('/poc_mappings', { finger: mapForm.finger.trim(), types: mapForm.types, pocs: mapForm.pocs, remark: mapForm.remark })
    if (r.missing && r.missing.length) ElMessage.warning(`已保存, 但 ${r.missing.length} 个POC不在库中: ${r.missing.slice(0, 5).join(', ')}(分发前请先添加)`)
    else ElMessage.success('映射已保存, 下次分发自动同步到节点')
    mapDlg.value = false
    Object.assign(mapForm, { id: 0, finger: '', types: ['root'], pocs: [], remark: '' })
    loadMappings()
  } catch (e) { ElMessage.error(e?.response?.data?.error || '保存失败') }
}
async function delMap(row) {
  await ElMessageBox.confirm(`删除映射 [${row.finger}]?`, '提示', { type: 'warning' })
  await api.delete(`/poc_mappings/${row.id}`); loadMappings()
}
// 指纹名自动补全(内置指纹库+资产库历史指纹)
async function queryFingers(qs, cb) {
  try {
    const items = (await api.get('/poc_fingers', { params: { q: qs || '' } })) || []
    cb(items.map(k => ({ value: k })))
  } catch { cb([]) }
}
// POC模板ID远程搜索
async function searchPocIDs(q) {
  if (!q) return
  pocSearching.value = true
  try {
    const r = await api.get('/pocs', { params: { page: 1, page_size: 30, search: q } })
    pocOptions.value = [...new Set([...(r.rows || []).map(x => x.template_id).filter(Boolean), ...pocOptions.value])]
  } catch {} finally { pocSearching.value = false }
}
async function loadBuiltin() {
  try {
    const r = await api.get('/poc_mappings/builtin', { params: { q: builtinQ.value } })
    builtinRows.value = r.rows || []
  } catch { builtinRows.value = [] }
}

// ---- 样式工具 ----
function sevStyle(s) {
  const c = { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#38bdf8', info: '#9ca3af' }[s] || '#9ca3af'
  return { color: c, borderColor: c, border: '1px solid', borderRadius: '4px', padding: '1px 6px', fontSize: '11px' }
}

onMounted(async () => { await loadMapped(); load(); loadStats(); loadSources(); loadMappings() })
</script>
