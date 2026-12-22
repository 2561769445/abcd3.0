package master

// aiupdate.go AI智能更新指纹和漏洞(v79): 一键/定时触发全流水线
//
//	情报搜集(GitHub近30天POC仓库搜索) → AI筛选(OpenAI兼容LLM) → 拉取入库(poc_sources)
//	→ 指纹映射(autoMapPocs) → 分发节点(exportPocsTar+exec下载解压) → AI中文总结报告
//
// 设计原则: 单条流水线全程带进度(ai_update_history行 step/progress/msg 实时落库,
// 前端轮询 /api/ai-update/progress 画进度条); 任何单点失败(GitHub限流/LLM挂/单源拉取失败)
// 记日志继续下一步, 只有DB级致命错误才置 status='failed'。
//
// 日志: 内存ring buffer(每任务[]string容量100), 进度API返回最近30条。
// 前提: 设置页配置 ai_api_url / ai_api_key / ai_model(OpenAI兼容接口)。
// ai_update_hours>0 时 StartAIUpdateJanitor 每10分钟巡检一次, 距上轮超过N小时自动触发。

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"abcd/cluster"

	"github.com/gin-gonic/gin"
)

// ---------- 建表(自迁移, 幂等; 不动models.go的migrate, 表定义集中在本文件) ----------

var (
	aiTableMu    sync.Mutex
	aiTableReady bool
)

// ensureAIUpdateTable 惰性建表(首次调用成功后不再执行; 失败下次重试, 防DB暂断后Once把错误冻住)
func ensureAIUpdateTable() error {
	aiTableMu.Lock()
	defer aiTableMu.Unlock()
	if aiTableReady {
		return nil
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS ai_update_history (
		id BIGSERIAL PRIMARY KEY,
		started_at TIMESTAMPTZ DEFAULT now(),
		finished_at TIMESTAMPTZ,
		status TEXT DEFAULT 'running',  -- running/done/failed
		step TEXT DEFAULT '',            -- 当前步骤名
		progress INT DEFAULT 0,          -- 0-100
		msg TEXT DEFAULT '',             -- 当前消息
		report TEXT DEFAULT '',          -- AI生成的中文总结报告
		stats JSONB DEFAULT '{}'::jsonb  -- {added,updated,skipped,new_sources:[...]}
	)`); err != nil {
		return err
	}
	aiTableReady = true
	return nil
}

// aiInsertHistory 新开一轮(默认值即 status='running', started_at=now()), 只保留最近20条
func aiInsertHistory() (int64, error) {
	var id int64
	if err := db.QueryRow(`INSERT INTO ai_update_history DEFAULT VALUES RETURNING id`).Scan(&id); err != nil {
		return 0, err
	}
	db.Exec(`DELETE FROM ai_update_history WHERE id NOT IN (SELECT id FROM ai_update_history ORDER BY id DESC LIMIT 20)`)
	return id, nil
}

// ---------- 内存日志ring buffer(每任务独立, 容量100) ----------

type aiLogBuf struct {
	mu  sync.Mutex
	buf []string
}

var aiLogs sync.Map // id(int64) -> *aiLogBuf

// addAILog 带时间戳追加一条任务日志
func addAILog(id int64, format string, a ...interface{}) {
	v, _ := aiLogs.LoadOrStore(id, &aiLogBuf{})
	lb := v.(*aiLogBuf)
	lb.mu.Lock()
	defer lb.mu.Unlock()
	lb.buf = append(lb.buf, time.Now().Format("15:04:05")+" "+fmt.Sprintf(format, a...))
	if len(lb.buf) > 100 {
		lb.buf = lb.buf[len(lb.buf)-100:]
	}
}

// aiLogTail 取最近n条日志(进度API用)
func aiLogTail(id int64, n int) []string {
	v, ok := aiLogs.Load(id)
	if !ok {
		return []string{}
	}
	lb := v.(*aiLogBuf)
	lb.mu.Lock()
	defer lb.mu.Unlock()
	if n > len(lb.buf) {
		n = len(lb.buf)
	}
	out := make([]string, n)
	copy(out, lb.buf[len(lb.buf)-n:])
	return out
}

// ---------- 统计与进度落库 ----------

type aiStats struct {
	Added      int      `json:"added"`
	Updated    int      `json:"updated"`
	Skipped    int      `json:"skipped"`
	NewSources []string `json:"new_sources"`
	Scanned    int      `json:"scanned,omitempty"`      // 指纹映射扫描数
	MappedPocs int      `json:"mapped_pocs,omitempty"`  // 指纹映射新挂数
	DeployOK   int      `json:"deploy_ok,omitempty"`    // 分发成功节点数
	DeployAll  int      `json:"deploy_nodes,omitempty"` // 在线节点总数
}

// aiSetProgress 进度点同步落库(step/progress/msg/stats)
func aiSetProgress(id int64, step string, progress int, msg string, st *aiStats) {
	db.Exec(`UPDATE ai_update_history SET step=$1, progress=$2, msg=$3 WHERE id=$4`, step, progress, msg, id)
	if st != nil {
		if b, err := json.Marshal(st); err == nil {
			db.Exec(`UPDATE ai_update_history SET stats=$1::jsonb WHERE id=$2`, string(b), id)
		}
	}
	addAILog(id, "[%s %d%%] %s", step, progress, msg)
}

// ---------- LLM调用(OpenAI兼容chat/completions) ----------

// aiLLMConfig 读设置页AI配置; ok=false表示三项没配齐
func aiLLMConfig() (apiURL, apiKey, model string, ok bool) {
	apiURL = strings.TrimSuffix(strings.TrimSpace(getSetting("ai_api_url")), "/")
	apiKey = strings.TrimSpace(getSetting("ai_api_key"))
	model = strings.TrimSpace(getSetting("ai_model"))
	ok = apiURL != "" && apiKey != "" && model != ""
	return
}

// callLLM POST {ai_api_url}/chat/completions(读settings配置), 60s超时, 返回choices[0].message.content
func callLLM(prompt string) (string, error) {
	apiURL, apiKey, model, ok := aiLLMConfig()
	if !ok {
		return "", fmt.Errorf("大模型未配置(ai_api_url/ai_api_key/ai_model)")
	}
	return callLLMWith(apiURL, apiKey, model, prompt)
}

// callLLMWith 显式配置版(P2-4: test接口用body带来的配置试连, 不落库; 流水线仍走callLLM读settings)
func callLLMWith(apiURL, apiKey, model, prompt string) (string, error) {
	apiURL = strings.TrimSuffix(strings.TrimSpace(apiURL), "/")
	apiKey = strings.TrimSpace(apiKey)
	model = strings.TrimSpace(model)
	if apiURL == "" || apiKey == "" || model == "" {
		return "", fmt.Errorf("大模型未配置(ai_api_url/ai_api_key/ai_model)")
	}
	body, _ := marshalJSON(map[string]interface{}{
		"model":       model,
		"messages":    []map[string]string{{"role": "user", "content": prompt}},
		"temperature": 0.3,
	})
	req, err := http.NewRequest("POST", apiURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("LLM HTTP %d: %s", resp.StatusCode, string(b[:min(len(b), 300)]))
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return "", err
	}
	if len(out.Choices) == 0 || strings.TrimSpace(out.Choices[0].Message.Content) == "" {
		return "", fmt.Errorf("LLM返回内容为空")
	}
	return out.Choices[0].Message.Content, nil
}

// ---------- 情报搜集与AI筛选 ----------

type ghRepo struct {
	FullName        string `json:"full_name"`
	Description     string `json:"description"`
	StargazersCount int    `json:"stargazers_count"`
	PushedAt        string `json:"pushed_at"`
}

// aiSearchGithubRepos GitHub搜索API拉近30天新建的POC/EXP仓库(stars>=10, 按 Stars 排序, 前20)
func aiSearchGithubRepos() ([]ghRepo, error) {
	since := time.Now().AddDate(0, 0, -30).Format("2006-01-02")
	q := url.Values{}
	q.Set("q", fmt.Sprintf("created:>%s poc exploit stars:>=10", since))
	q.Set("sort", "stars")
	q.Set("per_page", "20")
	req, _ := http.NewRequest("GET", ghProxyURL("https://api.github.com/search/repositories?"+q.Encode()), nil)
	req.Header.Set("User-Agent", "abcd-aiupdate")
	req.Header.Set("Accept", "application/vnd.github+json")
	if tok := strings.TrimSpace(getSetting("github_token")); tok != "" { // 配了token顺手带上(匿名搜索限流10次/分钟)
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := ghClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub API HTTP %d: %s", resp.StatusCode, string(b[:min(len(b), 200)]))
	}
	var out struct {
		Items []ghRepo `json:"items"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out.Items, nil
}

type aiPick struct {
	Repo    string `json:"repo"`     // owner/name
	SubPath string `json:"sub_path"` // 可选子目录
	Reason  string `json:"reason"`   // 一句话理由
}

// aiFallbackSources GitHub搜索/AI筛选失败时的固定备选源(流水线永不因上游挂而停)
var aiFallbackSources = [][]string{
	{"qingchenhh/qc_poc", "nuclei"},
	{"edoardottt/missing-cve-nuclei-templates", "data"},
	{"SourByte05/Vulnerability-Wiki-PoC", ""},
}

func aiFallbackPicks() []aiPick {
	out := []aiPick{}
	for _, f := range aiFallbackSources {
		out = append(out, aiPick{Repo: f[0], SubPath: f[1], Reason: "内置备选源"})
	}
	return out
}

// parseAIPicks 从LLM自由文本里提取第一个'['到最后一个']'尝试解析JSON数组, 最多5个
func parseAIPicks(resp string) []aiPick {
	i := strings.Index(resp, "[")
	j := strings.LastIndex(resp, "]")
	if i < 0 || j <= i {
		return nil
	}
	var picks []aiPick
	if err := json.Unmarshal([]byte(resp[i:j+1]), &picks); err != nil {
		return nil
	}
	out := []aiPick{}
	seen := map[string]bool{}
	for _, p := range picks {
		p.Repo = strings.TrimSpace(p.Repo)
		if p.Repo == "" || seen[p.Repo] {
			continue
		}
		seen[p.Repo] = true
		out = append(out, p)
		if len(out) >= 5 {
			break
		}
	}
	return out
}

// repoSlugRe GitHub仓库slug白名单(owner/repo, 仅字母数字和._-):
// AI输出是不可信输入(LLM可能被仓库描述注入诱导), 白名单防URL注入(?#空格%/控制符)
// 与路径穿越(..)进入codeload/api拉取地址
var repoSlugRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)

// aiPipelineBusy 原子防重入门闩: 手动start/定时janitor/并发请求共用同一道闸,
// 保证同一时刻只有一条流水线(DB的running行检查只兜跨重启残留, 存在TOCTOU窗口)
var aiPipelineBusy int32

// ---------- 核心流水线 ----------

// runAIUpdate 跑完整流水线, 全程更新DB行进度。任何单点异常记日志继续; DB级致命错误置failed。
func runAIUpdate(id int64) {
	defer func() {
		if r := recover(); r != nil { // 代码级panic也兜住, 行不永远停在running
			addAILog(id, "致命异常: %v", r)
			db.Exec(`UPDATE ai_update_history SET status='failed', msg=$1, finished_at=now() WHERE id=$2`,
				fmt.Sprintf("panic: %v", r), id)
		}
	}()
	st := &aiStats{NewSources: []string{}}

	// ---- step1 情报搜集 10% ----
	aiSetProgress(id, "情报搜集", 10, "搜索GitHub近30天新建POC仓库(stars>=10)...", st)
	repos, err := aiSearchGithubRepos()
	if err != nil {
		addAILog(id, "GitHub搜索失败: %v, 后续使用内置备选源", err)
		repos = nil
	} else {
		addAILog(id, "搜索到 %d 个候选仓库", len(repos))
	}

	// ---- step2 AI筛选 30% ----
	var picks []aiPick
	aiSetProgress(id, "AI筛选", 30, "调用大模型筛选高价值POC仓库...", st)
	if len(repos) == 0 {
		picks = aiFallbackPicks() // 搜索失败: 直接备选源, 不浪费一次LLM调用
		addAILog(id, "无候选仓库, 使用%d个内置备选源", len(picks))
	} else {
		// 已有源清单喂给LLM防重复
		existing := []string{}
		if rows, e := db.Query(`SELECT repo_url FROM poc_sources`); e == nil {
			for rows.Next() {
				var u string
				if rows.Scan(&u) == nil {
					existing = append(existing, u)
				}
			}
			rows.Close()
		}
		reposJSON, _ := json.Marshal(repos)
		existJSON, _ := json.Marshal(existing)
		prompt := `你是安全情报分析员。从以下GitHub仓库中筛选出包含nuclei格式POC模板(yaml,含id:/info:结构的)或高价值漏洞复现的仓库,排除与已有源重复的、排除纯工具/课程/文档仓库。只输出JSON数组:[{"repo":"owner/name","sub_path":"可选子目录","reason":"一句话理由"}],最多5个,不要输出其他任何文字。

已有源清单:
` + string(existJSON) + `

候选仓库(近30天, JSON):
` + string(reposJSON)
		resp, lerr := callLLM(prompt)
		if lerr != nil {
			addAILog(id, "LLM筛选失败: %v, 使用内置备选源", lerr)
			picks = aiFallbackPicks()
		} else if picks = parseAIPicks(resp); len(picks) == 0 {
			addAILog(id, "LLM输出无法解析, 使用内置备选源")
			picks = aiFallbackPicks()
		} else {
			addAILog(id, "AI筛选出 %d 个推荐源", len(picks))
			for _, p := range picks {
				addAILog(id, "  推荐: %s (%s)", p.Repo, p.Reason)
			}
		}
	}

	// ---- step3 拉取入库 60% ----
	aiSetProgress(id, "拉取入库", 60, fmt.Sprintf("开始拉取 %d 个源...", len(picks)), st)
	for _, p := range picks {
		repo := strings.TrimSpace(p.Repo)
		repo = strings.TrimSuffix(strings.TrimSuffix(repo, "/"), ".git")
		repo = strings.TrimPrefix(repo, "https://github.com/")
		repo = strings.TrimPrefix(repo, "http://github.com/")
		// AI输出按不可信输入处理: slug白名单+禁连续点(防".."穿越进拉取URL)
		if !repoSlugRe.MatchString(repo) || strings.Contains(repo, "..") {
			stats := *st
			stats.Skipped++
			*st = stats
			addAILog(id, "仓库地址非法, 跳过: %s", p.Repo)
			continue
		}
		repoURL := "https://github.com/" + repo
		// 已存在该源 -> 跳过(不重复拉, idempotent)
		var existID int64
		if err := db.QueryRow(`SELECT id FROM poc_sources WHERE repo_url=$1 OR repo_url=$2`, repoURL, repo).Scan(&existID); err == nil {
			stats := *st
			stats.Skipped++
			*st = stats
			addAILog(id, "源已存在, 跳过: %s", repoURL)
			continue
		} else if err != sql.ErrNoRows {
			addAILog(id, "查源失败, 跳过 %s: %v", repoURL, err)
			continue
		}
		name := repo
		sub := strings.Trim(strings.TrimSpace(p.SubPath), "/")
		// 新源入库: enabled=1 auto_sync=1 sync_hours=24(name撞车时按handleAddPocSource同款upsert)
		if _, err := db.Exec(`INSERT INTO poc_sources (name,repo_url,sub_path,enabled,auto_sync,sync_hours)
			VALUES ($1,$2,$3,1,1,24) ON CONFLICT (name) DO UPDATE SET repo_url=EXCLUDED.repo_url,
			sub_path=EXCLUDED.sub_path, enabled=1, auto_sync=1`, name, repoURL, sub); err != nil {
			addAILog(id, "入库源失败 %s: %v", repoURL, err)
			continue
		}
		stats := *st
		stats.NewSources = append(stats.NewSources, name)
		*st = stats
		// 回读整行喂给pullGithubSource
		var src PocSourceRow
		if err := db.QueryRow(`SELECT id,name,repo_url,COALESCE(sub_path,''),COALESCE(branch,''),enabled,auto_sync,
			COALESCE(sync_hours,24) FROM poc_sources WHERE name=$1`, name).
			Scan(&src.ID, &src.Name, &src.RepoURL, &src.SubPath, &src.Branch, &src.Enabled, &src.AutoSync, &src.SyncHours); err != nil {
			addAILog(id, "回读源失败 %s: %v", name, err)
			continue
		}
		addAILog(id, "拉取 %s (sub_path=%s)...", name, sub)
		added, updated, skipped, perr := pullGithubSource(src)
		if perr != nil { // 单源失败记日志继续下一个
			addAILog(id, "拉取失败 %s: %v", name, perr)
			db.Exec(`UPDATE poc_sources SET last_error=$1, last_sync=now() WHERE id=$2`, perr.Error(), src.ID)
			continue
		}
		stats = *st
		stats.Added += added
		stats.Updated += updated
		stats.Skipped += skipped
		*st = stats
		addAILog(id, "拉取完成 %s: 新增%d 更新%d 跳过%d", name, added, updated, skipped)
	}

	// ---- step4 指纹映射 80% ----
	aiSetProgress(id, "指纹映射", 80, "自动挂接指纹映射(无映射的POC引擎不会跑)...", st)
	scanned, mapped, touched := autoMapPocs()
	st.Scanned, st.MappedPocs = scanned, mapped
	addAILog(id, "指纹映射完成: 扫描%d 新挂%d 触碰映射%d条", scanned, mapped, touched)

	// ---- step5 分发节点 90% ----
	aiSetProgress(id, "分发节点", 90, "打包全量POC并分发到在线节点...", st)
	nodes, okCnt, derr := aiDeployPocs(id)
	if derr != nil {
		addAILog(id, "打包分发失败: %v (POC已入库, 可手动分发)", derr)
	} else {
		st.DeployOK, st.DeployAll = okCnt, nodes
	}

	// ---- step6 完成 100% ----
	aiSetProgress(id, "完成", 99, "生成中文总结报告...", st)
	report := ""
	summary := fmt.Sprintf("本次AI更新统计: 新增源%d个(%s), 新增POC %d个, 更新 %d个, 跳过重复 %d个, 自动映射模板 %d个, 分发节点 %d/%d个。",
		len(st.NewSources), strings.Join(st.NewSources, "、"), st.Added, st.Updated, st.Skipped, st.MappedPocs, st.DeployOK, st.DeployAll)
	if rep, e := callLLM("把以下POC漏洞库更新统计信息写成3-5句话的中文更新报告, 直接输出正文, 不要客套话:\n" + summary); e == nil {
		report = strings.TrimSpace(rep)
	} else {
		addAILog(id, "AI总结生成失败: %v, 用模板兜底", e)
		report = summary
	}
	db.Exec(`UPDATE ai_update_history SET status='done', step='完成', progress=100, msg='更新完成',
		report=$1, stats=$2::jsonb, finished_at=now() WHERE id=$3`, report, mustJSON(st), id)
	addAILog(id, "全部完成: 新增%d 更新%d 新源%d个 分发%d/%d节点", st.Added, st.Updated, len(st.NewSources), st.DeployOK, st.DeployAll)
}

// aiDeployPocs 分发: exportPocsTar打包 -> 在线节点exec下载解压到/opt/config/pocs(mode=merge)
// (与handleDeployPocs同款命令, 但无gin上下文, 用context.Background()发Redis; 等回执便于日志)
func aiDeployPocs(id int64) (nodes, okCnt int, err error) {
	fname, count, err := exportPocsTar()
	if err != nil {
		return 0, 0, err
	}
	base := strings.TrimSpace(getSetting("master_url"))
	if base == "" {
		base = "http://127.0.0.1:6379"
	}
	base = strings.TrimSuffix(base, "/")
	dlURL := base + "/dl/" + fname + "?k=" + installKey
	nodeRows, err := db.Query(`SELECT id FROM nodes WHERE online=true`)
	if err != nil {
		return 0, 0, err
	}
	var nodeIDs []string
	for nodeRows.Next() {
		var nid string
		if nodeRows.Scan(&nid) == nil {
			nodeIDs = append(nodeIDs, nid)
		}
	}
	nodeRows.Close()
	if len(nodeIDs) == 0 {
		addAILog(id, "无在线节点, 跳过分发(%d POC已入库)", count)
		return 0, 0, nil
	}
	// 映射/指纹文件随包挪位, 与handleDeployPocs/scheduleAutoDeploy的命令保持一字不差
	cmd := fmt.Sprintf(`mkdir -p /opt/config/pocs && curl -fsSL --connect-timeout 20 %s -o /tmp/abcd_pocs.tar.gz && tar -tzf /tmp/abcd_pocs.tar.gz >/dev/null 2>&1 && tar -xzf /tmp/abcd_pocs.tar.gz -C /opt/config/pocs && if [ -f /opt/config/pocs/._abcd_workflow_.yaml ]; then mv -f /opt/config/pocs/._abcd_workflow_.yaml /opt/config/workflow.yaml; fi; if [ -f /opt/config/pocs/._abcd_finger_.yaml ]; then mv -f /opt/config/pocs/._abcd_finger_.yaml /opt/config/finger.yaml; fi; rm -f /tmp/abcd_pocs.tar.gz && echo POC-DEPLOY-OK $(find /opt/config/pocs -name '*.yaml' | wc -l)`, dlURL)
	ctx := context.Background()
	for _, nid := range nodeIDs {
		execID := "e" + time.Now().Format("20060102150405") + randSuffix()
		cm := cluster.CtrlMessage{Action: "exec", Cmd: cmd, ExecID: execID, Timeout: 300}
		cm.Sig = cluster.SignCtrl(ctrlSecret, &cm)
		msg, _ := marshalJSON(cm)
		rdb.Publish(ctx, cluster.CtrlChannelPre+nid, string(msg))
		out := "ERR timeout"
		deadline := time.Now().Add(120 * time.Second)
		for time.Now().Before(deadline) {
			if v, e := rdb.Get(ctx, cluster.ExecResultPrefix+execID).Result(); e == nil {
				if v == "__PENDING__" { // v73节点送达占位: 继续等真实结果
					time.Sleep(500 * time.Millisecond)
					continue
				}
				rdb.Del(ctx, cluster.ExecResultPrefix+execID)
				out = v
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if strings.Contains(out, "POC-DEPLOY-OK") {
			okCnt++
			addAILog(id, "节点 %s 分发成功: %s", nid, out)
		} else {
			addAILog(id, "节点 %s 分发失败: %s", nid, out)
		}
	}
	addAILog(id, "分发完成(%d POC): %d/%d 节点成功", count, okCnt, len(nodeIDs))
	return len(nodeIDs), okCnt, nil
}

// ---------- HTTP handlers ----------

// handleAIUpdateStart POST /api/ai-update/start: 校验配置->防重入->起goroutine跑流水线
func handleAIUpdateStart(c *gin.Context) {
	if err := ensureAIUpdateTable(); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	if _, _, _, ok := aiLLMConfig(); !ok {
		c.JSON(400, gin.H{"error": "请先在设置页配置大模型"})
		return
	}
	// 僵尸running行兜底(进程被杀/重启残留的假running会永久挡住新任务)
	db.Exec(`UPDATE ai_update_history SET status='failed', msg='超时中断(进程重启?)', finished_at=now()
		WHERE status='running' AND started_at < now() - interval '6 hours'`)
	if atomic.LoadInt32(&aiPipelineBusy) == 1 {
		c.JSON(409, gin.H{"error": "已有AI更新在运行"})
		return
	}
	var runID int64
	if err := db.QueryRow(`SELECT id FROM ai_update_history WHERE status='running' LIMIT 1`).Scan(&runID); err == nil {
		c.JSON(409, gin.H{"error": "已有AI更新在运行"})
		return
	}
	// 原子CAS为最终闸门: DB行检查是只读快照, 两个并发start都能通过它, CAS保证只放行一个
	if !atomic.CompareAndSwapInt32(&aiPipelineBusy, 0, 1) {
		c.JSON(409, gin.H{"error": "已有AI更新在运行"})
		return
	}
	id, err := aiInsertHistory()
	if err != nil {
		atomic.StoreInt32(&aiPipelineBusy, 0)
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	go func() {
		defer atomic.StoreInt32(&aiPipelineBusy, 0)
		runAIUpdate(id)
	}()
	c.JSON(200, gin.H{"ok": true, "id": id})
}

// handleAIUpdateProgress GET /api/ai-update/progress: running行优先; 无则返回最近一条终态; 空表{"running":false}
func handleAIUpdateProgress(c *gin.Context) {
	if err := ensureAIUpdateTable(); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	var id int64
	var step, msg string
	var progress int
	if err := db.QueryRow(`SELECT id,COALESCE(step,''),COALESCE(progress,0),COALESCE(msg,'')
		FROM ai_update_history WHERE status='running' ORDER BY id DESC LIMIT 1`).
		Scan(&id, &step, &progress, &msg); err == nil {
		c.JSON(200, gin.H{"running": true, "id": id, "step": step, "progress": progress,
			"msg": msg, "log": aiLogTail(id, 30)})
		return
	}
	var status, report string
	var statsRaw []byte
	if err := db.QueryRow(`SELECT id,COALESCE(step,''),COALESCE(progress,0),COALESCE(msg,''),status,
		COALESCE(report,''),COALESCE(stats,'{}'::jsonb)
		FROM ai_update_history ORDER BY id DESC LIMIT 1`).
		Scan(&id, &step, &progress, &msg, &status, &report, &statsRaw); err != nil {
		c.JSON(200, gin.H{"running": false}) // 空表
		return
	}
	stats := map[string]interface{}{}
	json.Unmarshal(statsRaw, &stats)
	c.JSON(200, gin.H{"running": false, "id": id, "status": status, "step": step, "progress": progress,
		"msg": msg, "report": report, "stats": stats, "log": aiLogTail(id, 30)})
}

// handleAIUpdateTest POST /api/ai-update/test: 调LLM发"回复OK"验证连通
// P2-4: body带来的配置只用于本次测试, 一律不写settings(消除"测连通性顺带把半截配置落库"的副作用),
// 缺项按 局部变量(body)>settings 回落; 要持久化请走PUT /api/settings
func handleAIUpdateTest(c *gin.Context) {
	var req struct {
		AIApiURL string `json:"ai_api_url"`
		AIApiKey string `json:"ai_api_key"`
		AIModel  string `json:"ai_model"`
	}
	_ = c.BindJSON(&req) // 空body放行
	// 局部变量优先级 body > settings: body带了哪项就用哪项, 没带的回落已保存值
	apiURL := getSetting("ai_api_url")
	apiKey := getSetting("ai_api_key")
	model := getSetting("ai_model")
	if v := strings.TrimSpace(req.AIApiURL); v != "" {
		apiURL = v
	}
	if v := strings.TrimSpace(req.AIApiKey); v != "" {
		apiKey = v
	}
	if v := strings.TrimSpace(req.AIModel); v != "" {
		model = v
	}
	rep, err := callLLMWith(apiURL, apiKey, model, "回复OK")
	if err != nil {
		c.JSON(200, gin.H{"ok": false, "error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"ok": true, "reply": strings.TrimSpace(rep)})
}

// ---------- 定时器 ----------

// StartAIUpdateJanitor AI定时更新(ai_update_hours>0才启用): 10分钟ticker巡检,
// 距最近一轮started_at超过N小时且无running任务 -> 自动触发(照StartPocSyncJanitor姿势)
func StartAIUpdateJanitor(ctx context.Context) {
	if err := ensureAIUpdateTable(); err != nil {
		stdLog("[ai-update] 建表失败, 定时器不启用: %v", err)
		return
	}
	// 进程重启兜底(v79.1): 流水线只在master进程内跑, 启动时仍为running的行必是上次进程被杀残留,
	// 不清理会让重启后最多6小时无法手动启动新任务(假running一直409)
	db.Exec(`UPDATE ai_update_history SET status='failed', msg='进程重启中断', finished_at=now()
		WHERE status='running'`)
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				hours, _ := atoiDefault(strings.TrimSpace(getSetting("ai_update_hours")), 0)
				if hours <= 0 {
					continue
				}
				// 未配置LLM不自动跑: 防止只设了间隔没配Key时, 静默跑备选源全流水线(拉取+分发)
				if _, _, _, ok := aiLLMConfig(); !ok {
					continue
				}
				// 僵尸running行兜底(极端情况下进程异常且启动清扫未生效的残留)
				db.Exec(`UPDATE ai_update_history SET status='failed', msg='超时中断(进程重启?)', finished_at=now()
					WHERE status='running' AND started_at < now() - interval '6 hours'`)
				var running int
				db.QueryRow(`SELECT count(*) FROM ai_update_history WHERE status='running'`).Scan(&running)
				if running > 0 {
					continue
				}
				var last sql.NullTime
				db.QueryRow(`SELECT started_at FROM ai_update_history ORDER BY id DESC LIMIT 1`).Scan(&last)
				if last.Valid && time.Since(last.Time) < time.Duration(hours)*time.Hour {
					continue
				}
				if !atomic.CompareAndSwapInt32(&aiPipelineBusy, 0, 1) {
					continue // 手动任务正在跑
				}
				id, err := aiInsertHistory()
				if err != nil {
					atomic.StoreInt32(&aiPipelineBusy, 0)
					continue
				}
				stdLog("[ai-update] 定时触发 #%d (每%d小时)", id, hours)
				go func() {
					defer atomic.StoreInt32(&aiPipelineBusy, 0)
					runAIUpdate(id)
				}()
			}
		}
	}()
}
