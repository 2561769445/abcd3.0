package master

// pocs.go POC漏洞库管理(v76): 统一入库+三层去重+GitHub源拉取+分发到节点config/pocs
//
// 去重策略(入库统一走 upsertPoc):
//   1) content_md5 完全相同           -> skipped(重复文件)
//   2) template_id 相同但内容不同      -> updated(同模板新版本, 覆盖内容)
//   3) 全新                           -> added
//
// 分发: enabled POC 打包 tar.gz 放 dl/(pocs_前缀过白名单), exec通道让在线节点
//       curl下载+解压到 /opt/config/pocs(节点WorkingDirectory=/opt, 相对路径config/pocs天然生效)。

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/md5"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"abcd/cluster"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"
	"gopkg.in/yaml.v3"
)

// 指纹库与内置映射(从引擎config复制, 供补全与"内置映射"只读展示)
//
//go:embed config/finger.yaml
var embedFingerYaml []byte

//
//go:embed config/workflow.yaml
var embedWorkflowYaml []byte

//
//go:embed config/ehole_finger.yaml
var embedEholeFingerYaml []byte

// ---------- POC 元信息解析 ----------

type pocMeta struct {
	Type        string // nuclei / xray / other
	TemplateID  string // nuclei=id字段 / xray=name字段
	Severity    string
	Tags        string
	Description string
}

// parsePocMeta 从yaml内容提取类型与去重键。解析失败不阻塞入库(类型other, 键用md5兜底)。
func parsePocMeta(content string) pocMeta {
	m := pocMeta{Type: "other", Severity: "info"}
	var raw map[string]interface{}
	if err := yaml.Unmarshal([]byte(content), &raw); err != nil {
		return m
	}
	get := func(k string) (string, bool) {
		if v, ok := raw[k]; ok {
			if s, ok2 := v.(string); ok2 {
				return strings.TrimSpace(s), true
			}
		}
		return "", false
	}
	// nuclei模板特征: 顶层 id + info{name,severity,tags}
	if id, ok := get("id"); ok && id != "" {
		m.Type = "nuclei"
		m.TemplateID = id
		if info, ok := raw["info"].(map[string]interface{}); ok {
			if s, ok := info["severity"].(string); ok {
				m.Severity = strings.ToLower(strings.TrimSpace(s))
			}
			if t, ok := info["tags"].(string); ok {
				m.Tags = strings.TrimSpace(t)
			}
			if d, ok := info["name"].(string); ok {
				m.Description = strings.TrimSpace(d)
			}
		}
		if _, hasWorkflows := raw["workflows"]; hasWorkflows {
			m.Type = "nuclei-workflow"
		}
		return m
	}
	// xray poc特征: 顶层 name + rules/transport/detail
	if name, ok := get("name"); ok && name != "" {
		if _, hasRules := raw["rules"]; hasRules {
			m.Type = "xray"
			m.TemplateID = name
			if detail, ok := raw["detail"].(map[string]interface{}); ok {
				if s, ok := detail["severity"].(string); ok {
					m.Severity = strings.ToLower(strings.TrimSpace(s))
				}
			}
			return m
		}
		if _, hasTransport := raw["transport"]; hasTransport {
			m.Type = "xray"
			m.TemplateID = name
			return m
		}
	}
	return m
}

func pocMD5(content string) string { return fmt.Sprintf("%x", md5.Sum([]byte(content))) }

// sanitizePocName 清洗文件名: 去掉路径穿越, 保留相对子目录结构
var pocNameRe = regexp.MustCompile(`[^\w\.\-/]+`)

func sanitizePocName(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	for strings.Contains(name, "..") {
		name = strings.ReplaceAll(name, "..", ".")
	}
	name = pocNameRe.ReplaceAllString(name, "_")
	name = strings.Trim(name, "/_. ")
	if name == "" {
		name = "poc_" + time.Now().Format("0102150405") + ".yaml"
	}
	if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
		name += ".yaml"
	}
	return name
}

// ---------- 入库(三层去重) ----------

// upsertPoc 统一入库口。返回 added/updated/skipped/invalid。
// upsertMu 串行化POC入库(压测F4: 并发batch同键竞态2模板落5行; 入库低频, 全函数互斥无损性能)
var upsertMu sync.Mutex

func upsertPoc(name, content, source string) (string, error) {
	upsertMu.Lock()
	defer upsertMu.Unlock()
	if strings.TrimSpace(content) == "" {
		return "invalid", fmt.Errorf("empty content")
	}
	name = sanitizePocName(name)
	meta := parsePocMeta(content)
	md5v := pocMD5(content)

	// 1) 内容完全相同 -> skip
	var existID int64
	err := db.QueryRow(`SELECT id FROM pocs WHERE content_md5=$1 LIMIT 1`, md5v).Scan(&existID)
	if err == nil {
		// 名字变了但内容一样: 同步名字展示(保留原记录, 更新name/source)
		db.Exec(`UPDATE pocs SET name=$1, source=$2, updated_at=now() WHERE id=$3`, name, source, existID)
		return "skipped", nil
	}
	if err != sql.ErrNoRows {
		return "invalid", err
	}

	// 2) 同模板ID不同内容 -> 版本更新
	if meta.TemplateID != "" {
		var tidID int64
		err = db.QueryRow(`SELECT id FROM pocs WHERE template_id=$1 LIMIT 1`, meta.TemplateID).Scan(&tidID)
		if err == nil {
			_, err = db.Exec(`UPDATE pocs SET name=$1, content=$2, content_md5=$3, severity=$4,
				tags=$5, poc_type=$6, source=$7, updated_at=now() WHERE id=$8`,
				name, content, md5v, normSeverity(meta.Severity), meta.Tags, meta.Type, source, tidID)
			return "updated", err
		}
		if err != sql.ErrNoRows {
			return "invalid", err
		}
	}

	// 3) 全新入库
	_, err = db.Exec(`INSERT INTO pocs (name, poc_type, template_id, content_md5, severity, tags, source, enabled, content)
		VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8)`,
		name, meta.Type, meta.TemplateID, md5v, normSeverity(meta.Severity), meta.Tags, source, content)
	return "added", err
}

// ---------- CRUD handlers ----------

type PocRow struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	PocType     string     `json:"poc_type"`
	TemplateID  string     `json:"template_id"`
	Severity    string     `json:"severity"`
	Tags        string     `json:"tags"`
	Source      string     `json:"source"`
	Enabled     int        `json:"enabled"`
	Content     string     `json:"content,omitempty"`
	Size        int        `json:"size"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

func buildPocFilter(c *gin.Context) (string, []interface{}) {
	conds := []string{"1=1"}
	var args []interface{}
	n := 1
	add := func(col, op, val string) {
		conds = append(conds, col+" "+op+" $"+itoa(n))
		args = append(args, val)
		n++
	}
	if v := c.Query("search"); v != "" {
		conds = append(conds, "(name ILIKE $"+itoa(n)+" OR template_id ILIKE $"+itoa(n)+" OR tags ILIKE $"+itoa(n)+")")
		args = append(args, "%"+v+"%")
		n++
	}
	if v := c.Query("poc_type"); v != "" {
		add("poc_type", "=", v)
	}
	if v := c.Query("severity"); v != "" {
		add("severity", "=", v)
	}
	if v := c.Query("source"); v != "" {
		add("source", "=", v)
	}
	if v := c.Query("enabled"); v != "" {
		add("enabled", "=", v)
	}
	return "WHERE " + strings.Join(conds, " AND "), args
}

func handleListPocs(c *gin.Context) {
	where, args := buildPocFilter(c)
	// v79.3 分页clamp(P2-1): page=0/负数会算出负OFFSET直接打穿PG报500, clamp写法照handleListPocMappings
	page, _ := atoiDefault(c.Query("page"), 1)
	if page < 1 {
		page = 1
	}
	ps, _ := atoiDefault(c.Query("page_size"), 50)
	if ps < 1 {
		ps = 50
	}
	if ps > 500 {
		ps = 500
	}
	var total int
	_ = db.QueryRow(`SELECT count(*) FROM pocs `+where, args...).Scan(&total)
	withContent := c.Query("content") == "1"
	cols := `id,name,poc_type,template_id,severity,tags,source,enabled,created_at,updated_at,length(content)`
	if withContent {
		cols = `id,name,poc_type,template_id,severity,tags,source,enabled,content,created_at,updated_at,length(content)`
	}
	rows, err := db.Query(`SELECT `+cols+` FROM pocs `+where+` ORDER BY updated_at DESC LIMIT `+itoa(ps)+` OFFSET `+itoa((page-1)*ps), args...)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	defer rows.Close()
	out := []PocRow{}
	for rows.Next() {
		var p PocRow
		var err2 error
		if withContent {
			err2 = rows.Scan(&p.ID, &p.Name, &p.PocType, &p.TemplateID, &p.Severity, &p.Tags, &p.Source, &p.Enabled, &p.Content, &p.CreatedAt, &p.UpdatedAt, &p.Size)
		} else {
			err2 = rows.Scan(&p.ID, &p.Name, &p.PocType, &p.TemplateID, &p.Severity, &p.Tags, &p.Source, &p.Enabled, &p.CreatedAt, &p.UpdatedAt, &p.Size)
		}
		if err2 == nil {
			out = append(out, p)
		}
	}
	c.JSON(200, gin.H{"rows": out, "total": total, "page": page, "page_size": ps})
}

// pocStatsCache stats结果30秒缓存: 该接口含大数组ANY全表统计, 高并发直打PG会拖垮(v79.1压测实锤)
var (
	pocStatsMu       sync.Mutex
	pocStatsCache    gin.H
	pocStatsCacheAt  time.Time
)

func handlePocStats(c *gin.Context) {
	// singleflight持锁重建 + stale-while-revalidate(P2-3): PG极端慢时不让后续stats请求在锁上无限排队堆goroutine
	//   新鲜缓存(30s)直接回; 缓存过期/不存在时TryLock抢重建权——
	//   抢到: 本请求重建(查询失败的残缺结果不写缓存, 下个请求重试);
	//   抢不到: 有人正在重建——有旧缓存(哪怕过期)立即回旧值不排队; 无缓存(冷启动)最多等15s, 超时503放弃
	pocStatsMu.Lock()
	if pocStatsCache != nil && time.Since(pocStatsCacheAt) < 30*time.Second {
		cached := pocStatsCache
		pocStatsMu.Unlock()
		c.JSON(200, cached)
		return
	}
	pocStatsMu.Unlock()

	if !pocStatsMu.TryLock() {
		// 锁被占=有人正在重建: stale-while-revalidate, 直接回上一份旧缓存不排队
		pocStatsMu.Lock()
		cached := pocStatsCache
		pocStatsMu.Unlock()
		if cached != nil {
			c.JSON(200, cached)
			return
		}
		// 冷启动无任何缓存: 有限等待重建者完成(15s), 到点放弃
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(200 * time.Millisecond)
			if pocStatsMu.TryLock() {
				cached := pocStatsCache
				pocStatsMu.Unlock()
				if cached != nil {
					c.JSON(200, cached)
					return
				}
				break // 重建者失败退出且没写缓存: 放弃本请求, 下个请求重试重建
			}
		}
		c.JSON(503, gin.H{"error": "stats busy"})
		return
	}
	// 重建路径: 持锁到函数尾(快路径已Unlock后return, 无defer冲突)
	defer pocStatsMu.Unlock()
	// 双检: 抢到锁的瞬间可能刚好有前一个重建者完成
	if pocStatsCache != nil && time.Since(pocStatsCacheAt) < 30*time.Second {
		c.JSON(200, pocStatsCache)
		return
	}
	out := gin.H{}
	rows, _ := db.Query(`SELECT poc_type, count(*) FROM pocs GROUP BY poc_type`)
	m := gin.H{}
	if rows != nil {
		for rows.Next() {
			var k string
			var v int
			rows.Scan(&k, &v)
			m[k] = v
		}
		rows.Close()
	}
	out["by_type"] = m
	rows2, _ := db.Query(`SELECT severity, count(*) FROM pocs GROUP BY severity`)
	m2 := gin.H{}
	if rows2 != nil {
		for rows2.Next() {
			var k string
			var v int
			rows2.Scan(&k, &v)
			m2[k] = v
		}
		rows2.Close()
	}
	out["by_severity"] = m2
	rows3, _ := db.Query(`SELECT source, count(*) FROM pocs GROUP BY source ORDER BY count(*) DESC`)
	m3 := gin.H{}
	if rows3 != nil {
		for rows3.Next() {
			var k string
			var v int
			rows3.Scan(&k, &v)
			m3[k] = v
		}
		rows3.Close()
	}
	out["by_source"] = m3
	var total, enabled int
	// P2-3b: 总数查询失败=DB不可用, total键不写 -> 下方"缺total不缓存"判定生效(下次请求重试)
	totalOK := db.QueryRow(`SELECT count(*) FROM pocs`).Scan(&total) == nil
	db.QueryRow(`SELECT count(*) FROM pocs WHERE enabled=1`).Scan(&enabled)
	if totalOK {
		out["total"] = total
		out["enabled"] = enabled
	}
	// 映射覆盖统计(v76d): 有映射才会被引擎跑(workflow组合模板自身无需挂, 不计入未映射)
	// v80: mapped计数改查refs(一行一引用+idx_pmr_tid索引), JOIN pocs保持"库里存在才算"语义(防悬空refs把unmapped算负)
	mset := mappedTemplateSet()
	var mappedCnt, wfCnt int
	db.QueryRow(`SELECT count(DISTINCT r.template_id) FROM poc_mapping_refs r
		JOIN pocs p ON p.template_id = r.template_id
		WHERE r.template_id = ANY($1)`, pqArray(idsOfSet(mset))).Scan(&mappedCnt)
	db.QueryRow(`SELECT count(*) FROM pocs WHERE poc_type LIKE '%workflow%'`).Scan(&wfCnt)
	if totalOK { // unmapped依赖total, DB报错不猜
		out["mapped"] = mappedCnt
		out["unmapped"] = total - mappedCnt - wfCnt
		out["workflows"] = wfCnt
	}
	// P2-3b: 查询失败的残缺结果(空map/缺total键)只回当前结果不写缓存, 防坏数据占坑30秒
	if len(out) == 0 || out["total"] == nil {
		c.JSON(200, out)
		return
	}
	pocStatsCache = out
	pocStatsCacheAt = time.Now()
	c.JSON(200, out)
}

func idsOfSet(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}

func pqArray(arr []string) interface{} {
	return pq.Array(arr)
}

// handleAddPoc 手动添加: {"name":"x.yaml","content":"...","source":"custom"}
func handleAddPoc(c *gin.Context) {
	var req struct {
		Name    string `json:"name"`
		Content string `json:"content"`
		Source  string `json:"source"`
	}
	if err := c.BindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		c.JSON(400, gin.H{"error": "POC内容为空"})
		return
	}
	if req.Source == "" {
		req.Source = "custom"
	}
	status, err := upsertPoc(req.Name, req.Content, req.Source)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	// 导入即对上: 即时自动挂指纹(v76f)
	meta := parsePocMeta(req.Content)
	fingers := autoMapSingle(meta.TemplateID, meta.Tags, req.Content)
	scheduleAutoDeploy()
	c.JSON(200, gin.H{"status": status, "name": sanitizePocName(req.Name), "auto_mapped": fingers})
}

// handleUploadPocs 批量上传yaml(POST multipart, file字段可重复)
func handleUploadPocs(c *gin.Context) {
	form, err := c.MultipartForm()
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	source := c.PostForm("source")
	if source == "" {
		source = "custom"
	}
	added, updated, skipped, invalid := 0, 0, 0, 0
	var mappedFingers []string
	for _, fh := range form.File["file"] {
		if fh.Size > 1024*1024 { // 单文件1MB上限
			invalid++
			continue
		}
		f, err := fh.Open()
		if err != nil {
			invalid++
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(f, 1024*1024+1))
		f.Close()
		st, err := upsertPoc(fh.Filename, string(b), source)
		if err != nil {
			invalid++
			continue
		}
		meta := parsePocMeta(string(b))
		mappedFingers = append(mappedFingers, autoMapSingle(meta.TemplateID, meta.Tags, string(b))...)
		switch st {
		case "added":
			added++
		case "updated":
			updated++
		case "skipped":
			skipped++
		}
	}
	if added+updated > 0 {
		scheduleAutoDeploy()
	}
	c.JSON(200, gin.H{"added": added, "updated": updated, "skipped": skipped, "invalid": invalid,
		"auto_mapped": splitList(joinList(mappedFingers))})
}

func handleUpdatePoc(c *gin.Context) {
	var req struct {
		Name    *string `json:"name"`
		Content *string `json:"content"`
		Enabled *int    `json:"enabled"`
	}
	if err := c.BindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	var id int
	fmt.Sscanf(c.Param("id"), "%d", &id)
	if id <= 0 {
		c.JSON(400, gin.H{"error": "bad id"})
		return
	}
	// 纯启停
	if req.Content == nil && req.Name == nil {
		if req.Enabled == nil {
			c.JSON(400, gin.H{"error": "nothing to update"})
			return
		}
		db.Exec(`UPDATE pocs SET enabled=$1, updated_at=now() WHERE id=$2`, *req.Enabled, id)
		c.JSON(200, gin.H{"ok": true})
		return
	}
	// 改名/改内容: 原地UPDATE(保id稳定, 删旧插新会让前端持有的旧id静默失效), 重算meta
	var oldName, oldContent string
	err := db.QueryRow(`SELECT COALESCE(name,''),COALESCE(content,'') FROM pocs WHERE id=$1`, id).Scan(&oldName, &oldContent)
	if err != nil {
		c.JSON(404, gin.H{"error": "poc不存在"})
		return
	}
	name := oldName
	if req.Name != nil && *req.Name != "" {
		name = *req.Name
	}
	content := oldContent
	if req.Content != nil {
		content = *req.Content
	}
	meta := parsePocMeta(content)
	_, err = db.Exec(`UPDATE pocs SET name=$1, content=$2, poc_type=$3, template_id=$4,
		content_md5=$5, severity=$6, tags=$7, updated_at=now() WHERE id=$8`,
		name, content, meta.Type, meta.TemplateID, pocMD5(content), normSeverity(meta.Severity), meta.Tags, id)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"ok": true})
}

func handleDeletePoc(c *gin.Context) {
	db.Exec(`DELETE FROM pocs WHERE id=$1`, c.Param("id"))
	c.JSON(200, gin.H{"ok": true})
}

// handleDedupePocs 手动全量去重兜底: 同template_id保最新 + 同md5保一条
func handleDedupePocs(c *gin.Context) {
	r1, e1 := db.Exec(`DELETE FROM pocs a USING pocs b
		WHERE a.id < b.id AND a.content_md5 = b.content_md5 AND a.content_md5 <> ''`)
	r2, e2 := db.Exec(`DELETE FROM pocs a USING pocs b
		WHERE a.id < b.id AND a.template_id = b.template_id AND a.template_id <> ''`)
	removed := 0
	if e1 == nil {
		n, _ := r1.RowsAffected()
		removed += int(n)
	}
	if e2 == nil {
		n, _ := r2.RowsAffected()
		removed += int(n)
	}
	var total int
	db.QueryRow(`SELECT count(*) FROM pocs`).Scan(&total)
	c.JSON(200, gin.H{"removed": removed, "remaining": total})
}

// ---------- GitHub 源管理 ----------

type PocSourceRow struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	RepoURL     string     `json:"repo_url"`
	SubPath     string     `json:"sub_path"`
	Branch      string     `json:"branch"`
	Enabled     int        `json:"enabled"`
	AutoSync    int        `json:"auto_sync"`
	SyncHours   int        `json:"sync_hours"`
	LastSync    *time.Time `json:"last_sync"`
	LastAdded   int        `json:"last_added"`
	LastUpdated int        `json:"last_updated"`
	LastSkipped int        `json:"last_skipped"`
	LastError   string     `json:"last_error"`
	CreatedAt   time.Time  `json:"created_at"`
}

func handleListPocSources(c *gin.Context) {
	rows, err := db.Query(`SELECT id,name,repo_url,COALESCE(sub_path,''),COALESCE(branch,''),enabled,auto_sync,
		COALESCE(sync_hours,24),last_sync,last_added,last_updated,last_skipped,COALESCE(last_error,''),created_at
		FROM poc_sources ORDER BY id`)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	defer rows.Close()
	out := []PocSourceRow{}
	for rows.Next() {
		var s PocSourceRow
		if err := rows.Scan(&s.ID, &s.Name, &s.RepoURL, &s.SubPath, &s.Branch, &s.Enabled, &s.AutoSync,
			&s.SyncHours, &s.LastSync, &s.LastAdded, &s.LastUpdated, &s.LastSkipped, &s.LastError, &s.CreatedAt); err == nil {
			out = append(out, s)
		}
	}
	c.JSON(200, out)
}

func handleAddPocSource(c *gin.Context) {
	var req PocSourceRow
	if err := c.BindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if req.Name == "" || req.RepoURL == "" {
		c.JSON(400, gin.H{"error": "名称和仓库地址必填"})
		return
	}
	if req.SyncHours <= 0 {
		req.SyncHours = 24
	}
	if _, err := db.Exec(`INSERT INTO poc_sources (name,repo_url,sub_path,branch,enabled,auto_sync,sync_hours)
		VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (name) DO UPDATE SET repo_url=EXCLUDED.repo_url,
		sub_path=EXCLUDED.sub_path, branch=EXCLUDED.branch, enabled=EXCLUDED.enabled,
		auto_sync=EXCLUDED.auto_sync, sync_hours=EXCLUDED.sync_hours`,
		req.Name, req.RepoURL, req.SubPath, req.Branch, req.Enabled, req.AutoSync, req.SyncHours); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"ok": true})
}

func handleUpdatePocSource(c *gin.Context) {
	var req PocSourceRow
	if err := c.BindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if req.SyncHours <= 0 {
		req.SyncHours = 24
	}
	_, err := db.Exec(`UPDATE poc_sources SET name=$1,repo_url=$2,sub_path=$3,branch=$4,enabled=$5,
		auto_sync=$6,sync_hours=$7 WHERE id=$8`,
		req.Name, req.RepoURL, req.SubPath, req.Branch, req.Enabled, req.AutoSync, req.SyncHours, c.Param("id"))
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"ok": true})
}

func handleDeletePocSource(c *gin.Context) {
	db.Exec(`DELETE FROM poc_sources WHERE id=$1`, c.Param("id"))
	c.JSON(200, gin.H{"ok": true})
}

// ---------- GitHub 拉取 ----------

// ghProxyURL 拼代理前缀(settings github_proxy, 如 https://ghproxy.net/)
func ghProxyURL(raw string) string {
	p := strings.TrimSpace(getSetting("github_proxy"))
	if p == "" {
		return raw
	}
	return strings.TrimSuffix(p, "/") + "/" + raw
}

func ghClient() *http.Client {
	return &http.Client{Timeout: 600 * time.Second}
}

// parseRepoURL 提取 owner/repo
func parseRepoURL(u string) (string, string, error) {
	u = strings.TrimSpace(u)
	u = strings.TrimSuffix(u, ".git")
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	u = strings.TrimPrefix(u, "github.com/")
	parts := strings.Split(u, "/")
	if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
		return parts[0], parts[1], nil
	}
	return "", "", fmt.Errorf("无法解析仓库地址: %s", u)
}

// ghDefaultBranch 查默认分支(匿名api限流60/h, 单次pull只调一次, 命中即缓存到branch字段)
func ghDefaultBranch(owner, repo string) (string, error) {
	token := strings.TrimSpace(getSetting("github_token"))
	req, _ := http.NewRequest("GET", ghProxyURL("https://api.github.com/repos/"+owner+"/"+repo), nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("User-Agent", "abcd-poclib")
	resp, err := ghClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("api %d: %s", resp.StatusCode, string(b[:min(len(b), 200)]))
	}
	var out struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return "", err
	}
	if out.DefaultBranch == "" {
		return "main", nil
	}
	return out.DefaultBranch, nil
}

// pullGithubSource 拉取一个源: tarball下载->解包解析yaml->upsertPoc去重入库
func pullGithubSource(src PocSourceRow) (added, updated, skipped int, err error) {
	owner, repo, err := parseRepoURL(src.RepoURL)
	if err != nil {
		return 0, 0, 0, err
	}
	branch := strings.TrimSpace(src.Branch)
	if branch == "" {
		if branch, err = ghDefaultBranch(owner, repo); err != nil {
			return 0, 0, 0, fmt.Errorf("查默认分支失败: %v", err)
		}
	}
	// codeload tarball不走api限流
	dlURL := ghProxyURL(fmt.Sprintf("https://codeload.github.com/%s/%s/tar.gz/refs/heads/%s", owner, repo, url.PathEscape(branch)))
	req, _ := http.NewRequest("GET", dlURL, nil)
	req.Header.Set("User-Agent", "abcd-poclib")
	resp, err := ghClient().Do(req)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("下载失败: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, 0, 0, fmt.Errorf("下载HTTP %d: %s", resp.StatusCode, string(b))
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("gzip解包失败: %v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	// tarball顶层目录形如 repo-<sha>/, sub_path匹配在其后
	rootPrefix := ""
	count := 0
	for {
		hdr, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return added, updated, skipped, fmt.Errorf("tar读取失败: %v", e)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(hdr.Name)
		if rootPrefix == "" {
			if i := strings.Index(name, "/"); i > 0 {
				rootPrefix = name[:i+1]
			}
		}
		rel := strings.TrimPrefix(name, rootPrefix)
		if !strings.HasSuffix(rel, ".yaml") && !strings.HasSuffix(rel, ".yml") {
			continue
		}
		// nuclei-templates里 workflow/semantic 等目录噪声大, sub_path为空时全收由用户自己筛
		if sub := strings.TrimSpace(src.SubPath); sub != "" {
			sub = strings.Trim(sub, "/")
			if !(rel == sub || strings.HasPrefix(rel, sub+"/")) {
				continue
			}
		}
		if hdr.Size > 1024*1024 {
			skipped++
			continue
		}
		b, e := io.ReadAll(io.LimitReader(tr, 1024*1024+1))
		if e != nil || len(b) > 1024*1024 {
			skipped++
			continue
		}
		count++
		if count > 50000 { // 安全阀
			break
		}
		st, e := upsertPoc(rel, string(b), src.Name)
		if e != nil {
			skipped++
			continue
		}
		switch st {
		case "added":
			added++
		case "updated":
			updated++
		case "skipped":
			skipped++
		}
	}
	db.Exec(`UPDATE poc_sources SET last_sync=now(), last_added=$1, last_updated=$2, last_skipped=$3,
		last_error='', branch=$4 WHERE id=$5`, added, updated, skipped, branch, src.ID)
	// 拉完自动挂指纹映射: 无映射的POC引擎不会跑(v76d)
	if added > 0 {
		autoMapPocs()
		scheduleAutoDeploy() // 新POC自动分发节点(v76i: pull路径补上, 手动路径v76f已有)
	}
	return added, updated, skipped, nil
}

// handlePullPocSource 手动触发拉取(?wait=1默认同步等结果, 大仓库可wait=0异步)
func handlePullPocSource(c *gin.Context) {
	var src PocSourceRow
	err := db.QueryRow(`SELECT id,name,repo_url,COALESCE(sub_path,''),COALESCE(branch,''),enabled,auto_sync,
		COALESCE(sync_hours,24) FROM poc_sources WHERE id=$1`, c.Param("id")).
		Scan(&src.ID, &src.Name, &src.RepoURL, &src.SubPath, &src.Branch, &src.Enabled, &src.AutoSync, &src.SyncHours)
	if err != nil {
		c.JSON(404, gin.H{"error": "源不存在"})
		return
	}
	if c.DefaultQuery("wait", "1") == "0" {
		go func() {
			if _, _, _, e := pullGithubSource(src); e != nil {
				db.Exec(`UPDATE poc_sources SET last_error=$1, last_sync=now() WHERE id=$2`, e.Error(), src.ID)
			}
		}()
		c.JSON(200, gin.H{"async": true})
		return
	}
	added, updated, skipped, e := pullGithubSource(src)
	if e != nil {
		db.Exec(`UPDATE poc_sources SET last_error=$1, last_sync=now() WHERE id=$2`, e.Error(), src.ID)
		c.JSON(500, gin.H{"error": e.Error()})
		return
	}
	c.JSON(200, gin.H{"added": added, "updated": updated, "skipped": skipped})
}

// ---------- 导出与分发 ----------

// exportPocsTar 导出全部enabled POC为tar.gz(仅yaml成员, 相对name为路径), 返回dl目录文件名
func exportPocsTar() (string, int, error) {
	rows, err := db.Query(`SELECT name, content FROM pocs WHERE enabled=1`)
	if err != nil {
		return "", 0, err
	}
	defer rows.Close()
	type pc struct{ name, content string }
	all := []pc{}
	for rows.Next() {
		var p pc
		if rows.Scan(&p.name, &p.content) == nil {
			all = append(all, p)
		}
	}
	if len(all) == 0 {
		return "", 0, fmt.Errorf("漏洞库为空, 先添加或拉取POC")
	}
	fname := "pocs_" + time.Now().Format("20060102150405") + ".tar.gz"
	if err := os.MkdirAll(dlDir, 0o755); err != nil {
		return "", 0, err
	}
	f, err := os.Create(dlDir + "/" + fname)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	gzw := gzip.NewWriter(f)
	defer gzw.Close()
	tw := tar.NewWriter(gzw)
	defer tw.Close()
	seen := map[string]bool{}
	for _, p := range all {
		n := p.name
		for i := 2; seen[n]; i++ { // 同名碰撞加序号
			n = fmt.Sprintf("%s_%d.yaml", strings.TrimSuffix(p.name, path.Ext(p.name)), i)
		}
		seen[n] = true
		b := []byte(p.content)
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(b)), ModTime: time.Now()})
		tw.Write(b)
	}
	// 指纹映射随包分发: 解压后deploy命令挪到/opt/config/workflow.yaml(引擎自动与内嵌合并)
	if wf, err := buildWorkflowYaml(); err == nil && wf != nil {
		tw.WriteHeader(&tar.Header{Name: "._abcd_workflow_.yaml", Mode: 0o644, Size: int64(len(wf)), ModTime: time.Now()})
		tw.Write(wf)
	}
	// 补充指纹随包分发(v76h): poc-*产品指纹, 节点/opt/config/finger.yaml与内嵌合并
	if fr, err := buildFingerYaml(); err == nil && fr != nil {
		tw.WriteHeader(&tar.Header{Name: "._abcd_finger_.yaml", Mode: 0o644, Size: int64(len(fr)), ModTime: time.Now()})
		tw.Write(fr)
	}
	return fname, len(all), nil
}

// handleDeployPocs 分发: 打包->dl/->exec通道让在线节点curl+解压到/opt/config/pocs
//   body: {"mode":"merge"|"replace"} replace=先清节点config/pocs再解压(严格一致)
func handleDeployPocs(c *gin.Context) {
	var req struct {
		Mode string `json:"mode"`
	}
	_ = c.BindJSON(&req)
	if req.Mode != "replace" {
		req.Mode = "merge"
	}
	fname, count, err := exportPocsTar()
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	// master对外地址: settings master_url优先, 否则用本次请求Host(浏览器可达≈节点大概率可达)
	base := strings.TrimSpace(getSetting("master_url"))
	if base == "" {
		base = "http://" + c.Request.Host
	}
	base = strings.TrimSuffix(base, "/")
	dlURL := base + "/dl/" + fname + "?k=" + installKey

	// 在线节点: PG nodes表 online=true
	nodeRows, err := db.Query(`SELECT id FROM nodes WHERE online=true`)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	var nodeIDs []string
	for nodeRows.Next() {
		var id string
		if nodeRows.Scan(&id) == nil {
			nodeIDs = append(nodeIDs, id)
		}
	}
	nodeRows.Close()

	clearCmd := ""
	if req.Mode == "replace" {
		clearCmd = "rm -rf /opt/config/pocs && "
	}
	// 映射文件挪到/opt/config/workflow.yaml(全量重写幂等; 无映射条目时tar里没有该文件, mv -f兜底不报错)
	// 补充指纹挪到/opt/config/finger.yaml(v76h: 纯指纹驱动, 引擎自动与内嵌合并)
	cmd := fmt.Sprintf(`%smkdir -p /opt/config/pocs && curl -fsSL --connect-timeout 20 %s -o /tmp/abcd_pocs.tar.gz && tar -xzf /tmp/abcd_pocs.tar.gz -C /opt/config/pocs && if [ -f /opt/config/pocs/._abcd_workflow_.yaml ]; then mv -f /opt/config/pocs/._abcd_workflow_.yaml /opt/config/workflow.yaml; fi; if [ -f /opt/config/pocs/._abcd_finger_.yaml ]; then mv -f /opt/config/pocs/._abcd_finger_.yaml /opt/config/finger.yaml; fi; rm -f /tmp/abcd_pocs.tar.gz && echo POC-DEPLOY-OK $(find /opt/config/pocs -name '*.yaml' | wc -l)`,
		clearCmd, dlURL)

	results := []gin.H{}
	for _, nid := range nodeIDs {
		execID := "e" + time.Now().Format("20060102150405") + randSuffix()
		publishCtrl(c, nid, cluster.CtrlMessage{Action: "exec", Cmd: cmd, ExecID: execID, Timeout: 300})
		out := "ERR timeout"
		deadline := time.Now().Add(120 * time.Second)
		for time.Now().Before(deadline) {
			if v, err := rdb.Get(c, cluster.ExecResultPrefix+execID).Result(); err == nil {
				if v == "__PENDING__" {
					time.Sleep(500 * time.Millisecond)
					continue
				}
				rdb.Del(c, cluster.ExecResultPrefix+execID)
				out = v
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		ok := strings.Contains(out, "POC-DEPLOY-OK")
		results = append(results, gin.H{"node": nid, "ok": ok, "output": out})
	}
	c.JSON(200, gin.H{"file": fname, "pocs": count, "mode": req.Mode,
		"nodes": len(nodeIDs), "results": results})
}

// master本地目录也同步一份(webui listPocs统计/手动webscan用)
func handleExportToLocal(c *gin.Context) {
	dir := "config/pocs"
	os.MkdirAll(dir, 0o755)
	rows, err := db.Query(`SELECT name, content FROM pocs WHERE enabled=1`)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var name, content string
		if rows.Scan(&name, &content) == nil {
			if wErr := os.WriteFile(dir+"/"+sanitizePocName(name), []byte(content), 0o644); wErr == nil {
				n++
			}
		}
	}
	c.JSON(200, gin.H{"written": n, "dir": dir})
}

// ---------- 指纹→POC 映射(v76b) ----------
//
// 引擎机制(dddd血统): 指纹识别(GlobalResultMap)命中workflow.yaml的键 → 该键pocs列表绑到目标URL
// → nuclei AutomaticScan按文件名后缀匹配模板加载执行。自定义映射=节点磁盘/opt/config/workflow.yaml
// (引擎ReadWorkFlowDB自动与内嵌合并, 同名键POC并集)。General-Poc-*前缀=通用POC不看指纹全目标跑。
//
// 映射三要素:
//   finger: 指纹名, 必须与指纹库识别出的产品名完全一致(如 HuaWei-SRG1220 / 致远OA)
//   types:  root=主站根URL / dir=URL逐级目录 / base=当前URL (逗号分隔多选)
//   pocs:   模板ID列表(如 CVE-2026-9586), 引擎自动加.yaml后缀匹配文件名

type PocMappingRow struct {
	ID        int64     `json:"id"`
	Finger    string    `json:"finger"`
	Types     string    `json:"types"`
	Pocs      string    `json:"pocs"`
	Remark    string    `json:"remark"`
	Enabled   int       `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	PocCount  int       `json:"poc_count"`
}

func splitList(s string) []string {
	out := []string{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func joinList(items []string) string {
	clean := []string{}
	seen := map[string]bool{}
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" || seen[it] {
			continue
		}
		seen[it] = true
		clean = append(clean, it)
	}
	return strings.Join(clean, ",")
}

func normMappingTypes(items []string) string {
	valid := map[string]bool{"root": true, "dir": true, "base": true}
	out := []string{}
	for _, t := range items {
		t = strings.ToLower(strings.TrimSpace(t))
		if valid[t] {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return "root"
	}
	return joinList(out)
}

// ---------- 映射存储拆表(v80): 权威关系入 poc_mapping_refs, pocs列退役为展示缓存 ----------
//
// 设计缺陷根治: 旧 poc_mappings.pocs 单行逗号串可超长(如WooCommerce一行几MB), 导致
//   ① 管理页行级体积巨大 ② mapped统计 WHERE template_id=ANY(大数组)慢 ③ 列表接口曾28.8MB。
// 新架构:
//   poc_mapping_refs(mapping_id, template_id) 一行一引用 + 双索引 —— 全部读/写权威关系都走它;
//   poc_mappings.pocs 降级为「展示缓存」: <=50个存全量逗号串(与旧格式一致), >50个存
//   前50个ID + "|N=总数"截断标记, 供管理页行内快速预览。不建外键, 删除级联由应用层维护。

// pocDisplayLimit pocs展示缓存列保留的模板ID个数上限(超过则截断+计数标记)
const pocDisplayLimit = 50

// displayPocs 生成pocs展示缓存串: <=50个存全量(前端零适配), >50个存 前50个+"|N=总数"
func displayPocs(ids []string, total int) string {
	if total <= pocDisplayLimit {
		return joinList(ids)
	}
	return joinList(ids) + "|N=" + itoa(total)
}

// splitDisplayPocs 解析pocs展示缓存串: 去掉"|N=总数"截断标记后按逗号拆(旧全量逗号串同样兼容)
func splitDisplayPocs(s string) []string {
	if i := strings.Index(s, "|N="); i >= 0 {
		s = s[:i]
	}
	return splitList(s)
}

// insertMappingRefs 分批(500条/批)写入refs, ON CONFLICT按(mapping_id,template_id)去重
func insertMappingRefs(tx *sql.Tx, mappingID int64, ids []string) error {
	uniq := splitList(joinList(ids)) // trim+去重
	const batch = 500
	for i := 0; i < len(uniq); i += batch {
		end := i + batch
		if end > len(uniq) {
			end = len(uniq)
		}
		// unnest展开数组一条语句插一批, 避免逐行EXEC的网络往返
		if _, err := tx.Exec(`INSERT INTO poc_mapping_refs (mapping_id, template_id)
			SELECT $1, x FROM unnest($2::text[]) AS t(x)
			ON CONFLICT (mapping_id, template_id) DO NOTHING`,
			mappingID, pq.Array(uniq[i:end])); err != nil {
			return err
		}
	}
	return nil
}

// refreshMappingDisplay 把pocs展示缓存列刷成截断串(前50个ID+|N=总数)。
// 数据只从refs取(count+前50), 不整表拉回内存; 必须与refs写入同事务调用保证一致性。
func refreshMappingDisplay(tx *sql.Tx, mappingID int64) {
	var cnt int
	if err := tx.QueryRow(`SELECT count(*) FROM poc_mapping_refs WHERE mapping_id=$1`, mappingID).Scan(&cnt); err != nil {
		return
	}
	q := `SELECT template_id FROM poc_mapping_refs WHERE mapping_id=$1 ORDER BY id`
	if cnt > pocDisplayLimit {
		q += fmt.Sprintf(` LIMIT %d`, pocDisplayLimit)
	}
	frows, err := tx.Query(q, mappingID)
	if err != nil {
		return
	}
	var ids []string
	for frows.Next() {
		var t string
		if frows.Scan(&t) == nil {
			ids = append(ids, t)
		}
	}
	frows.Close()
	tx.Exec(`UPDATE poc_mappings SET pocs=$2 WHERE id=$1`, mappingID, displayPocs(ids, cnt))
}

// ensureMappingRefsMigrated 惰性触发一次性迁移(幂等: DDL失败下次调用重试, 行级失败记日志继续)
var (
	mappingRefsMu   sync.Mutex
	mappingRefsDone bool
)

func ensureMappingRefsMigrated() {
	mappingRefsMu.Lock()
	defer mappingRefsMu.Unlock()
	if mappingRefsDone {
		return
	}
	if migratePocMappingRefs() {
		mappingRefsDone = true
	}
}

// migratePocMappingRefs 旧pocs超长逗号串 → poc_mapping_refs 拆表迁移(自动/幂等/可断点续跑)。
// 返回false=表DDL失败(下次调用重试); true=DDL就绪(个别行级失败仅记日志, 进程重启后按行续跑)。
//
// 部署安全: 升级前由部署者手动执行备份(代码不做自动备份):
//
//	CREATE TABLE poc_mappings_backup_v42 AS SELECT * FROM poc_mappings;
//
// 回滚(如需): DROP TABLE IF EXISTS poc_mapping_refs;
//	UPDATE poc_mappings m SET pocs=b.pocs FROM poc_mappings_backup_v42 b WHERE m.id=b.id;
//
// 迁移实现: 按行游标处理「pocs非空且尚无refs」的行, 单行一次只取一份(几MB行不撑内存),
// 每行一个事务(refs插入+pocs列截断改写同事务原子提交), 中途崩溃重启自动续跑未完成行。
func migratePocMappingRefs() bool {
	// DDL(IF NOT EXISTS幂等, 新装空库同样安全; 不外键约束避免删除顺序耦合)
	for _, s := range []string{
		`CREATE TABLE IF NOT EXISTS poc_mapping_refs (
			id BIGSERIAL PRIMARY KEY,
			mapping_id BIGINT NOT NULL,
			template_id TEXT NOT NULL,
			UNIQUE (mapping_id, template_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_pmr_tid ON poc_mapping_refs(template_id)`,
		`CREATE INDEX IF NOT EXISTS idx_pmr_mid ON poc_mapping_refs(mapping_id)`,
	} {
		if _, err := db.Exec(s); err != nil {
			stdLog("[poc-mapping-migrate] refs表DDL失败(下次调用重试): %v", err)
			return false
		}
	}
	// 待迁移行id(只取id, 控制内存; 大pocs串在逐行阶段才取)
	var ids []int64
	rows, err := db.Query(`SELECT id FROM poc_mappings WHERE pocs <> '' AND NOT EXISTS
		(SELECT 1 FROM poc_mapping_refs r WHERE r.mapping_id = poc_mappings.id)`)
	if err != nil {
		stdLog("[poc-mapping-migrate] 待迁移行查询失败(下次调用重试): %v", err)
		return false
	}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	migrated, refTotal := 0, 0
	for _, id := range ids {
		var pocs string
		if err := db.QueryRow(`SELECT pocs FROM poc_mappings WHERE id=$1`, id).Scan(&pocs); err != nil {
			continue
		}
		tids := splitDisplayPocs(pocs)
		if len(tids) == 0 {
			db.Exec(`UPDATE poc_mappings SET pocs='' WHERE id=$1`, id) // 纯逗号空壳顺手清掉
			continue
		}
		tx, err := db.Begin()
		if err != nil {
			stdLog("[poc-mapping-migrate] 开事务失败(下次调用重试): %v", err)
			return false
		}
		if err := insertMappingRefs(tx, id, tids); err != nil {
			tx.Rollback()
			stdLog("[poc-mapping-migrate] mapping#%d refs写入失败, 跳过该行: %v", id, err)
			continue
		}
		refreshMappingDisplay(tx, id) // 同事务内把pocs列改写为截断展示格式
		if err := tx.Commit(); err != nil {
			stdLog("[poc-mapping-migrate] mapping#%d 提交失败, 跳过该行: %v", id, err)
			continue
		}
		migrated++
	}
	if migrated > 0 {
		if err := db.QueryRow(`SELECT count(*) FROM poc_mapping_refs`).Scan(&refTotal); err == nil {
			stdLog("[poc-mapping-migrate] 映射迁移完成: %d行→累计%d条refs", migrated, refTotal)
		} else {
			stdLog("[poc-mapping-migrate] 映射迁移完成: %d行", migrated)
		}
	}
	return true
}

func handleListPocMappings(c *gin.Context) {
	where := "WHERE 1=1"
	args := []interface{}{}
	if v := c.Query("search"); v != "" {
		where += " AND (finger ILIKE $1 OR pocs ILIKE $1 OR remark ILIKE $1)"
		args = append(args, "%"+v+"%")
	}
	// v79.2 分页修复: page_size默认20(全量28.8MB响应打爆带宽, 压测F2实锤), 前端传page_size取用
	page, _ := atoiDefault(c.Query("page"), 1)
	if page < 1 {
		page = 1
	}
	size, _ := atoiDefault(c.Query("page_size"), 20)
	if size < 1 || size > 200 {
		size = 20
	}
	var total int
	db.QueryRow(`SELECT count(*) FROM poc_mappings `+where, args...).Scan(&total)
	ensureMappingRefsMigrated()
	q := `SELECT id,finger,types,pocs,COALESCE(remark,''),enabled,created_at,updated_at
		FROM poc_mappings `+where+fmt.Sprintf(` ORDER BY updated_at DESC LIMIT %d OFFSET %d`, size, (page-1)*size)
	rows, err := db.Query(q, args...)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	defer rows.Close()
	out := []PocMappingRow{}
	for rows.Next() {
		var m PocMappingRow
		if err := rows.Scan(&m.ID, &m.Finger, &m.Types, &m.Pocs, &m.Remark, &m.Enabled, &m.CreatedAt, &m.UpdatedAt); err == nil {
			out = append(out, m)
		}
	}
	rows.Close()
	if len(out) == 0 {
		c.JSON(200, gin.H{"page": page, "page_size": size, "total": total, "rows": out})
		return
	}
	// v80: PocCount权威值改从refs聚合拿本页全部mapping_id的计数(单条GROUP BY, 杜绝每行N+1)
	pageIDs := make([]string, 0, len(out))
	for _, m := range out {
		pageIDs = append(pageIDs, itoa(int(m.ID)))
	}
	cntBy := map[int64]int{}
	if crows, err := db.Query(`SELECT mapping_id, count(*) FROM poc_mapping_refs
		WHERE mapping_id = ANY($1::bigint[]) GROUP BY mapping_id`, pq.Array(pageIDs)); err == nil {
		for crows.Next() {
			var mid int64
			var cnt int
			if crows.Scan(&mid, &cnt) == nil {
				cntBy[mid] = cnt
			}
		}
		crows.Close()
	}
	for i := range out {
		if v, ok := cntBy[out[i].ID]; ok {
			out[i].PocCount = v
		} else {
			out[i].PocCount = len(splitDisplayPocs(out[i].Pocs)) // 迁移未跑/失败的兜底: 按展示串解析
		}
	}
	// full=1: 编辑对话框专用——从refs回填完整模板ID清单(截断展示串不可用于编辑回填, 否则保存会把大映射截成前50个)
	if c.Query("full") == "1" {
		if frows, err := db.Query(`SELECT mapping_id, template_id FROM poc_mapping_refs
			WHERE mapping_id = ANY($1::bigint[]) ORDER BY mapping_id, id`, pq.Array(pageIDs)); err == nil {
			byID := map[int64][]string{}
			for frows.Next() {
				var mid int64
				var tid string
				if frows.Scan(&mid, &tid) == nil {
					byID[mid] = append(byID[mid], tid)
				}
			}
			frows.Close()
			for i := range out {
				if v, ok := byID[out[i].ID]; ok {
					out[i].Pocs = joinList(v)
					out[i].PocCount = len(v)
				}
			}
		}
	}
	c.JSON(200, gin.H{"page": page, "page_size": size, "total": total, "rows": out})
}

// validateMappingPocs 校验模板ID是否在POC库中存在, 返回缺失列表(不阻塞, 供前端提示)
// v80: 改单次批量ANY查询(旧版逐个count是N+1, 大映射上万条会把PG打爆)。
// 注意: 校验对象始终是POC库(pocs表)而非refs——刚写入的pocs必然已在refs里, 用refs校验会永远返回空失去意义。
func validateMappingPocs(pocs []string) []string {
	uniq := splitList(joinList(pocs))
	if len(uniq) == 0 {
		return nil
	}
	yamlNames := make([]string, 0, len(uniq))
	for _, p := range uniq {
		yamlNames = append(yamlNames, p+".yaml")
	}
	rows, err := db.Query(`SELECT COALESCE(NULLIF(template_id,''), name) FROM pocs
		WHERE template_id = ANY($1) OR name = ANY($1) OR name = ANY($2)`,
		pq.Array(uniq), pq.Array(yamlNames))
	if err != nil {
		return nil // 查询失败不猜缺失
	}
	hit := map[string]bool{}
	for rows.Next() {
		var v string
		if rows.Scan(&v) == nil {
			hit[v] = true
			// 命中键可能是name(带目录/后缀), 归一化成裸模板ID再比对
			base := path.Base(v)
			hit[base] = true
			hit[strings.TrimSuffix(strings.TrimSuffix(base, ".yaml"), ".yml")] = true
		}
	}
	rows.Close()
	var missing []string
	for _, p := range uniq {
		if !hit[p] {
			missing = append(missing, p)
		}
	}
	return missing
}

func upsertMapping(finger string, types string, pocs string, remark string) error {
	if strings.TrimSpace(finger) == "" {
		return fmt.Errorf("指纹名不能为空")
	}
	ensureMappingRefsMigrated()
	ids := splitList(pocs)
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	// upsert映射行拿id(enabled冲突时不覆盖, 保留原启用状态, 与旧行为一致)
	var mappingID int64
	if err := tx.QueryRow(`INSERT INTO poc_mappings (finger,types,pocs,remark,enabled)
		VALUES ($1,$2,'',$3,1)
		ON CONFLICT (finger) DO UPDATE SET types=EXCLUDED.types, remark=EXCLUDED.remark, updated_at=now()
		RETURNING id`, finger, types, remark).Scan(&mappingID); err != nil {
		tx.Rollback()
		return err
	}
	// 权威关系全量重写: 清旧refs→插新refs→刷新pocs展示缓存列(同事务原子)
	if _, err := tx.Exec(`DELETE FROM poc_mapping_refs WHERE mapping_id=$1`, mappingID); err != nil {
		tx.Rollback()
		return err
	}
	if err := insertMappingRefs(tx, mappingID, ids); err != nil {
		tx.Rollback()
		return err
	}
	refreshMappingDisplay(tx, mappingID)
	return tx.Commit()
}

// mergeMappingPocs 向已有指纹追加POC(一键上传场景); 不存在则创建。
// v80: 追加走refs表ON CONFLICT去重(分批500), 不再拼接全量逗号串; pocs列只刷截断展示缓存。
func mergeMappingPocs(finger string, types string, addPocs []string) error {
	if strings.TrimSpace(finger) == "" || len(addPocs) == 0 {
		return nil
	}
	ensureMappingRefsMigrated()
	var mappingID int64
	var existTypes string
	err := db.QueryRow(`SELECT id, COALESCE(types,'root') FROM poc_mappings WHERE finger=$1`, finger).
		Scan(&mappingID, &existTypes)
	if err == sql.ErrNoRows {
		return upsertMapping(finger, types, joinList(addPocs), "")
	}
	if err != nil {
		return err
	}
	// types 取并集; pocs权威关系追加去重(旧版是全量串重拼, 几MB行整行读写已退役)
	mergedTypes := joinList(append(splitList(existTypes), splitList(types)...))
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	if err := insertMappingRefs(tx, mappingID, addPocs); err != nil {
		tx.Rollback()
		return err
	}
	tx.Exec(`UPDATE poc_mappings SET types=$2, updated_at=now() WHERE id=$1`, mappingID, mergedTypes)
	refreshMappingDisplay(tx, mappingID)
	return tx.Commit()
}

func handleAddPocMapping(c *gin.Context) {
	var req struct {
		Finger string   `json:"finger"`
		Types  []string `json:"types"`
		Pocs   []string `json:"pocs"`
		Remark string   `json:"remark"`
	}
	if err := c.BindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if len(req.Pocs) == 0 {
		c.JSON(400, gin.H{"error": "POC列表不能为空"})
		return
	}
	if err := upsertMapping(req.Finger, normMappingTypes(req.Types), joinList(req.Pocs), req.Remark); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"ok": true, "missing": validateMappingPocs(req.Pocs)})
}

func handleUpdatePocMapping(c *gin.Context) {
	handleAddPocMapping(c) // 同构upsert(finger唯一键)
}

func handleDeletePocMapping(c *gin.Context) {
	id := c.Param("id")
	// v80: 无外键, 应用层维护级联——映射行与refs同步删
	db.Exec(`DELETE FROM poc_mapping_refs WHERE mapping_id=$1`, id)
	db.Exec(`DELETE FROM poc_mappings WHERE id=$1`, id)
	c.JSON(200, gin.H{"ok": true})
}

// handleBatchPocs 一键上传POC+映射: {pocs:[{name,content}], finger?, types?}
// 入库全部POC后, 若给了finger则把全部模板ID挂到该指纹(已有映射则追加)
func handleBatchPocs(c *gin.Context) {
	var req struct {
		Pocs []struct {
			Name    string `json:"name"`
			Content string `json:"content"`
		} `json:"pocs"`
		Finger string   `json:"finger"`
		Types  []string `json:"types"`
	}
	if err := c.BindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if len(req.Pocs) == 0 {
		c.JSON(400, gin.H{"error": "POC列表为空"})
		return
	}
	added, updated, skipped, invalid := 0, 0, 0, 0
	var templateIDs []string
	for _, p := range req.Pocs {
		st, err := upsertPoc(p.Name, p.Content, "custom")
		if err != nil {
			invalid++
			continue
		}
		switch st {
		case "added":
			added++
		case "updated":
			updated++
		case "skipped":
			skipped++
		}
		if id := parsePocMeta(p.Content).TemplateID; id != "" {
			templateIDs = append(templateIDs, id)
		}
	}
	resp := gin.H{"added": added, "updated": updated, "skipped": skipped, "invalid": invalid}
	if strings.TrimSpace(req.Finger) != "" && len(templateIDs) > 0 {
		if err := mergeMappingPocs(strings.TrimSpace(req.Finger), normMappingTypes(req.Types), templateIDs); err != nil {
			resp["mapping_error"] = err.Error()
		} else {
			resp["mapped"] = gin.H{"finger": strings.TrimSpace(req.Finger), "pocs": len(templateIDs)}
		}
	}
	scheduleAutoDeploy()
	c.JSON(200, resp)
}

// handlePocFingers 指纹名补全: 内置指纹库键名 + 资产库历史识别指纹 + 已有映射键
func handlePocFingers(c *gin.Context) {
	q := strings.ToLower(c.Query("q"))
	set := map[string]bool{}
	add := func(k string) {
		k = strings.TrimSpace(k)
		if k == "" || strings.ContainsAny(k, "\x00") {
			return
		}
		if q == "" || strings.Contains(strings.ToLower(k), q) {
			set[k] = true
		}
	}
	var fingers map[string]interface{}
	if err := yaml.Unmarshal(embedFingerYaml, &fingers); err == nil {
		for k := range fingers {
			add(k)
		}
	}
	var ehole map[string]interface{}
	if err := yaml.Unmarshal(embedEholeFingerYaml, &ehole); err == nil {
		for k := range ehole {
			add(k)
		}
	}
	// 资产库真实识别过的指纹(finger字段逗号分隔多值)
	if rows, err := db.Query(`SELECT DISTINCT finger FROM assets WHERE finger <> '' LIMIT 3000`); err == nil {
		for rows.Next() {
			var f string
			if rows.Scan(&f) == nil {
				for _, p := range strings.Split(f, ",") {
					add(strings.TrimSpace(p))
				}
			}
		}
		rows.Close()
	}
	if rows, err := db.Query(`SELECT finger FROM poc_mappings`); err == nil {
		for rows.Next() {
			var f string
			if rows.Scan(&f) == nil {
				add(f)
			}
		}
		rows.Close()
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > 300 { // 补全列表上限, 防前端卡
		out = out[:300]
	}
	c.JSON(200, out)
}

// handleBuiltInMappings 内置workflow映射只读列表(参考/避免重复造)
func handleBuiltInMappings(c *gin.Context) {
	var wf map[string]interface{}
	if err := yaml.Unmarshal(embedWorkflowYaml, &wf); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	q := strings.ToLower(c.Query("q"))
	out := []gin.H{}
	keys := make([]string, 0, len(wf))
	for k := range wf {
		if !strings.Contains(k, "\x00") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if q != "" && !strings.Contains(strings.ToLower(k), q) {
			continue
		}
		types := "root"
		pocs := []string{}
		if m, ok := wf[k].(map[string]interface{}); ok {
			if t, ok := m["type"].([]interface{}); ok && len(t) > 0 {
				types = joinList(toStringSlice(t))
			}
			if p, ok := m["pocs"].([]interface{}); ok {
				pocs = toStringSlice(p)
			}
		}
		out = append(out, gin.H{"finger": k, "types": types, "pocs": pocs, "poc_count": len(pocs)})
		if len(out) >= 500 {
			break
		}
	}
	c.JSON(200, gin.H{"total": len(wf), "rows": out})
}

func toStringSlice(items []interface{}) []string {
	out := []string{}
	for _, v := range items {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// buildWorkflowYaml 生成节点磁盘workflow.yaml全量内容(enabled映射)
// v80: 反查JOIN refs表拿全量模板ID(pocs列已退役为截断展示缓存, 不再可用)
func buildWorkflowYaml() ([]byte, error) {
	ensureMappingRefsMigrated()
	rows, err := db.Query(`SELECT m.finger, COALESCE(m.types,'root'), r.template_id
		FROM poc_mappings m JOIN poc_mapping_refs r ON r.mapping_id = m.id
		WHERE m.enabled=1 ORDER BY m.finger, r.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type mp struct {
		Finger string   `yaml:"-"`
		Types  []string `yaml:"type"`
		Pocs   []string `yaml:"pocs"`
	}
	ordered := map[string]mp{}
	keys := []string{}
	for rows.Next() {
		var finger, types, tid string
		if rows.Scan(&finger, &types, &tid) == nil {
			m, ok := ordered[finger]
			if !ok {
				m = mp{Finger: finger, Types: splitList(types)}
				if len(m.Types) == 0 {
					m.Types = []string{"root"}
				}
				ordered[finger] = m
				keys = append(keys, finger)
			}
			m.Pocs = append(m.Pocs, tid) // r.id升序=插入顺序, 与旧split顺序等价
			ordered[finger] = m
		}
	}
	if len(keys) == 0 {
		return nil, nil // 无自定义映射: 不覆盖节点文件
	}
	sort.Strings(keys)
	final := map[string]mp{}
	for _, k := range keys {
		final[k] = ordered[k]
	}
	return yaml.Marshal(final)
}



// ---------- 自动指纹映射(v76d: 无映射的POC引擎不会跑, 导入必须自动挂指纹) ----------

var (
	builtinMappedOnce sync.Once
	builtinMappedSet  map[string]bool // 内置workflow.yaml已挂的模板ID集合
)

// loadBuiltinMapped 惰性解析内置workflow.yaml的全部pocs引用(引擎侧天然会跑的模板)
func loadBuiltinMapped() {
	builtinMappedOnce.Do(func() {
		builtinMappedSet = map[string]bool{}
		var wf map[string]interface{}
		if err := yaml.Unmarshal(embedWorkflowYaml, &wf); err != nil {
			return
		}
		for _, v := range wf {
			m, ok := v.(map[string]interface{})
			if !ok {
				continue
			}
			if pl, ok := m["pocs"].([]interface{}); ok {
				for _, p := range pl {
					if s, ok := p.(string); ok {
						builtinMappedSet[s] = true
					}
				}
			}
		}
	})
}

// mappedTemplateSet 当前全部已映射模板ID(自定义映射(enabled) + 内置映射)
// v80: 改查refs表DISTINCT(索引直查, 不再解析pocs超长逗号串); JOIN保留enabled=1语义
func mappedTemplateSet() map[string]bool {
	loadBuiltinMapped()
	set := make(map[string]bool, len(builtinMappedSet))
	for k := range builtinMappedSet {
		set[k] = true
	}
	ensureMappingRefsMigrated()
	rows, err := db.Query(`SELECT DISTINCT r.template_id FROM poc_mapping_refs r
		JOIN poc_mappings m ON m.id = r.mapping_id WHERE m.enabled=1`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var tid string
			if rows.Scan(&tid) == nil {
				set[tid] = true
			}
		}
	}
	return set
}

var fingerNormOnce sync.Once
var fingerNormIndex map[string][]string // 归一化指纹名 -> 原始指纹名(可能多条)

func normKey(s string) string {
	s = strings.ToLower(s)
	for _, ch := range []string{"-", "_", " ", ".", "/"} {
		s = strings.ReplaceAll(s, ch, "")
	}
	return s
}

// loadFingerIndex 指纹名归一化索引(内置finger.yaml + EHole扩容1.8万产品, v76h)
func loadFingerIndex() {
	fingerNormOnce.Do(func() {
		fingerNormIndex = map[string][]string{}
		addSrc := func(data []byte) {
			var fingers map[string]interface{}
			if err := yaml.Unmarshal(data, &fingers); err != nil {
				return
			}
			for k := range fingers {
				if strings.ContainsAny(k, "\x00") || k == "" {
					continue
				}
				nk := normKey(k)
				fingerNormIndex[nk] = append(fingerNormIndex[nk], k)
			}
		}
		addSrc(embedFingerYaml)
		addSrc(embedEholeFingerYaml)
	})
}

// 模板ID分词停用词: 漏洞类型词不参与指纹匹配(防 cve-2026-x 分出cve乱挂)
var tidStopWords = map[string]bool{
	"cve": true, "cnvd": true, "rce": true, "lfi": true, "xss": true, "ssrf": true,
	"sql": true, "sqli": true, "unauth": true, "unauthed": true, "upload": true,
	"bypass": true, "detect": true, "info": true, "leak": true, "login": true,
	"file": true, "exec": true, "warning": true, "poc": true, "exp": true,
	"vuln": true, "arbitrary": true, "remote": true, "code": true, "injection": true,
	"disclosure": true, "traversal": true, "takeover": true, "default": true,
	"weak": true, "auth": true, "exposure": true, "backup": true, "download": true,
}

// candidateWords 从模板提取映射候选词: 模板ID分词(产品名通常在开头) + tags + classification(cpe vendor/product)
func candidateWords(tid, tags, content string) []string {
	words := splitList(tags)
	// 模板ID分词: nacos-auth-bypass -> "nacos", "nacos-auth"; 遇停用词即停(其后再无产品名)
	seg := strings.FieldsFunc(strings.ToLower(tid), func(r rune) bool { return r == '-' || r == '_' })
	acc := ""
	for i := 0; i < len(seg) && i < 3; i++ {
		if tidStopWords[seg[i]] {
			break
		}
		if i > 0 {
			acc += "-"
		}
		acc += seg[i]
		words = append(words, acc)
	}
	// classification: cpe23uri cpe:2.3:a:vendor:product:... -> vendor/product
	var cls struct {
		Classification struct {
			CPE23URI []string `yaml:"cpe23uri"`
		} `yaml:"classification"`
	}
	if err := yaml.Unmarshal([]byte(content), &cls); err == nil {
		for _, cpe := range cls.Classification.CPE23URI {
			parts := strings.Split(cpe, ":")
			if len(parts) >= 5 {
				if v := parts[3]; v != "" && v != "a" && v != "o" && v != "h" {
					words = append(words, v, v+"-"+parts[4])
				}
				if p := parts[4]; p != "" {
					words = append(words, p)
				}
			}
		}
	}
	out := []string{}
	seen := map[string]bool{}
	for _, w := range words {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" || seen[w] || len(w) < 3 {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

// matchFingers 候选词→指纹名: 全等优先, 次之首尾包含(防大范围误挂截断到5)
func matchFingers(words []string) []string {
	loadFingerIndex()
	type fn struct{ norm, raw string }
	all := make([]fn, 0, len(fingerNormIndex))
	for nk, raws := range fingerNormIndex {
		for _, raw := range raws {
			all = append(all, fn{nk, raw})
		}
	}
	var exact, fuzzy []string
	for _, w := range words {
		wn := normKey(w)
		for _, f := range all {
			if f.norm == wn {
				exact = append(exact, f.raw)
			} else if len(wn) >= 4 && (strings.HasPrefix(f.norm, wn) || strings.HasSuffix(f.norm, wn)) {
				fuzzy = append(fuzzy, f.raw)
			}
		}
	}
	res := splitList(joinList(append(exact, fuzzy...)))
	if len(res) > 5 { // 单模板最多挂5指纹, 防泛词误挂大范围
		res = res[:5]
	}
	return res
}

// autoMapPocs 全量自动映射: 未映射模板→匹配指纹→merge映射。workflow组合模板跳过(引用子模板, 自身无需挂)。返回统计。
func autoMapPocs() (scanned, mapped, touched int) {
	mappedSet := mappedTemplateSet()
	rows, err := db.Query(`SELECT template_id, tags, content FROM pocs
		WHERE template_id <> '' AND (poc_type IS NULL OR poc_type NOT LIKE '%workflow%')`)
	if err != nil {
		return 0, 0, 0
	}
	defer rows.Close()
	type p struct {
		tid, tags, body string
	}
	var todo []p
	for rows.Next() {
		var x p
		if rows.Scan(&x.tid, &x.tags, &x.body) == nil {
			if x.tid != "" && !mappedSet[x.tid] {
				todo = append(todo, x)
			}
		}
	}
	rows.Close()
	scanned = len(todo)
	byFinger := map[string][]string{} // 指纹聚合批量写, 减少UPSERT
	for _, x := range todo {
		fingers := matchFingers(candidateWords(x.tid, x.tags, x.body))
		if len(fingers) == 0 {
			continue
		}
		mapped++
		for _, f := range fingers {
			byFinger[f] = append(byFinger[f], x.tid)
		}
	}
	for f, pocs := range byFinger {
		if err := mergeMappingPocs(f, "root", pocs); err == nil {
			touched++
		}
	}
	// 兜底(v76h): 默认纯指纹驱动; 显式开启才挂General-Poc-AutoHigh(所有Web目标跑, 高危零漏报但慢)
	if getSetting("poc_auto_general") == "1" {
		mset2 := mappedTemplateSet()
		var genPocs []string
		rows2, _ := db.Query(`SELECT template_id, severity FROM pocs
			WHERE template_id <> '' AND severity IN ('critical','high')
			AND (poc_type IS NULL OR poc_type NOT LIKE '%workflow%')`)
		if rows2 != nil {
			for rows2.Next() {
				var tid string
				var sev string
				if rows2.Scan(&tid, &sev) == nil && !mset2[tid] {
					genPocs = append(genPocs, tid)
				}
			}
			rows2.Close()
		}
		if len(genPocs) > 0 {
			_ = mergeMappingPocs("General-Poc-AutoHigh", "root", genPocs)
		}
	} else {
		// 纯指纹路线(v76h): 挂不上的→从模板自身特征生成补充指纹(poc-产品名)+同名映射成对
		autoGenFingers()
	}
	return scanned, mapped, touched
}

// ---------- POC反向生成指纹(v76h: 纯指纹驱动, 引擎磁盘finger.yaml自动合并) ----------
//
// 原理: detect/tech类模板的matcher就是产品首页特征(body/header/title词),
// 转译成finger规则; 指纹名统一 poc-{产品名} 与映射键同名成对 → 识别命中即精准跑。
// 质量门槛: 仅tags含detect/tech/panel或根路径探测型模板参与(漏洞特征词不做指纹)。

type supFinger struct {
	Name  string   // poc-{产品名}
	Rules []string // finger规则行
}

// genFingerFromPoc 单模板→补充指纹。ok=false表示该模板不适合生成。
func genFingerFromPoc(tid, tags, content string) (supFinger, bool) {
	// 门槛: detect/tech/panel类 或 模板ID带detection
	tl := strings.ToLower(tags + "," + tid)
	isDetect := strings.Contains(tl, "detect") || strings.Contains(tl, "tech") ||
		strings.Contains(tl, "panel") || strings.Contains(tl, "login-page")
	if !isDetect {
		return supFinger{}, false
	}
	// 产品名: 模板ID首段(非停用词) 或 tags首词
	product := ""
	seg := strings.FieldsFunc(strings.ToLower(tid), func(r rune) bool { return r == '-' || r == '_' })
	for _, s := range seg {
		if !tidStopWords[s] && len(s) >= 3 {
			product = s
			break
		}
	}
	if product == "" {
		for _, t := range splitList(tags) {
			tl := strings.ToLower(t)
			if !tidStopWords[tl] && len(tl) >= 3 && tl != "detect" && tl != "tech" && tl != "panel" {
				product = tl
				break
			}
		}
	}
	if product == "" {
		return supFinger{}, false
	}
	// matcher→规则: word+part(body/header/title)
	var tpl struct {
		HTTP []struct {
			Matchers []struct {
				Type  string   `yaml:"type"`
				Part  string   `yaml:"part"`
				Words []string `yaml:"words"`
			} `yaml:"matchers"`
		} `yaml:"http"`
	}
	if err := yaml.Unmarshal([]byte(content), &tpl); err != nil || len(tpl.HTTP) == 0 {
		return supFinger{}, false
	}
	seen := map[string]bool{}
	rules := []string{}
	for _, h := range tpl.HTTP {
		for _, m := range h.Matchers {
			if m.Type != "word" || len(m.Words) == 0 {
				continue
			}
			part := strings.ToLower(m.Part)
			if part == "" {
				part = "body"
			}
			var attr string
			switch part {
			case "body", "":
				attr = "body"
			case "header", "response_header":
				attr = "header"
			case "title":
				attr = "title"
			default:
				continue
			}
			for _, w := range m.Words {
				w = strings.TrimSpace(w)
				if len(w) < 4 || len(w) > 60 || strings.ContainsAny(w, "\"'{}<>\\") {
					continue // 太短/太长/含特殊字符的词不适合做指纹
				}
				r := attr + "=\"" + w + "\""
				if !seen[r] {
					seen[r] = true
					rules = append(rules, r)
				}
				break // 每个matcher取一个最强词
			}
			if len(rules) >= 3 {
				break
			}
		}
	}
	if len(rules) == 0 {
		return supFinger{}, false
	}
	return supFinger{Name: "poc-" + product, Rules: rules}, true
}

// autoGenFingers 全量: 未映射POC→生成补充指纹+同名映射(幂等: 同名键映射merge)
func autoGenFingers() (generated, mapped int) {
	mappedSet := mappedTemplateSet()
	rows, err := db.Query(`SELECT template_id, tags, content FROM pocs
		WHERE template_id <> '' AND (poc_type IS NULL OR poc_type NOT LIKE '%workflow%')`)
	if err != nil {
		return 0, 0
	}
	defer rows.Close()
	byFinger := map[string][]string{}
	for rows.Next() {
		var tid, tags, body string
		if rows.Scan(&tid, &tags, &body) != nil || mappedSet[tid] {
			continue
		}
		sf, ok := genFingerFromPoc(tid, tags, body)
		if !ok {
			continue
		}
		byFinger[sf.Name] = append(byFinger[sf.Name], tid)
	}
	rows.Close()
	generated = len(byFinger)
	for f, pocs := range byFinger {
		if err := mergeMappingPocs(f, "root", pocs); err == nil {
			mapped++
		}
	}
	return generated, mapped
}

// buildFingerYaml 生成节点磁盘补充finger.yaml(v76h): EHole扩容2.9万规则 + poc-*生成指纹
// 引擎parseFingerDB机制: 磁盘config/finger.yaml与内嵌自动合并 → 节点指纹库5300→2.4万
func buildFingerYaml() ([]byte, error) {
	out := map[string][]string{}
	// 1) EHole全量(转译产物直出, 节点指纹库扩容主力)
	var ehole map[string][]string
	if err := yaml.Unmarshal(embedEholeFingerYaml, &ehole); err == nil {
		for k, v := range ehole {
			if !strings.ContainsAny(k, "\x00") {
				out[k] = v
			}
		}
	}
	// 2) poc-*生成指纹(与映射同名成对)
	// v80: poc-%反查JOIN refs表(旧版(','||pocs||',') LIKE对几MB逗号串逐行匹配已退役)
	ensureMappingRefsMigrated()
	rows, err := db.Query(`SELECT p.template_id, p.tags, p.content FROM pocs p
		JOIN poc_mapping_refs r ON r.template_id = p.template_id
		JOIN poc_mappings m ON m.id = r.mapping_id
		WHERE m.finger LIKE 'poc-%' AND p.template_id <> ''`)
	if err == nil {
		collected := map[string][]string{}
		for rows.Next() {
			var tid, tags, body string
			if rows.Scan(&tid, &tags, &body) != nil {
				continue
			}
			if sf, ok := genFingerFromPoc(tid, tags, body); ok {
				collected[sf.Name] = append(collected[sf.Name], sf.Rules...)
			}
		}
		rows.Close()
		for k, v := range collected {
			if len(v) > 3 {
				v = v[:3]
			}
			out[k] = splitList(joinList(v))
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return yaml.Marshal(out)
}

// autoMapSingle 单模板即时挂指纹(手动上传路径): 返回挂上的指纹列表
func autoMapSingle(tid, tags, content string) []string {
	if tid == "" {
		return nil
	}
	mappedSet := mappedTemplateSet()
	if mappedSet[tid] {
		return nil // 已挂
	}
	fingers := matchFingers(candidateWords(tid, tags, content))
	for _, f := range fingers {
		_ = mergeMappingPocs(f, "root", []string{tid})
	}
	return fingers
}

// ---------- 自动分发(v76f: 导入即对上, 导入即可扫) ----------

var (
	autoDeployTimer *time.Timer
	autoDeployMu    sync.Mutex
)

// scheduleAutoDeploy 防抖自动分发: 60s窗口内多次入库只触发一次全量分发
// (settings poc_auto_deploy=0可关; deploy幂等: 全量enabled POC+映射重推节点)
func scheduleAutoDeploy() {
	if getSetting("poc_auto_deploy") == "0" {
		return
	}
	autoDeployMu.Lock()
	defer autoDeployMu.Unlock()
	if autoDeployTimer != nil {
		autoDeployTimer.Stop() // 重置窗口, 合并爆发
	}
	autoDeployTimer = time.AfterFunc(60*time.Second, func() {
		fname, count, err := exportPocsTar()
		if err != nil {
			return
		}
		base := strings.TrimSpace(getSetting("master_url"))
		if base == "" {
			base = "http://127.0.0.1:6379"
		}
		base = strings.TrimSuffix(base, "/")
		dlURL := base + "/dl/" + fname + "?k=" + installKey
		nodeRows, err := db.Query(`SELECT id FROM nodes WHERE online=true`)
		if err != nil {
			return
		}
		var nodeIDs []string
		for nodeRows.Next() {
			var id string
			if nodeRows.Scan(&id) == nil {
				nodeIDs = append(nodeIDs, id)
			}
		}
		nodeRows.Close()
		cmd := fmt.Sprintf(`mkdir -p /opt/config/pocs && curl -fsSL --connect-timeout 20 %s -o /tmp/abcd_pocs.tar.gz && tar -xzf /tmp/abcd_pocs.tar.gz -C /opt/config/pocs && if [ -f /opt/config/pocs/._abcd_workflow_.yaml ]; then mv -f /opt/config/pocs/._abcd_workflow_.yaml /opt/config/workflow.yaml; fi; if [ -f /opt/config/pocs/._abcd_finger_.yaml ]; then mv -f /opt/config/pocs/._abcd_finger_.yaml /opt/config/finger.yaml; fi; rm -f /tmp/abcd_pocs.tar.gz && echo POC-DEPLOY-OK $(find /opt/config/pocs -name '*.yaml' | wc -l)`, dlURL)
		ctx := context.Background()
		for _, nid := range nodeIDs {
			execID := "e" + time.Now().Format("20060102150405") + randSuffix()
			cm := cluster.CtrlMessage{Action: "exec", Cmd: cmd, ExecID: execID, Timeout: 300}
			cm.Sig = cluster.SignCtrl(ctrlSecret, &cm)
			msg, _ := marshalJSON(cm)
			rdb.Publish(ctx, cluster.CtrlChannelPre+nid, string(msg))
			// fire-and-forget: 不等回执(节点自会执行; 失败下次手动分发兜底)
		}
		stdLog(fmt.Sprintf("[poc-auto-deploy] %d POCs -> %d nodes (file=%s)", count, len(nodeIDs), fname))
	})
}

// handleAutoMapPocs 手动触发全量自动映射
func handleAutoMapPocs(c *gin.Context) {
	scanned, mapped, touched := autoMapPocs()
	total := 0
	db.QueryRow(`SELECT count(*) FROM poc_mappings`).Scan(&total)
	c.JSON(200, gin.H{"scanned": scanned, "mapped_pocs": mapped, "mappings_touched": touched, "mappings_total": total})
}

// handlePocMappedStatus 已映射模板ID集合(前端标注映射状态)
func handlePocMappedStatus(c *gin.Context) {
	set := mappedTemplateSet()
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	c.JSON(200, out)
}

// StartPocSyncJanitor 低频定时: auto_sync=1且到期的源自动pull(照StartNotifyJanitor姿势)
func StartPocSyncJanitor(ctx context.Context) {
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				rows, err := db.Query(`SELECT id,name,repo_url,COALESCE(sub_path,''),COALESCE(branch,''),enabled,auto_sync,
					COALESCE(sync_hours,24),last_sync FROM poc_sources WHERE enabled=1 AND auto_sync=1`)
				if err != nil {
					continue
				}
				type due struct{ src PocSourceRow; last *time.Time }
				var todos []due
				for rows.Next() {
					var d due
					if rows.Scan(&d.src.ID, &d.src.Name, &d.src.RepoURL, &d.src.SubPath, &d.src.Branch,
						&d.src.Enabled, &d.src.AutoSync, &d.src.SyncHours, &d.last) == nil {
						if d.last == nil || time.Since(*d.last) > time.Duration(d.src.SyncHours)*time.Hour {
							todos = append(todos, d)
						}
					}
				}
				rows.Close()
				for _, d := range todos {
					if _, _, _, e := pullGithubSource(d.src); e != nil {
						db.Exec(`UPDATE poc_sources SET last_error=$1, last_sync=now() WHERE id=$2`, e.Error(), d.src.ID)
					}
				}
			}
		}
	}()
}

// ---------- 小工具 ----------

func atoiDefault(s string, def int) (int, error) {
	if s == "" {
		return def, nil
	}
	var v int
	if _, err := fmt.Sscanf(s, "%d", &v); err != nil {
		return def, err
	}
	return v, nil
}
