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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"abcd/cluster"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
)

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
func upsertPoc(name, content, source string) (string, error) {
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
	page, _ := atoiDefault(c.Query("page"), 1)
	ps, _ := atoiDefault(c.Query("page_size"), 50)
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

func handlePocStats(c *gin.Context) {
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
	db.QueryRow(`SELECT count(*) FROM pocs`).Scan(&total)
	db.QueryRow(`SELECT count(*) FROM pocs WHERE enabled=1`).Scan(&enabled)
	out["total"] = total
	out["enabled"] = enabled
	c.JSON(200, out)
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
	c.JSON(200, gin.H{"status": status, "name": sanitizePocName(req.Name)})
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
		switch st {
		case "added":
			added++
		case "updated":
			updated++
		case "skipped":
			skipped++
		}
	}
	c.JSON(200, gin.H{"added": added, "updated": updated, "skipped": skipped, "invalid": invalid})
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
	cmd := fmt.Sprintf(`%smkdir -p /opt/config/pocs && curl -fsSL --connect-timeout 20 %s -o /tmp/abcd_pocs.tar.gz && tar -xzf /tmp/abcd_pocs.tar.gz -C /opt/config/pocs && rm -f /tmp/abcd_pocs.tar.gz && echo POC-DEPLOY-OK $(ls /opt/config/pocs | wc -l)`,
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

// ---------- 自动同步 ----------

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
