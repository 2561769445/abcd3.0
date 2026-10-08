package master

// v78: 资产单位归属一键回填 — 对company为空的资产取唯一域名(含URI提取host),
// 调Hunter ICP备案库反查单位, 按域名/URI传播UPDATE到该域全部资产。
// 设计: 手动触发(按钮)控积分消耗; 每次最多查N个域名; 幂等可重复(已补不重查)。

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

const companyBackfillBatch = 150 // 单次点击最多反查域名数(积分控制, ~150积分/次)

type hunterCompanyResp struct {
	Code int `json:"code"`
	Data struct {
		Total int `json:"total"`
		Arr   []struct {
			Company string `json:"company"`
		} `json:"arr"`
	} `json:"data"`
}

// hunterQueryCompany 单域名查Hunter ICP备案单位(返回最高频company, 空串=无收录)
func hunterQueryCompany(apiKey, domain string) (string, error) {
	q := fmt.Sprintf(`domain="%s"`, domain)
	// Hunter要求GBK编码再urlsafe-base64; 纯域名是ASCII, 直接兼容
	b64 := base64.URLEncoding.EncodeToString([]byte(q))
	u := "https://hunter.qianxin.com/openApi/search?api-key=" + url.QueryEscape(apiKey) +
		"&search=" + url.QueryEscape(b64) + "&page=1&page_size=10&is_web=3"
	client := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var hr hunterCompanyResp
	if err := json.NewDecoder(resp.Body).Decode(&hr); err != nil {
		return "", err
	}
	if hr.Code != 200 {
		return "", fmt.Errorf("hunter code=%d", hr.Code)
	}
	freq := map[string]int{}
	for _, a := range hr.Data.Arr {
		if c := strings.TrimSpace(a.Company); c != "" {
			freq[c]++
		}
	}
	best, bestN := "", 0
	for c, n := range freq {
		if n > bestN {
			best, bestN = c, n
		}
	}
	return best, nil
}

// handleCompanyBackfill POST /api/assets/company-backfill
// body可选 {"limit": 100} — 单次反查上限(默认150)
func handleCompanyBackfill(c *gin.Context) {
	apiKey := getSetting("hunter_key")
	if apiKey == "" {
		c.JSON(400, gin.H{"error": "未配置hunter_key, 请先在设置页填写"})
		return
	}
	limit := companyBackfillBatch
	var req struct {
		Limit int `json:"limit"`
	}
	if err := c.ShouldBindJSON(&req); err == nil && req.Limit > 0 && req.Limit <= 500 {
		limit = req.Limit
	}

	// 1. 收集待回填唯一域名: domain列直取 + URI资产Go侧提host
	set := map[string]bool{}
	rows, err := db.Query(`SELECT DISTINCT domain FROM assets
		WHERE COALESCE(company,'')='' AND domain<>''`)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	for rows.Next() {
		var d string
		if rows.Scan(&d) == nil {
			set[strings.ToLower(strings.TrimSpace(d))] = true
		}
	}
	rows.Close()
	rows, err = db.Query(`SELECT DISTINCT uri FROM assets
		WHERE COALESCE(company,'')='' AND (domain IS NULL OR domain='') AND uri LIKE 'http%'`)
	if err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	for rows.Next() {
		var u string
		if rows.Scan(&u) == nil {
			if p, err := url.Parse(u); err == nil && p.Hostname() != "" {
				h := strings.ToLower(p.Hostname())
				// 只对带域名的host回填(纯IP不烧ICP查询)
				if !isPureIP(h) && strings.Contains(h, ".") {
					set[h] = true
				}
			}
		}
	}
	rows.Close()
	if len(set) == 0 {
		c.JSON(200, gin.H{"queried": 0, "filled": 0, "remain": 0, "note": "没有待回填的域名资产"})
		return
	}

	domains := make([]string, 0, len(set))
	for d := range set {
		domains = append(domains, d)
	}
	if len(domains) > limit {
		domains = domains[:limit]
	}

	// 2. 逐域名反查+传播 (限速2s/次)
	queried, filled, errs := 0, 0, 0
	var samples []gin.H
	for _, d := range domains {
		company, err := hunterQueryCompany(apiKey, d)
		queried++
		if err != nil {
			errs++
			continue
		}
		if company != "" {
			// 传播: domain等于 或 uri中带 //domain 或 domain:端口
			res, err := db.Exec(`UPDATE assets SET company=$1
				WHERE COALESCE(company,'')='' AND (
					domain=$2 OR uri ILIKE '%'||$2||'%' OR uri ILIKE '%//'||$2||':%'
				)`, company, d)
			if err == nil {
				if n, _ := res.RowsAffected(); n > 0 {
					filled += int(n)
					if len(samples) < 5 {
						samples = append(samples, gin.H{"domain": d, "company": company, "rows": n})
					}
				}
			}
		}
		time.Sleep(2 * time.Second) // Hunter限速
	}
	remain := len(set) - queried
	c.JSON(200, gin.H{
		"queried": queried, "filled": filled, "errors": errs, "remain": remain,
		"samples": samples,
		"note":    fmt.Sprintf("反查%d个域名, 补录%d条资产单位; 剩余%d个域名可再次点击继续", queried, filled, remain),
	})
}

func isPureIP(h string) bool {
	for _, ch := range h {
		if (ch < '0' || ch > '9') && ch != '.' && ch != ':' && ch != '[' && ch != ']' {
			return false
		}
	}
	return strings.Contains(h, ".")
}
