package master

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"abcd/cluster"
	"abcd/ddout"

	"github.com/lib/pq"
	"github.com/projectdiscovery/gologger"
	"github.com/redis/go-redis/v9"
)

// resultBuf 内存攒批缓冲, 定时/定量批量写PG
type assetInsert struct {
	taskID, nodeID, assetType, ip, port, protocol, uri, domain, title, statusCode, finger, extra string
	company string // v77: 测绘引擎ICP单位归属(信封am字段)
}

type vulnInsert struct {
	taskID, nodeID, source, vulnID, severity, target, detail, extra string
}

type credInsert struct {
	taskID, nodeID, service, target, detail string
}

// isCredential 判断GoPoc结果是否为弱口令/未授权类凭据
func isCredential(g ddout.GoPocsResultType) bool {
	kw := g.PocName + g.Description
	return strings.Contains(kw, "弱口令") || strings.Contains(kw, "未授权") || strings.Contains(kw, "Login") || strings.Contains(kw, "爆破成功")
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

var (
	assetChan = make(chan assetInsert, 20000)
	vulnChan  = make(chan vulnInsert, 20000)
	credChan  = make(chan credInsert, 20000)
)

func consumeQueue(ctx context.Context, rdb *redis.Client) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		res, err := rdb.BRPop(ctx, 3*time.Second, cluster.QueueResults, cluster.QueueResultsRetry).Result()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if len(res) < 2 {
			continue
		}
		handleResult(rdb, res[1])
	}
}

func handleResult(rdb *redis.Client, payload string) {
	var env cluster.ResultEnvelope
	if err := json.Unmarshal([]byte(payload), &env); err != nil {
		gologger.Warning().Msgf("结果信封解析失败: %v", err)
		return
	}
	// 驼峰键别名兜底: 注入测试常用TaskID/NodeID(大写驼峰), 与tag(task_id)差一个下划线,
	// Go json的大小写不敏感匹配跨不过下划线 → 静默解析成空task_id写成孤儿行
	if env.TaskID == "" || env.NodeID == "" {
		var alias struct {
			TaskID string `json:"TaskID"`
			NodeID string `json:"NodeID"`
		}
		_ = json.Unmarshal([]byte(payload), &alias)
		if env.TaskID == "" {
			env.TaskID = alias.TaskID
		}
		if env.NodeID == "" {
			env.NodeID = alias.NodeID
		}
	}
	if env.TaskID == "" {
		gologger.Warning().Msgf("结果信封缺task_id(键名不符), 丢弃: %.200s", payload)
		return
	}
	var msg ddout.OutputMessage
	if err := json.Unmarshal(env.Msg, &msg); err != nil {
		gologger.Warning().Msgf("结果消息解析失败: %v", err)
		return
	}

	switch msg.Type {
	case "GoPoc":
		// waf-filter: 入库前误报过滤(GoPoc证据含拦截页指纹且极短 → 不入库只记日志)
		if st, body := extractGoPocResp(msg.GoPoc); wafBlockFilter("gopoc", msg.GoPoc.PocName, msg.GoPoc.Target, st, body) {
			break
		}
		vulnChan <- vulnInsert{
			taskID: env.TaskID, nodeID: env.NodeID, source: "gopoc",
			vulnID: msg.GoPoc.PocName, severity: normSeverity(msg.GoPoc.Security),
			target: msg.GoPoc.Target, detail: msg.GoPoc.ShowMsg,
			extra: string(env.Msg),
		}
		// 弱口令/未授权凭据独立台账
		if isCredential(msg.GoPoc) {
			credChan <- credInsert{
				taskID: env.TaskID, nodeID: env.NodeID,
				service: msg.GoPoc.PocName, target: msg.GoPoc.Target,
				detail: firstNonEmpty(msg.GoPoc.InfoLeft, msg.GoPoc.ShowMsg),
			}
		}
	case "Nuclei":
		// msg.Nuclei 字段带完整 ResultEvent JSON, 从中精提severity/templateID/target
		vulnID, sev, target := parseNucleiJSON(msg.Nuclei, msg.Show, msg.URI)
		// waf-filter: 入库前误报过滤(403/429拦截页被Nuclei模板误命中 → 不入库只记日志)
		st, body := extractNucleiResp(msg.Nuclei)
		if body == "" {
			body = msg.Show // 无响应体时以Show兜底(极短, 基本只对指纹规则有效)
		}
		if wafBlockFilter("nuclei", vulnID, target, st, body) {
			break
		}
		vulnChan <- vulnInsert{
			taskID: env.TaskID, nodeID: env.NodeID, source: "nuclei",
			vulnID: vulnID, severity: sev,
			target: target, detail: msg.Show,
			extra: string(env.Msg),
		}
	case "banned":
		// v4.2.2 banned-retry: 封禁感知换IP重试调度(节点出口IP被目标封禁后,
		// 该目标追加exclude标记重入pull队列换IP重扫, 消灭漏报)。
		// 不入资产/漏洞库: URI=被封目标根URL, am=被封节点ID, phase=pull阶段,
		// layer=net(防火墙封堵, TCP连不上)/http(WAF封禁, 连得上但拦)。
		handleBannedRetry(rdb, env.TaskID, msg.URI, msg.AdditionalMsg, msg.Phase, msg.Layer)
	default:
		assetChan <- assetInsert{
			taskID: env.TaskID, nodeID: env.NodeID, assetType: msg.Type,
			ip: msg.IP, port: msg.Port, protocol: msg.Protocol,
			uri: msg.URI, domain: msg.Domain,
			title: msg.Web.Title, statusCode: msg.Web.Status,
			finger: strings.Join(msg.Finger, ","),
			extra: string(env.Msg),
			company: msg.AdditionalMsg, // v77: Hunter/Fofa/Quake的ICP单位(am字段)
		}
	}
}

// normSeverity 统一等级为critical/high/medium/low/info(兼容中文)
func normSeverity(s string) string {
	t := strings.ToLower(strings.TrimSpace(s))
	switch t {
	case "严重", "危急", "critical":
		return "critical"
	case "高危", "高", "high":
		return "high"
	case "中危", "中", "medium", "moderate":
		return "medium"
	case "低危", "低", "low":
		return "low"
	case "提示", "信息", "info", "informational", "unknown", "":
		return "info"
	}
	return t
}

// parseNucleiJSON 从ResultEvent JSON提取 templateID/severity/target
func parseNucleiJSON(raw, show, fallbackTarget string) (name, sev, target string) {
	name, sev, target = "", "", fallbackTarget
	if raw != "" {
		var ev struct {
			TemplateID string `json:"TemplateID"`
			Matched     string `json:"Matched"`
			Info        struct {
				Name string `json:"Name"`
				SeverityHolder struct {
					Severity string `json:"severity"`
				} `json:"SeverityHolder"`
			} `json:"Info"`
			// 小写键序列化(v71实测线上节点即此格式): template-id/matched-at带连字符,
			// Go json大小写不敏感匹配不到; info.severity是扁平字符串无SeverityHolder嵌套层
			TemplateID2 string `json:"template-id"`
			MatchedAt   string `json:"matched-at"`
			URL         string `json:"url"`
			Host        string `json:"host"`
			InfoLower   struct {
				Name     string `json:"name"`
				Severity string `json:"severity"`
			} `json:"info"`
		}
		if err := json.Unmarshal([]byte(raw), &ev); err == nil {
			if ev.TemplateID != "" {
				name = ev.TemplateID
			} else if ev.TemplateID2 != "" {
				name = ev.TemplateID2
			}
			if ev.Info.SeverityHolder.Severity != "" {
				sev = normSeverity(ev.Info.SeverityHolder.Severity)
			} else if ev.InfoLower.Severity != "" {
				sev = normSeverity(ev.InfoLower.Severity)
			}
			if ev.Matched != "" {
				target = ev.Matched
			} else if ev.MatchedAt != "" {
				target = ev.MatchedAt
			} else if ev.URL != "" {
				target = ev.URL
			} else if ev.Host != "" {
				target = ev.Host
			}
		}
	}
	// 兜底: Show格式 "[template-id] [severity] matched"
	if name == "" || sev == "" {
		if f := strings.Fields(strings.TrimPrefix(show, "[Nuclei] ")); len(f) >= 3 && strings.HasPrefix(show, "[") {
			if name == "" {
				name = strings.Trim(f[0], "[]")
			}
			if sev == "" {
				sev = normSeverity(strings.Trim(f[1], "[]"))
			}
		}
	}
	if sev == "" {
		sev = "info"
	}
	return
}

// ---------------- WAF拦截页误报过滤(用户要求漏洞零误报) ----------------
// 背景: WAF拦截页被当漏洞证据(403/429响应里的拦截页被Nuclei模板误命中)。
// 过滤动作: 不入库, 只记[waf-filter]日志+包级atomic计数(累计值随日志输出)。

// wafFilteredTotal 被过滤误报累计数(包级atomic, 接入[waf-filter]日志)
var wafFilteredTotal atomic.Uint64

// wafPageFingerprints WAF拦截页指纹(统一小写, 对响应体做大小写不敏感匹配)
var wafPageFingerprints = []string{
	// 中文盾拦截提示页
	"请完成安全验证", "访问被拒绝", "拦截提示", "安全检查", "防火墙", "您的请求被拦截", "疑似攻击",
	// WAF/CDN产品标识
	"yunsuo", "safedog", "aliyun-waf", "aliyun_sec", "chuangting", "btwaf", "x-waf",
	"cloudflare", "imperva", "incapsula", "akamai", "tencent-waf", "wzws", "wzws-cgi",
	// 通用拦截词
	"request blocked", "access denied", "forbidden by waf",
}

// vulnEvidenceWords 真洞证据白名单(小写): 命中任一即免过滤 —
// 拦截页里偶带这些词的概率低, 真洞证据权重更高, 一票放行防误杀
var vulnEvidenceWords = []string{
	"password", "root:", "sql syntax", "token", "conf",
	"at org.", "java.", // 后端堆栈
}

// vulnFeatureWords 漏洞特征词(小写): 403短响应豁免判定 — 含任一视为可能真洞, 不过滤
var vulnFeatureWords = []string{
	"admin", "password", "sql", "token", "root:", "passwd", "config", "conf",
	"login", "success", "flag", "jdbc", "session", "key", "secret",
}

// containsAny low中是否包含列表任一项(调用方已传小写体, 列表统一小写)
func containsAny(low string, list []string) bool {
	for _, w := range list {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

// parseRawResp 解析原始HTTP响应串: 状态行取状态码, 首个空行之后为响应体
func parseRawResp(s string) (status int, body string) {
	first := s
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		first = s[:i]
	}
	// 状态行形如 "HTTP/1.1 403 Forbidden", 第二段为状态码
	if f := strings.Fields(first); len(f) >= 2 {
		if v, err := strconv.Atoi(f[1]); err == nil && v >= 100 && v < 600 {
			status = v
		}
	}
	body = s
	for _, sep := range []string{"\r\n\r\n", "\n\n"} {
		if i := strings.Index(s, sep); i >= 0 {
			body = s[i+len(sep):]
			break
		}
	}
	return status, body
}

// extractNucleiResp 从Nuclei ResultEvent JSON提取HTTP状态码与响应体。
// 兼容两种格式: 老版(v71线上)response为原始响应串(HTTP/1.1 403 ...\r\n\r\n<body>);
// 新版response为对象{status,status_code,body}(防升级后静默失效, 拿不到时状态码返回0)。
func extractNucleiResp(raw string) (status int, body string) {
	if raw == "" {
		return 0, ""
	}
	var probe struct {
		Response   json.RawMessage `json:"response"`
		StatusCode int             `json:"status_code"`
		Status     int             `json:"status"`
	}
	if err := json.Unmarshal([]byte(raw), &probe); err != nil {
		return 0, ""
	}
	status = probe.StatusCode
	if status == 0 {
		status = probe.Status
	}
	if len(probe.Response) == 0 {
		return status, ""
	}
	// 字符串形式: 原始响应串
	var respStr string
	if err := json.Unmarshal(probe.Response, &respStr); err == nil && respStr != "" {
		return parseRawResp(respStr)
	}
	// 对象形式: {status, body}
	var respObj struct {
		Status     int    `json:"status"`
		StatusCode int    `json:"status_code"`
		Body       string `json:"body"`
	}
	if err := json.Unmarshal(probe.Response, &respObj); err == nil {
		if status == 0 {
			if respObj.Status != 0 {
				status = respObj.Status
			} else {
				status = respObj.StatusCode
			}
		}
		return status, respObj.Body
	}
	return status, ""
}

// extractGoPocResp 拼接GoPoc证据文本(info_left/info_right/show_msg/description)作响应体;
// GoPoc信封无HTTP状态码, 返回0 — 过滤只走"短证据+指纹"兜底规则(③)
func extractGoPocResp(g ddout.GoPocsResultType) (int, string) {
	return 0, strings.Join([]string{g.InfoLeft, g.InfoRight, g.ShowMsg, g.Description}, "\n")
}

// wafBlockFilter WAF拦截页误报过滤(用户要求漏洞零误报):
// 命中拦截页指纹的403/429类"漏洞"不入库, 只记日志。返回true=应过滤不入库。
// 判定顺序: ①白名单豁免(明确漏洞证据词, 防误杀真洞) → ②403/429+拦截页指纹
// → ③无状态码时短证据(<200)+指纹(GoPoc兜底) → ④403+超短响应(<200)+无漏洞特征词(纯拦截页)。
func wafBlockFilter(source, templateID, target string, status int, body string) bool {
	low := strings.ToLower(body)
	// ① 白名单豁免: 响应体含明确漏洞证据词 → 真洞, 不过滤照常入库
	if containsAny(low, vulnEvidenceWords) {
		return false
	}
	// ② 响应体命中拦截页指纹(取首个命中项作日志展示)
	fp := ""
	for _, f := range wafPageFingerprints {
		if strings.Contains(low, f) {
			fp = f
			break
		}
	}
	// ③ 状态码403/429 且响应体含拦截页指纹 → WAF拦截页被模板误命中, 过滤
	if fp != "" && (status == 403 || status == 429) {
		return wafFilterHit(templateID, target, fp)
	}
	// ④ 无状态码(GoPoc类)且证据极短: 纯拦截页证据文本, 指纹命中即过滤;
	//    长证据(真洞页面常带CDN脚注如cloudflare)不误杀
	if fp != "" && status == 0 && len(body) > 0 && len(body) < 200 {
		return wafFilterHit(templateID, target, fp)
	}
	// ⑤ 403 + 响应体<200 + 无漏洞特征词: 纯拦截页都极短, 过滤
	if status == 403 && len(body) < 200 && !containsAny(low, vulnFeatureWords) {
		return wafFilterHit(templateID, target, "403短响应无漏洞特征")
	}
	return false
}

// wafFilterHit 过滤落地: 计数+日志(只记日志不入库)
func wafFilterHit(templateID, target, hit string) bool {
	n := wafFilteredTotal.Add(1)
	gologger.Warning().Msgf("[waf-filter] 过滤误报: 模板%s @目标%s (命中指纹: %s) [累计%d]", templateID, target, hit, n)
	return true
}

// ---------------- v4.2.2 banned-retry: 封禁感知换IP重试调度 ----------------
// 背景: 扫描节点出口IP被目标WAF封禁后, 该目标的所有后续响应都是拦截页 → 漏报。
// 节点检测(见engine/banned.go)连续封禁信号达阈值后上报type=banned消息 → 这里重试调度:
// 把被封目标串追加exclude标记(原工作项格式后追加"|x={被封节点ID}")重入pull队列,
// 未被封节点领用重扫, 被封节点领到自动跳过(见node/runner.go领用过滤)。

// bannedRetryMax 每目标换IP重试上限: bancount:{taskID}:{目标} 计数超过即不再重试
// (防无限循环 — 全部节点出口IP都被封就该停, 剩余漏报接受)
const bannedRetryMax = 2

// handleBannedRetry banned消息处理(经queue:results信封复用现有上报通道):
// a. 任务必须仍在跑(queued/scanning), 终态/已删不复活队列; phase缺省时从任务options兜底解析
//    段子任务上报ID=母任务ID-sN(v4.2.2 net段任务也注入封禁hook) → 先归一到母任务ID再核查,
//    回灌母任务段队列(段拉取循环只认母任务键, 灌子任务键会成僵尸队列)
// b. 每目标重试封顶bannedRetryMax次(Redis INCR计数, 24h过期随任务生命周期自然清零;
//    网络层net/应用层http共用同一上限 — 两套检测计数独立, 重试调度合一)
// c. 队列查重: 该目标的exclude重试项已在队(上次换IP还没被领走)不重复入队
// d. 重试项=单目标串+"|x="+被封节点ID → 其他节点领到剥标记重扫(目标级重试, 只重扫被封目标
//    不整批重跑; 原批次若已在本节点在途, 其结果照常入库, 资产唯一键ON CONFLICT挡重复)
func handleBannedRetry(rdb *redis.Client, taskID, target, nodeID, phase, layer string) {
	target = strings.TrimSpace(target)
	if target == "" || nodeID == "" || taskID == "" {
		return
	}
	ctx, cc := context.WithTimeout(context.Background(), 10*time.Second)
	defer cc()
	taskID = resolveBannedTaskID(taskID)
	// a. 任务活性核查: 只重试还在跑的任务, 防终态/删除后LPUSH复活僵尸队列
	var status, options string
	if db.QueryRow(`SELECT status, options FROM tasks WHERE id=$1`, taskID).Scan(&status, &options) != nil ||
		(status != "queued" && status != "scanning") {
		gologger.Info().Msgf("[banned-retry] 任务已终态/不存在, 跳过重试: %s 目标=%s", taskID, target)
		return
	}
	if phase == "" {
		// phase兜底: 节点未携带(旧版节点)时从任务options解析ScanPhase
		var opts cluster.ScanOptions
		if json.Unmarshal([]byte(options), &opts) == nil {
			phase = opts.ScanPhase
		}
	}
	qkey := cluster.QueuePullKey(taskID, phase)
	// b. 每目标重试上限: INCR原子计数>2不再重试(键24h过期, 任务重跑计数自然清零)
	ckey := cluster.BanCountPrefix + taskID + ":" + target
	n, err := rdb.Incr(ctx, ckey).Result()
	if err == nil {
		rdb.Expire(ctx, ckey, 24*time.Hour)
	}
	if n > bannedRetryMax {
		gologger.Info().Msgf("[banned-retry] 目标%s重试已达上限%d次, 放弃(疑似全部节点出口IP被封)", target, bannedRetryMax)
		return
	}
	// c. 队列查重: 已有含该目标的exclude重试项在队(含该目标的旧批同判, 避免重复堆积)
	items, _ := rdb.LRange(ctx, qkey, 0, -1).Result()
	for _, it := range items {
		if strings.Contains(it, target) && strings.Contains(it, cluster.BannedExcludeMark) {
			return
		}
	}
	// d. 重试项入队(LPUSH队头: 尽快被未封节点领走)
	if err := rdb.LPush(ctx, qkey, cluster.WrapBannedExclude(target, nodeID)).Err(); err != nil {
		gologger.Warning().Msgf("[banned-retry] 重试工作项入队失败 %s: %v", qkey, err)
		return
	}
	if layer == "" {
		layer = "http" // 旧版节点不带layer字段, 兜底按应用层展示
	}
	gologger.Info().Msgf("[banned-retry][%s] 目标%s从节点%s换IP重试(第%d次)", layer, target, nodeID, n)
}

// segChildIDRe 段子任务ID后缀(v80切段命名: 母任务ID+"-sN")
var segChildIDRe = regexp.MustCompile(`-s[0-9]+$`)

// resolveBannedTaskID 段子任务封禁上报归一: 段子任务(taskID=母ID-sN)的封禁hook挂在子任务上,
// 上报ID带-sN后缀 — 段队列/计数键/bancount都认母任务ID, 回灌母任务键(段拉取循环只认它)。
// 母任务行存在才归一(防御: 母任务被删时保留原ID走后面的活性核查自然拒绝);
// 普通任务ID不以-sN结尾的零影响。
func resolveBannedTaskID(taskID string) string {
	loc := segChildIDRe.FindStringIndex(taskID)
	if loc == nil {
		return taskID
	}
	parent := taskID[:loc[0]]
	if parent == "" {
		return taskID
	}
	var status string
	if db.QueryRow(`SELECT status FROM tasks WHERE id=$1`, parent).Scan(&status) == nil {
		return parent
	}
	return taskID
}

// batchWriter 攒批写入: 每N条或每interval落地一次。
// 批量失败时降级逐条重试: 一条毒丸行(非法UTF-8等)只损失它自己,
// 整批丢弃会让后续每批都撞同一个错, 数据持续静默流失。
func batchWriter[T any](ctx context.Context, ch chan T, kind string, max int, interval time.Duration,
	insert func([]T) error, desc func(T) string) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	buf := make([]T, 0, max)
	flush := func() {
		if len(buf) == 0 {
			return
		}
		if err := insert(buf); err != nil {
			gologger.Warning().Msgf("%s批量写入失败(%d条), 降级逐条重试: %v", kind, len(buf), err)
			okN := 0
			for _, r := range buf {
				if e2 := insert([]T{r}); e2 == nil {
					okN++
				} else {
					gologger.Error().Msgf("%s单行丢弃[%s]: %v", kind, desc(r), e2)
				}
			}
			gologger.Warning().Msgf("%s降级重试完成: %d/%d行恢复入库", kind, okN, len(buf))
		}
		buf = buf[:0]
	}
	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case v := <-ch:
			buf = append(buf, v)
			if len(buf) >= max {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func startConsumer(ctx context.Context, rdb *redis.Client) {
	go consumeQueue(ctx, rdb)
	go batchWriter(ctx, assetChan, "资产", 500, 2*time.Second, insertAssets,
		func(r assetInsert) string { return "task=" + r.taskID + " ip=" + r.ip + " uri=" + r.uri })
	go batchWriter(ctx, vulnChan, "漏洞", 500, 2*time.Second, insertVulns,
		func(r vulnInsert) string { return "task=" + r.taskID + " vuln=" + r.vulnID + " target=" + r.target })
	go batchWriter(ctx, credChan, "凭据", 500, 2*time.Second, insertCreds,
		func(r credInsert) string { return "task=" + r.taskID + " service=" + r.service + " target=" + r.target })
}

// liveTaskSet 批内task_id → 任务是否仍存在。
// 任务删除后消费链路里还可能有尾部结果在飞, 过滤掉避免悬空task_id孤儿行;
// 查询失败时保守放行(宁可偶发孤儿也不丢正常数据)。
func liveTaskSet(ids map[string]bool) map[string]bool {
	arr := make([]string, 0, len(ids))
	for id := range ids {
		arr = append(arr, id)
	}
	live := make(map[string]bool, len(arr))
	rows, err := db.Query(`SELECT id FROM tasks WHERE id = ANY($1)`, pq.Array(arr))
	if err != nil {
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			live[id] = true
		}
	}
	return live
}

func insertAssets(rows []assetInsert) error {
	rows = dropOrphans(rows, func(r assetInsert) string { return r.taskID })
	if len(rows) == 0 {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO assets
		(task_id,node_id,asset_type,ip,port,protocol,uri,domain,title,status_code,finger,extra,company,last_seen)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,now())
		ON CONFLICT (task_id,asset_type,ip,port,uri,finger)
		DO UPDATE SET last_seen=now(), title=EXCLUDED.title, company=COALESCE(NULLIF(EXCLUDED.company,''),assets.company)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.Exec(r.taskID, r.nodeID, r.assetType, r.ip, r.port, r.protocol,
			r.uri, r.domain, r.title, r.statusCode, r.finger, r.extra, r.company); err != nil {
			return err
		}
	}
	refreshTaskCounters(tx, rows, func(r assetInsert) string { return r.taskID }, "assets", "found_assets")
	return tx.Commit()
}

func insertVulns(rows []vulnInsert) error {
	rows = dropOrphans(rows, func(r vulnInsert) string { return r.taskID })
	if len(rows) == 0 {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO vulns
		(task_id,node_id,source,vuln_id,severity,target,detail,extra,last_seen)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())
		ON CONFLICT (task_id,source,vuln_id,target,detail)
		DO UPDATE SET last_seen=now()`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.Exec(r.taskID, r.nodeID, r.source, r.vulnID, r.severity,
			r.target, r.detail, r.extra); err != nil {
			return err
		}
	}
	refreshTaskCounters(tx, rows, func(r vulnInsert) string { return r.taskID }, "vulns", "found_vulns")
	if err := tx.Commit(); err != nil {
		return err
	}
	notifyVulns(rows) // webhook推送高危(异步防抖)
	return nil
}

func insertCreds(rows []credInsert) error {
	rows = dropOrphans(rows, func(r credInsert) string { return r.taskID })
	if len(rows) == 0 {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO credentials (task_id,node_id,service,target,detail,last_seen)
		VALUES ($1,$2,$3,$4,$5,now())
		ON CONFLICT (task_id,service,target,detail)
		DO UPDATE SET last_seen=now()`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.Exec(r.taskID, r.nodeID, r.service, r.target, r.detail); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// dropOrphans 过滤任务已删除的行(删除后仍在飞的尾部结果)
func dropOrphans[T any](rows []T, taskID func(T) string) []T {
	ids := make(map[string]bool, len(rows))
	for _, r := range rows {
		ids[taskID(r)] = true
	}
	live := liveTaskSet(ids)
	if live == nil {
		return rows
	}
	out := rows[:0]
	for _, r := range rows {
		if live[taskID(r)] {
			out = append(out, r)
		}
	}
	return out
}

// refreshTaskCounters 回写任务资产/漏洞计数: 只刷本批涉及的task_id,
// 全表UPDATE是O(任务数×行数)每2秒一遍, 大库直接拖垮写入。
// table/column来自调用点硬编码常量, 不接外部输入。
// ⚠️外层UPDATE必须带WHERE id=$1: 漏了会把所有任务行的计数改成本批任务的值
// (2026-09-13线上事故: 全部任务found_assets同显389/662/8737, 组聚合成8737×8=69896)。
func refreshTaskCounters[T any](tx *sql.Tx, rows []T, taskID func(T) string, table, column string) {
	ids := make(map[string]bool, len(rows))
	for _, r := range rows {
		ids[taskID(r)] = true
	}
	for id := range ids {
		_, _ = tx.Exec(fmt.Sprintf(`UPDATE tasks SET %s=(SELECT count(*) FROM %s WHERE task_id=$1) WHERE id=$1`, column, table), id)
	}
}

