package cluster

import (
	"encoding/json"
	"strings"
)

// 分布式主控-分节点共享协议类型与Redis键名常量

const (
	QueueTasks        = "queue:tasks"   // 公共任务队列(自动分配)
	QueueNodePrefix   = "queue:node:"   // 指定节点队列前缀
	QueueResults      = "queue:results" // 结果上报队列
	QueueResultsRetry = "queue:results:retry"
	HashNodes         = "nodes"          // 节点心跳hash: field=nodeID -> Heartbeat JSON
	ProgressPrefix    = "task:progress:" // 进度hash前缀: key=task:progress:{id}
	CtrlChannelPre    = "ctrl:"          // 控制指令pubsub前缀 ctrl:{nodeID}
	TaskStatePrefix   = "task:state:"    // 任务实时状态 string key
	ExecResultPrefix  = "exec:result:"   // 节点命令执行回执
	FileTmpPrefix     = "nodefile:"      // 文件传输中转(base64)

	// pull模式: 工作队列+进度计数
	QueuePullPrefix = "queue:pull:"     // 工作队列前缀: key=queue:pull:{taskID}[:phase], 元素=单个目标串
	PullTotalPrefix = "task:pull:total:" // 工作总量: key=task:pull:total:{taskID}
	PullDonePrefix  = "task:pull:done:"  // 已完成数: key=task:pull:done:{taskID}(INCR)
	PullLivePrefix  = "task:pull:live:"  // 批内实时进度: 子进程每查完一个关键词INCR, 整批完成时父进程对冲扣回

	// pull模式可靠领取: 节点BRPopLPush原子弹入本节点在途队列, 跑完LRem。
	// 节点掉线时master把在途项搬回公共队列(100%不丢)
	QueuePullProcPrefix = "queue:pullproc:" // key=queue:pullproc:{nodeID}:{taskID}[:{phase}], 元素=原始工作项串

	// 端口分段工作窃取(v80): 段计数键挂在母任务ID下, master按 done==total 判收尾
	SegPrefix = "task:seg:" // key=task:seg:{taskID}:total 总段数(master切段时SET) / :done 已完成段数(节点每完成一段INCR)
)

// SegTotalKey / SegDoneKey 段计数键: 母任务切段总数 / 节点已完成段数(成败都算, 工作项已消费不重试)
func SegTotalKey(taskID string) string { return SegPrefix + taskID + ":total" }
func SegDoneKey(taskID string) string  { return SegPrefix + taskID + ":done" }

// SegTargetsKey 段任务全目标键(母任务ID → 换行分隔目标串, TTL 24h):
// 目标放Redis键而不随段工作项携带 — 旧版节点把段工作项当普通pull批拆目标时,
// 单元素垃圾目标会快速失败无害跳过; 若目标随项携带, 旧节点会拆出真目标按母任务全端口扫(重)
func SegTargetsKey(taskID string) string { return SegPrefix + taskID + ":targets" }

// ---------- v4.2.2 banned-retry: 封禁感知换IP重试(节点出口IP被目标WAF封禁后, 该目标换其他节点IP重扫) ----------

// BannedExcludeMark 工作项尾部排除标记: 重试工作项 = 目标串 + "|x=" + 被封节点ID。
// 节点领用时exclude==自己 → RPUSH回队尾让别的节点领; exclude≠自己或无标记 → 剥标记照常执行。
const BannedExcludeMark = "|x="

// BanCountPrefix 每目标换IP重试计数键前缀: key=bancount:{taskID}:{目标}, INCR计数超上限不再重试
const BanCountPrefix = "bancount:"

// ParseBannedExclude 解析工作项尾部exclude标记。
// 返回(剥标记后的工作项, 是否带标记, 被排除的节点ID)。
// 只认尾部"|x=<干净节点名>": 尾部含换行/逗号/竖线视为误命中(SEGMENT段串/批内正文),
// 按无标记处理 — 无标记旧工作项零影响。
func ParseBannedExclude(work string) (string, bool, string) {
	i := strings.LastIndex(work, BannedExcludeMark)
	if i < 0 {
		return work, false, ""
	}
	tail := work[i+len(BannedExcludeMark):]
	if tail == "" || strings.ContainsAny(tail, "\n,|") {
		return work, false, ""
	}
	return work[:i], true, tail
}

// WrapBannedExclude 给目标串追加exclude标记(master生成重试工作项用)
func WrapBannedExclude(target, nodeID string) string {
	return target + BannedExcludeMark + nodeID
}

// QueuePullProcKey 节点pull在途队列键: 元素=原始工作项串(与公共队列完全同格式),
// 键名自带nodeID/taskID/phase路由信息(master回收/清理按解析, 节点LRem按值精确匹配)。
// 约束: nodeID与taskID不得含冒号(节点名默认node-IP, 任务ID=t+时间戳+随机串, 均满足)
func QueuePullProcKey(nodeID, taskID, phase string) string {
	k := QueuePullProcPrefix + nodeID + ":" + taskID
	if phase != "" {
		k += ":" + phase
	}
	return k
}

// QueuePullKey pull任务工作队列键: 每阶段独立键(queue:pull:{id}:map/:ports/:deep)。
// 阶段产物回流到下一阶段键 — 老阶段的拉取循环只认自己的键, 回流批不会被本阶段节点
// 按老模式抢跑(共用单键时代: map节点会立即领走自己回流的资产批再跑一遍测绘)。
// phase为空=单阶段老格式(无后缀), 兼容存量。
func QueuePullKey(taskID, phase string) string {
	if phase == "" {
		return QueuePullPrefix + taskID
	}
	return QueuePullPrefix + taskID + ":" + phase
}

// PullPhases 阶段顺序(map→ports→deep), 单阶段任务只走deep或全程一键
var PullPhases = []string{"map", "ports", "deep"}

// IsSyntaxQuery 是否为测绘引擎语法查询串(icp.name="公司"/domain="x"等k=v形式,
// 或quake的domain:"x"冒号+引号形式)。语法串只有Hunter完整支持(单位收集icp.name=
// fofa/quake直接报语法错); 普通目标(域名/IP/URL)三家引擎都能查。
// URL(含://)与IP:port(无引号)不算语法。master灌批分桶与节点引擎分流共用此口径。
func IsSyntaxQuery(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, "://") {
		return false
	}
	return strings.Contains(s, "=") || strings.Contains(s, `:"`)
}

// ScanOptions 任务携带的扫描参数(完整映射structs.GlobalConfig, 与命令行功能对齐)
type ScanOptions struct {
	// 端口扫描
	PortScanType       string `json:"port_scan_type,omitempty"` // tcp/syn
	TCPPortScanThreads int    `json:"tcp_port_scan_threads,omitempty"`
	SYNPortScanThreads int    `json:"syn_scan_threads,omitempty"`
	NoPortString       string `json:"no_port,omitempty"` // 禁扫端口
	MasscanPath        string `json:"masscan_path,omitempty"`
	PortsThreshold     int    `json:"ports_max_count,omitempty"`
	TCPPortScanTimeout int    `json:"port_scan_timeout,omitempty"`
	AdaptiveTCP        bool   `json:"adaptive_tcp,omitempty"`
	// 主机发现
	SkipHostDiscovery bool `json:"skip_host_discovery,omitempty"`
	NoICMPPing        bool `json:"no_icmp_ping,omitempty"`
	TCPPing           bool `json:"tcp_ping,omitempty"`
	// 协议识别
	GetBannerThreads int `json:"nmap_threads,omitempty"`
	GetBannerTimeout int `json:"nmap_timeout,omitempty"`
	// 子域名
	Subdomain                  bool `json:"subdomain,omitempty"`
	NoSubdomainBruteForce      bool `json:"no_subdomain_brute,omitempty"`
	NoSubFinder                bool `json:"no_subfinder,omitempty"`
	SubdomainBruteForceThreads int  `json:"subdomain_brute_threads,omitempty"`
	AllowLocalAreaDomain       bool `json:"local_domain,omitempty"`
	AllowCDNAssets             bool `json:"allow_cdn,omitempty"`
	NoHostBind                 bool `json:"no_host_bind,omitempty"`
	// Web探针
	WebThreads  int  `json:"web_threads,omitempty"`
	WebTimeout  int  `json:"web_timeout,omitempty"`
	NoDirSearch bool `json:"no_dir_search,omitempty"`
	// 代理
	HTTPProxy string `json:"http_proxy,omitempty"`
	// 空间搜索引擎(配合config/api-config.yaml里的key)
	Hunter         bool `json:"hunter,omitempty"`
	Fofa           bool `json:"fofa,omitempty"`
	Quake          bool `json:"quake,omitempty"`
	HunterPageSize int  `json:"hunter_page_size,omitempty"`
	HunterMaxPage  int  `json:"hunter_max_page,omitempty"`
	FofaMaxCount   int  `json:"fofa_max_count,omitempty"`
	QuakeSize      int  `json:"quake_max_count,omitempty"`
	LowPerception  bool `json:"low_perception_mode,omitempty"`
	OnlyIPPort     bool `json:"only_ip_port,omitempty"`
	// 漏洞探测
	NoPoc             bool   `json:"no_poc,omitempty"`
	NoGolangPoc       bool   `json:"no_golang_poc,omitempty"`
	DisableGeneralPoc bool   `json:"disable_general_poc,omitempty"`
	PocNameForSearch  string `json:"poc_name,omitempty"`
	GoPocThreads      int    `json:"golang_poc_threads,omitempty"`
	ExcludeTags       string `json:"exclude_tags,omitempty"`
	Severities        string `json:"severity,omitempty"`
	NoServiceBrute    bool   `json:"no_brute,omitempty"`
	// 反连
	NoInteractsh    bool   `json:"no_interactsh,omitempty"`
	InteractshURL   string `json:"interactsh_server,omitempty"`
	InteractshToken string `json:"interactsh_token,omitempty"`
	// 爆破凭证
	Password     string `json:"username_password,omitempty"` // 'admin : password'
	PasswordFile string `json:"username_password_file,omitempty"`
	// abcd扩展
	Xray      bool `json:"xray,omitempty"`
	Xscan     bool `json:"xscan,omitempty"`
	Oss       bool `json:"oss,omitempty"`
	Findre    bool `json:"findre,omitempty"`
	JSAPIScan bool `json:"js,omitempty"`
	// abcd扩展: pull模式(目标逐条进Redis工作队列, 节点拉取式认领, 肥瘦自动均衡)
	Mode string `json:"mode,omitempty"` // 空=整任务模式(旧行为); "pull"=拉模式
	// abcd扩展: 端口分段工作窃取(v80) — Mode=pull+Seg=true=端口分段母任务:
	// master切段(段数=在线节点数×2)后段工作项(SEGMENT|子任务ID|端口切片)进
	// queue:pull:{id}公共队列(全目标在task:seg:{id}:targets键, 节点领段时GET),
	// 节点领段fork静态子进程跑, 快节点做完自动领下一段。
	// 段子任务行(PG options)也带Seg=true但Mode为空(静态全流程执行; recoverStalled跳过/
	// 完成通知只走母任务统一推一次)
	Seg bool `json:"seg,omitempty"`
	// abcd扩展: 两阶段扫描 — 阶段1"ports"(只跑测绘+存活+端口+协议, 产出ip:port),
	// 阶段2"web"(领ip:port批, 跑Web探针+目录+指纹+PoC); 空串=单阶段老行为
	ScanPhase string `json:"scan_phase,omitempty"`
}

// Task 主控下发给节点的扫描任务
type Task struct {
	ID           string      `json:"id"`
	Name         string      `json:"name,omitempty"`
	Targets      []string    `json:"targets"`
	Ports        string      `json:"ports,omitempty"`
	Options      ScanOptions `json:"options"`
	AssignedNode string      `json:"assigned_node,omitempty"` // 空=任意节点可领
	CreatedAt    int64       `json:"created_at"`
}

// ResultEnvelope 节点上报的结果信封(ddout.OutputMessage原样内嵌)
type ResultEnvelope struct {
	TaskID string          `json:"task_id"`
	NodeID string          `json:"node_id"`
	Msg    json.RawMessage `json:"msg"`
}

// Heartbeat 节点心跳
type Heartbeat struct {
	NodeID      string  `json:"node_id"`
	Name        string  `json:"name"`
	IP          string  `json:"ip"`
	OS          string  `json:"os"`
	Version     string  `json:"version"`
	CPUPercent  float64 `json:"cpu_percent"`
	MemPercent  float64 `json:"mem_percent"`
	RunningTask string  `json:"running_task,omitempty"` // 当前任务ID, 空闲=空
	Ts          int64   `json:"ts"`
}

// CtrlMessage 主控→节点控制指令
type CtrlMessage struct {
	Action  string `json:"action"`            // stop / shutdown / exec
	TaskID  string `json:"task_id,omitempty"` // stop目标任务
	Cmd     string `json:"cmd,omitempty"`     // exec命令/文件路径
	Session string `json:"session,omitempty"` // 终端会话ID(维持cwd)
	ExecID  string `json:"exec_id,omitempty"` // exec回执ID
	Timeout int    `json:"timeout,omitempty"` // exec超时秒
	Sig     string `json:"sig,omitempty"`     // HMAC-SHA256签名(ABCD_CTRL_SECRET非空时强制, 见sign.go)
}
