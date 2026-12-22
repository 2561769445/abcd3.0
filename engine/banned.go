package engine

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"abcd/structs"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/httpx/runner"
)

// ---------- v4.2.2 banned-retry: 封禁感知(节点出口IP被目标WAF/防火墙封禁)检测 ----------
// 两层互补的封禁信号, 任一触发都走同一个换IP重试调度(节点上报master → 目标追加|x=节点
// 标记重入pull队列, bancount封顶2次, 见master/consumer.go handleBannedRetry):
//
//	layer=http 应用层(WAF封禁): TCP可达但响应是封禁证据 — 403/429/503或响应体含验证码
//	          特征, 连续BannedRetryThreshold次(见BanProbe http分支);
//	layer=net  网络层(防火墙封堵): TCP连不上 — Web探针dial级失败(timeout/refused/
//	          unreachable/no route, 注意不是403!), 且该目标在端口扫描阶段探到过开放端口
//	          (说明当时网络通, 现在连不上=被封堵证据), 连续NetBanThreshold次(见BanProbe
//	          net分支)。前提数据=同进程端口扫描结果(engine/scan.go登记, NoteOpenIPPort);
//	          deep阶段工作项(URL批)进程内无端口扫描证据, 网络层旁路只走应用层。
//
// 覆盖范围: pull/段模式(目录探测dirbrute + Web探针webprobe两个统一回调入口, 见scan.go)。
// - PoC执行层(nuclei/gopoc)的HTTP响应未接入计数(后续增强, 目录+探针已覆盖主要漏报面);
// - 本地单机模式BanHook=nil, 检测旁路零开销。
// dial级失败事件依赖httpx Probe=true(lib/httpx/callhttpx.go) — 否则探针失败结果到不了回调。
//
// 节点内存per-target计数器: 同一目标连续阈值次封禁信号 → 判"出口IP被封"
// → 触发BanHook(节点上报master, master把目标追加exclude标记重入pull队列换IP重扫)。

const (
	// BannedRetryThreshold 应用层: 同一目标连续封禁信号次数阈值: 达到即判"出口IP被封"
	BannedRetryThreshold = 5
	// NetBanThreshold 网络层: 同一目标连续连接级失败次数阈值(探针dial失败与确认拨号
	// 失败计入同一连续计数, 任一次连接成功即清零重计)
	NetBanThreshold = 5
	// netConfirmDials 单次确认拨号次数: 探针一轮每目标只有http+https两次dial失败事件,
	// 单端口目标一轮凑不满5次 — 计数≥netConfirmStart时异步对已知开放端口补拨确认,
	// 确认失败也计入连续计数(补足阈值所需的连接级失败事件)
	netConfirmDials = 4
	// netConfirmStart 触发确认拨号的计数下限(≥2=该目标http/https两scheme都dial失败过)
	netConfirmStart = 2
	// netConfirmDialTimeout 单次确认拨号超时(防火墙DROP是黑洞, 3s足够判死)
	netConfirmDialTimeout = 3 * time.Second
)

// bannedStatusCodes 封禁特征HTTP状态码(WAF拦截/限流/服务拒绝)
var bannedStatusCodes = map[int]bool{
	403: true, // Forbidden
	429: true, // Too Many Requests
	503: true, // Service Unavailable(WAF质询页常用)
}

// bannedBodySignatures 响应体验证码/风控特征(大小写不敏感, 部分WAF拦截页返回200也命中)
var bannedBodySignatures = []string{"captcha", "安全验证", "请完成验证"}

// dialErrSignatures 连接级失败特征(小写匹配): TCP连接建立不起来才是网络层封堵证据。
// 只认dial级 — "reset by peer"/"tls:"等说明TCP已通(被RST/TLS拒), 是应用层行为不算网络层
var dialErrSignatures = []string{"timeout", "refused", "unreachable", "no route"}

// banCounters 应用层per-target连续封禁信号计数(key=根URL scheme://host, 与pull工作项URL同粒度)
// banReported 应用层本进程内已上报目标集: 触发后同目标不再重复上报(master按bancount封顶2次,
// 节点侧去掉重复上报; 收到正常响应清零时一并解除, 允许WAF解封后再次检测)
// netCounters/netReported 网络层同构独立计数器(两套计数器独立, 任一触发走同一重试调度)
var (
	banMu        sync.Mutex
	banCounters  = make(map[string]int)
	banReported  = make(map[string]bool)
	netCounters  = make(map[string]int)
	netReported  = make(map[string]bool)
	netPendingC  = make(map[string]bool) // 确认拨号在飞标记(每目标最多一个goroutine)
	netOpenSet   = make(map[string]bool) // 端口扫描已知开放端口集("host:port", 网络层判定前提)
	netHostPorts = make(map[string][]int)
)

// BanHook 封禁触发回调(节点注入, 参数=封禁层级net|http + 被封目标根URL)。nil时检测旁路(本地单机/非pull模式)
var BanHook func(layer, target string)

// SetBanHook 设置封禁触发回调(节点executeScan注入, 传nil清除)
func SetBanHook(h func(layer, target string)) { BanHook = h }

// NoteOpenIPPort 端口扫描结果登记(engine/scan.go在端口扫描完成后逐ip:port调用) —
// 网络层封堵检测的前提: 该端口当时是开放的(网络通), 后续探针连不上才是"被封堵"而非"本来就没开"。
// 显式ip:port目标(TypeIPPort)同样登记(用户声明开放的端口同为网络层判定前提)。
func NoteOpenIPPort(ipPort string) {
	i := strings.LastIndexByte(ipPort, ':')
	if i <= 0 || i == len(ipPort)-1 {
		return
	}
	port, err := strconv.Atoi(ipPort[i+1:])
	if err != nil || port <= 0 || port > 65535 {
		return
	}
	host := ipPort[:i]
	banMu.Lock()
	defer banMu.Unlock()
	k := host + ":" + ipPort[i+1:]
	if !netOpenSet[k] {
		netOpenSet[k] = true
		netHostPorts[host] = append(netHostPorts[host], port)
	}
}

// banAwareCb 包一层封禁探测的HTTP回调 — Web探针/目录探测回调的统一接入口
func banAwareCb(cb func(runner.Result)) func(runner.Result) {
	return func(r runner.Result) {
		BanProbe(r)
		if r.Err != nil {
			// dial/TLS失败结果只进封禁计数不进业务回调 — CallHTTPx开Probe=true后失败结果
			// 会到达此处, 旧版runner对str==""直接skip等于失败不回调, 这里还原该语义
			// (UrlCallBack对失败结果取resp.Hashes会空指针panic, 必须拦在业务回调之前)
			return
		}
		cb(r)
	}
}

// BanProbe 记录一次HTTP响应/连接结果的封禁信号:
// 应用层(http): 403/429/503或响应体含验证码特征 → 计数+1; 200/3xx/404等正常响应 → 清零重计;
// 网络层(net): TCP连接级失败(dial timeout/refused/unreachable/no route — 不是403!)且
//              该目标host:port在端口扫描开放集里 → 计数+1; 任何一次连接成功(TCP已通) → 清零重计;
//              计数≥netConfirmStart时异步对已知开放端口补确认拨号(探针一轮每目标只有
//              http+https两次失败事件, 单端口目标一轮凑不满阈值, 确认拨号失败计入同一连续计数)。
// 500/TLS错误等其他失败不计不清(中性, 不影响已累计的信号)。
func BanProbe(r runner.Result) {
	if BanHook == nil {
		return // 本地单机/非pull模式: 旁路
	}
	key := banTargetKey(r)
	if key == "" {
		return
	}
	var httpFire, netFire, needConfirm bool
	banMu.Lock()
	if r.Err != nil {
		// ---- 网络层分支: 连接级失败 ----
		// dial级失败才计入(TLS错误等说明TCP已通, 是应用层信号不算封堵); 走了代理的失败
		// 反映的是代理链路不是本节点出口IP直达性, 网络层旁路
		if structsProxy() == "" && netEligibleLocked(key) && dialLevelErr(r.Err.Error()) {
			netCounters[key]++
			if netCounters[key] >= NetBanThreshold && !netReported[key] {
				netReported[key] = true
				netCounters[key] = 0
				netFire = true
			} else if netCounters[key] >= netConfirmStart && !netPendingC[key] && !netReported[key] {
				netPendingC[key] = true
				needConfirm = true
			}
		}
	} else {
		// ---- 连接成功: 网络层信号链清零(TCP可达, 不存在封堵) ----
		netCounters[key] = 0
		delete(netReported, key)
		// ---- 应用层分支: 封禁响应计数 ----
		body := r.Body
		if body == "" {
			body = r.ResponseBody
		}
		banned := bannedStatusCodes[r.StatusCode]
		if !banned && body != "" {
			lower := strings.ToLower(body)
			for _, sig := range bannedBodySignatures {
				if strings.Contains(lower, sig) {
					banned = true
					break
				}
			}
		}
		if banned {
			banCounters[key]++
			if banCounters[key] >= BannedRetryThreshold && !banReported[key] {
				// 触发: 计数清零重新累计 + 本进程内同目标去重, 防长批次持续刷master
				banCounters[key] = 0
				banReported[key] = true
				httpFire = true
			}
		} else if normalStatus(r.StatusCode) {
			// 正常响应清零重计(含解除本进程上报去重标记)
			banCounters[key] = 0
			delete(banReported, key)
		}
	}
	banMu.Unlock()
	if netFire {
		gologger.Warning().Msgf("[banned-retry][net] 出口IP疑似被目标防火墙封堵: %s (连续%d次连接级失败, 端口扫描时该端口开放), 上报换IP重试", key, NetBanThreshold)
		BanHook("net", key)
	}
	if httpFire {
		gologger.Warning().Msgf("[banned-retry][http] 出口IP疑似被目标WAF封禁: %s (连续%d次封禁信号), 上报换IP重试", key, BannedRetryThreshold)
		BanHook("http", key)
	}
	if needConfirm {
		go netConfirmDial(key) // 异步确认拨号: 不阻塞探针worker(每目标一个在飞goroutine)
	}
}

// netConfirmDial 网络层确认拨号: 对该目标已知开放端口(host:port, 含同host其他开放端口,
// 不足netConfirmDials次用自身端口补齐=重复连接尝试)逐个TCP拨号, 失败计入同一连续计数。
// 任一次拨号成功 = 目标可达 → 清零计数解除确认(网络抖动误判自愈); 全部失败且计数达阈值 → 触发。
func netConfirmDial(key string) {
	defer func() {
		banMu.Lock()
		delete(netPendingC, key)
		banMu.Unlock()
	}()
	host, port, ok := splitHostPort(key)
	if !ok {
		return
	}
	portStr := strconv.Itoa(port)
	banMu.Lock()
	ports := append([]int{port}, netHostPorts[host]...)
	banMu.Unlock()
	dials := make([]string, 0, netConfirmDials)
	for _, p := range ports {
		if len(dials) >= netConfirmDials {
			break
		}
		dials = append(dials, net.JoinHostPort(host, strconv.Itoa(p)))
	}
	for len(dials) < netConfirmDials { // 开放端口少时用自身端口重复拨(重复连接尝试同样计入连续计数)
		dials = append(dials, net.JoinHostPort(host, portStr))
	}
	for _, d := range dials {
		c, err := net.DialTimeout("tcp", d, netConfirmDialTimeout)
		if err == nil {
			c.Close()
			// 拨号成功=目标可达: 清零计数(网络抖动/瞬时丢包自愈), 本轮确认结束
			banMu.Lock()
			netCounters[key] = 0
			delete(netReported, key)
			banMu.Unlock()
			return
		}
		fire := false
		banMu.Lock()
		netCounters[key]++
		if netCounters[key] >= NetBanThreshold && !netReported[key] {
			netReported[key] = true
			netCounters[key] = 0
			fire = true
		}
		banMu.Unlock()
		if fire {
			gologger.Warning().Msgf("[banned-retry][net] 出口IP疑似被目标防火墙封堵: %s (确认拨号%d次全失败, 连续%d次连接级失败), 上报换IP重试", key, len(dials), NetBanThreshold)
			BanHook("net", key)
			return
		}
	}
}

// netEligibleLocked 网络层判定前提: 端口扫描登记过该目标host:port开放(调用方须持banMu)
func netEligibleLocked(key string) bool {
	if len(netOpenSet) == 0 {
		return false // 本进程没跑过端口扫描(deep阶段URL批): 无前提数据, 网络层旁路
	}
	host, port, ok := splitHostPort(key)
	if !ok {
		return false
	}
	return netOpenSet[host+":"+strconv.Itoa(port)]
}

// dialLevelErr 连接级失败判别(小写包含): timeout/refused/unreachable/no route —
// 防火墙DROP(黑洞超时)/REJECT(refused)/路由不可达三种封堵形态全覆盖
func dialLevelErr(s string) bool {
	lower := strings.ToLower(s)
	for _, sig := range dialErrSignatures {
		if strings.Contains(lower, sig) {
			return true
		}
	}
	return false
}

// splitHostPort 从根URL键(scheme://host:port)拆出host与数字port
func splitHostPort(key string) (host string, port int, ok bool) {
	i := strings.Index(key, "://")
	if i <= 0 {
		return "", 0, false
	}
	rest := key[i+3:]
	j := strings.LastIndexByte(rest, ':')
	if j <= 0 || j == len(rest)-1 {
		return "", 0, false
	}
	p, err := strconv.Atoi(rest[j+1:])
	if err != nil || p <= 0 || p > 65535 {
		return "", 0, false
	}
	return rest[:j], p, true
}

// structsProxy 当前任务HTTP代理配置(非空=探针走代理, 网络层直达性判定旁路)
func structsProxy() string {
	return structs.GlobalConfig.HTTPProxy
}

// normalStatus 正常响应(非封禁证据): 2xx成功/3xx跳转/404不存在 → 清零重计
func normalStatus(code int) bool {
	return (code >= 200 && code < 400) || code == 404
}

// banTargetKey 封禁计数键=根URL(scheme://host): 与pull工作项(deep/ports阶段URL批)同粒度,
// master按这个串追加exclude标记重入队列, 其他节点领到即可重扫同一目标
func banTargetKey(r runner.Result) string {
	u := r.FinalURL
	if u == "" {
		u = r.URL
	}
	i := strings.Index(u, "://")
	if i <= 0 {
		return ""
	}
	if j := strings.Index(u[i+3:], "/"); j >= 0 {
		u = u[:i+3+j]
	}
	return u
}
