package master

// 映射拆表(v80)本地单测: 展示缓存列纯逻辑验证, 不连任何数据库。
// 运行: go test ./master/ -run 'TestDisplayPocs|TestSplitDisplayPocs|TestJoinListDedupe' -count=1 -vet=off
// ( -vet=off 因包内存量代码有 stdLog(fmt.Sprintf(...)) 的vet告警, 与本测试无关 )
// 线上真实迁移/读写路径由主会话连真库验证。

import (
	"fmt"
	"strings"
	"testing"
)

func mkIDs(n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("CVE-2026-%04d", i))
	}
	return out
}

// 小映射(<=50): pocs列存全量, 无截断标记, 与旧格式完全一致
func TestDisplayPocsSmall(t *testing.T) {
	ids := mkIDs(5)
	got := displayPocs(ids, len(ids))
	want := strings.Join(ids, ",")
	if got != want || strings.Contains(got, "|N=") {
		t.Fatalf("small: got=%q want=%q", got, want)
	}
}

// 边界: 恰好50个不加标记, 51个加|N=51
func TestDisplayPocsBoundary(t *testing.T) {
	ids := mkIDs(50)
	if got := displayPocs(ids, 50); strings.Contains(got, "|N=") {
		t.Fatalf("total=50 不应加标记: %q", got[:60])
	}
	ids51 := mkIDs(51)
	got := displayPocs(ids51[:pocDisplayLimit], 51)
	if !strings.HasSuffix(got, "|N=51") {
		t.Fatalf("total=51 应以|N=51结尾, got tail=%q", got[len(got)-20:])
	}
	if got = displayPocs(ids51, 51); strings.Count(got, ",") != pocDisplayLimit {
		t.Fatalf("截断串应只含前50个ID")
	}
}

// 截断串解析: 去掉|N=标记后还原前50个, 且不含标记残留
func TestSplitDisplayPocsTruncated(t *testing.T) {
	ids := mkIDs(60)
	s := displayPocs(ids[:pocDisplayLimit], 60)
	back := splitDisplayPocs(s)
	if len(back) != pocDisplayLimit {
		t.Fatalf("解析应得50个, got %d", len(back))
	}
	for i, v := range back {
		if v != ids[i] {
			t.Fatalf("顺序错乱 at %d: %q vs %q", i, v, ids[i])
		}
	}
	for _, v := range back {
		if strings.Contains(v, "|N=") {
			t.Fatalf("标记残留: %q", v)
		}
	}
}

// 旧格式(无标记全量串)兼容解析: splitList只trim去空不去重(与旧PocCount口径一致),
// 真正的去重在insertMappingRefs(joinList→splitList)里, 见TestJoinListDedupe
func TestSplitDisplayPocsLegacy(t *testing.T) {
	legacy := " CVE-a , CVE-b ,,  ,"
	back := splitDisplayPocs(legacy)
	if len(back) != 2 || back[0] != "CVE-a" || back[1] != "CVE-b" {
		t.Fatalf("legacy解析错: %#v", back)
	}
	dup := splitDisplayPocs("a,a,b")
	if len(dup) != 3 || dup[0] != "a" || dup[2] != "b" {
		t.Fatalf("重复项应保留(去重交给insertMappingRefs): %#v", dup)
	}
}

// merge去重语义: insertMappingRefs用的joinList先行去重(纯函数部分)
func TestJoinListDedupe(t *testing.T) {
	got := splitList(joinList([]string{"a", "a", "b", "", " b "}))
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("dedupe错: %#v", got)
	}
}
