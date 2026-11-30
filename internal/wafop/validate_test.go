package wafop

import (
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestCheckEngine 校验 engine 参数：空/auto 等价，非法值给可操作提示。
func TestCheckEngine(t *testing.T) {
	for _, raw := range []string{"", "auto", "AUTO", "modsecurity", "naxsi", "coraza", "crowdsec", " ModSecurity "} {
		if _, perr := checkEngine(raw); perr != nil {
			t.Fatalf("checkEngine(%q) 意外拒绝: %v", raw, perr)
		}
	}
	for _, raw := range []string{"squid", "mod_security", "none"} {
		if _, perr := checkEngine(raw); perr == nil || perr.Code != "E_INVALID" {
			t.Fatalf("checkEngine(%q) 未返回 E_INVALID: %v", raw, perr)
		}
	}
}

// TestCheckMode 校验 mode 必填与枚举。
func TestCheckMode(t *testing.T) {
	for _, raw := range []string{"on", "detection", "off", "ON"} {
		if _, perr := checkMode(raw); perr != nil {
			t.Fatalf("checkMode(%q) 意外拒绝: %v", raw, perr)
		}
	}
	for _, raw := range []string{"", "block", "true", "on;off"} {
		if _, perr := checkMode(raw); perr == nil || perr.Code != "E_INVALID" {
			t.Fatalf("checkMode(%q) 未返回 E_INVALID: %v", raw, perr)
		}
	}
}

// TestCheckLogLimit 校验 limit 边界：0 取缺省 50，1..200 合法，负数/201 拒绝。
func TestCheckLogLimit(t *testing.T) {
	cases := map[int]int{0: DefaultLogLimit, 1: 1, 50: 50, 200: 200}
	for in, want := range cases {
		got, perr := checkLogLimit(in)
		if perr != nil || got != want {
			t.Fatalf("checkLogLimit(%d)=(%d,%v)，期望 (%d,nil)", in, got, perr, want)
		}
	}
	for _, in := range []int{-1, 201, 10000} {
		got, perr := checkLogLimit(in)
		if perr == nil || perr.Code != "E_INVALID" || got != 0 {
			t.Fatalf("checkLogLimit(%d)=(%d,%v)，期望 (0,E_INVALID)", in, got, perr)
		}
	}
}

// TestCheckSince 校验 since：合法时长/时间放行，非法与超长拒绝。
func TestCheckSince(t *testing.T) {
	for _, raw := range []string{"", "1h", "30m", "7d", "2026-11-23T10:00:00Z", "2026-11-23"} {
		if perr := checkSince(raw); perr != nil {
			t.Fatalf("checkSince(%q) 意外拒绝: %v", raw, perr)
		}
	}
	for _, raw := range []string{"yesterday", "1 hour", strings.Repeat("1", MaxSinceRunes+1)} {
		if perr := checkSince(raw); perr == nil || perr.Code != "E_INVALID" {
			t.Fatalf("checkSince(%q) 未返回 E_INVALID: %v", raw, perr)
		}
	}
}

// TestCheckRuleIDFilter 规则 ID 过滤参数：长度与控制字符限制。
func TestCheckRuleIDFilter(t *testing.T) {
	for _, raw := range []string{"", "942100", "WAF-0001", strings.Repeat("a", MaxRuleIDRunes)} {
		if perr := checkRuleIDFilter(raw); perr != nil {
			t.Fatalf("checkRuleIDFilter(%q) 意外拒绝: %v", raw, perr)
		}
	}
	for _, raw := range []string{"a\nb", strings.Repeat("a", MaxRuleIDRunes+1)} {
		if perr := checkRuleIDFilter(raw); perr == nil || perr.Code != "E_INVALID" {
			t.Fatalf("checkRuleIDFilter(%q) 未返回 E_INVALID: %v", raw, perr)
		}
	}
}

// TestInvalidMessagesActionable 锁定 G-33 A3 判据：invalid() 文案须 ≥8 字且含「请/应/需/例/如」，
// 否则 kore 仓 scripts/usability-check.sh 判 A3 FAIL。文案被改回不可操作时这里先红，门禁不再回归。
func TestInvalidMessagesActionable(t *testing.T) {
	var probe struct{ Limit int }
	_, modeErr := checkMode("")
	cases := []struct {
		name string
		perr *pluginapi.Error
	}{
		{"mode 缺参", modeErr},
		{"rule_id 控制字符", checkRuleIDFilter("a\nb")},
		{"params 非 JSON 对象", decodeStrict([]byte(`[]`), &probe)},
		{"params 解析失败", decodeStrict([]byte(`{broken`), &probe)},
	}
	for _, tc := range cases {
		if tc.perr == nil || tc.perr.Code != "E_INVALID" {
			t.Fatalf("%s 应返回 E_INVALID，实际 %+v", tc.name, tc.perr)
		}
		if n := len([]rune(tc.perr.Message)); n < 8 || !strings.ContainsAny(tc.perr.Message, "请应需例如") {
			t.Fatalf("%s 文案不满足 A3 判据（≥8 字且含 请/应/需/例/如）: %q（%d 字）", tc.name, tc.perr.Message, n)
		}
	}
}
