// 资源耗尽边界（resource exhaustion / oversized input）：超大规则文件、
// 超量封禁条目、重复条目都必须 fail-closed（跳过/拒绝且给出明确错误），
// 不得整文件读进内存、不得无限扩张、不得 panic。
//
// 诚实边界：超大文件与重复条目均由内存 mock 注入（Stat 返回超限 Size、
// 构造重复配置对象），不写真机、不依赖 ulimit / 磁盘写满 / cgroup 限额；
// 真实故障→协议码映射由 tests/fault 四类用例覆盖。
package boundary

import (
	"testing"

	"github.com/pengtang1024/kore-plugin-waf/internal/wafop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

func TestResourceExhaustionOversizedRuleFile(t *testing.T) {
	// mock 的规则文件 Size = MaxRuleFileBytes+1：扫描时应跳过、计数为 0，
	// 而不是尝试读取整文件（资源耗尽防护）。
	rt, _ := newRuntime(true, true)
	result, perr := rt.Call("waf.rules", []byte(`{}`))
	if perr != nil {
		t.Fatalf("超大规则文件场景 waf.rules 不应报错: %v", perr)
	}
	var data struct {
		Total    int `json:"total"`
		RuleSets []struct {
			Name      string `json:"name"`
			RuleCount int    `json:"rule_count"`
		} `json:"rule_sets"`
	}
	if err := decodeResult(result, &data); err != nil {
		t.Fatalf("解析 waf.rules 结果失败: %v", err)
	}
	if data.Total != 0 {
		t.Fatalf("超大规则文件应被跳过（total=0），实际 total=%d（rule_sets=%+v）", data.Total, data.RuleSets)
	}
}

func TestResourceExhaustionBansLimit(t *testing.T) {
	rt, _ := newRuntime(false, true)
	// 一次请求封禁条目上限 1000：超限必须拒绝，防止内存/带宽放大。
	perr := callErr(t, rt, "waf.bans", `{"limit":1001}`)
	if perr.Code != pluginapi.E_INVALID {
		t.Fatalf("limit=1001 期望 %q，实际 %q", pluginapi.E_INVALID, perr.Code)
	}
	perr = callErr(t, rt, "waf.bans", `{"limit":-9223372036854775808}`)
	if perr.Code != pluginapi.E_INVALID {
		t.Fatalf("负数超大 limit 期望 %q，实际 %q", pluginapi.E_INVALID, perr.Code)
	}
	// 上限边界本身应放行（不误伤合法请求）。
	callOK(t, rt, "waf.bans", `{"limit":1000}`)
}

func TestResourceExhaustionDuplicateRuleEntries(t *testing.T) {
	rt, recorder := newRuntime(false, true)
	// 重复添加同一自定义规则：第一次成功写入，第二次幂等返回、不重复写 nft。
	// 用「写动作次数」计数（nft-add-rule），读动作 nft-list 每次调用都会发生。
	add := `{"name":"boundary-rate","expr":"ip saddr 203.0.113.7","action":"drop"}`
	callOK(t, rt, "waf.rule.add", add)
	before := recorder.countAction(wafop.ActionNftAddRule)
	callOK(t, rt, "waf.rule.add", add) // 幂等：不应再发 nft-add-rule
	if after := recorder.countAction(wafop.ActionNftAddRule); after != before {
		t.Fatalf("重复规则条目触发了额外写动作：before=%d after=%d（应幂等）", before, after)
	}
	// 重复内置规则（已存在）应明确拒绝，不占额外资源。
	perr := callErr(t, rt, "waf.rule.add", `{"name":"ban-ipv4","expr":"ip saddr 203.0.113.7","action":"drop"}`)
	if perr.Code != pluginapi.E_INVALID {
		t.Fatalf("重复内置规则期望 %q，实际 %q（message=%q）", pluginapi.E_INVALID, perr.Code, perr.Message)
	}
}
