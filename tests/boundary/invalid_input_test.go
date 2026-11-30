// 异常输入边界（invalid input / malformed params）：
// 空参数、超长字段、非法字符、畸形配置、未知字段、未知方法均须 fail-closed
// 返回明确的协议错误码，不得静默成功、不得 panic。
//
// 本文件使用内存 mock 环境（见 helper_test.go），不写真机；断言的是插件
// 参数校验层的边界行为。
package boundary

import (
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

func TestInvalidInputBoundary(t *testing.T) {
	// 用例全部先于 root-action / 可用性检查触发，因此用无通道 runtime 即可。
	rt, _ := newRuntime(false, false)
	longName := strings.Repeat("a", 33)
	longReason := strings.Repeat("x", 201)
	longSince := strings.Repeat("1", 65)

	cases := []struct {
		name    string
		method  string
		params  string
		wantErr string
	}{
		{"空参数", "waf.rule.add", "", pluginapi.E_INVALID},
		{"null 参数", "waf.rule.add", "null", pluginapi.E_INVALID},
		{"数组而非对象", "waf.rule.add", `[]`, pluginapi.E_INVALID},
		{"非法 JSON", "waf.rule.add", `{broken`, pluginapi.E_INVALID},
		{"未知字段", "waf.rule.add", `{"name":"x","expr":"ip saddr 1.2.3.4","action":"drop","bogus":1}`, pluginapi.E_INVALID},
		{"对象后多余内容", "waf.rule.add", `{"name":"x","expr":"ip saddr 1.2.3.4","action":"drop"} garbage`, pluginapi.E_INVALID},
		{"规则名超长 33 字符", "waf.rule.add", `{"name":"` + longName + `","expr":"ip saddr 1.2.3.4","action":"drop"}`, pluginapi.E_INVALID},
		{"规则名非法字符大写", "waf.rule.add", `{"name":"BadName","expr":"ip saddr 1.2.3.4","action":"drop"}`, pluginapi.E_INVALID},
		{"规则名非法字符控制符", "waf.rule.add", "{\"name\":\"bad\\u0001name\",\"expr\":\"ip saddr 1.2.3.4\",\"action\":\"drop\"}", pluginapi.E_INVALID},
		{"缺少必填 expr", "waf.rule.add", `{"name":"x","action":"drop"}`, pluginapi.E_INVALID},
		{"畸形 expr 注入分号", "waf.rule.add", `{"name":"x","expr":"ip saddr 1.2.3.4; drop","action":"drop"}`, pluginapi.E_UNSUPPORTED},
		{"非法 action", "waf.rule.add", `{"name":"x","expr":"ip saddr 1.2.3.4","action":"log"}`, pluginapi.E_INVALID},
		{"封禁缺 ip", "waf.ban", `{"ttl_s":60}`, pluginapi.E_INVALID},
		{"封禁非法 ip", "waf.ban", `{"ip":"not-an-ip","ttl_s":60}`, pluginapi.E_INVALID},
		{"封禁 reason 超长 201 字符", "waf.ban", `{"ip":"1.2.3.4","reason":"` + longReason + `"}`, pluginapi.E_INVALID},
		{"封禁列表 limit 负数", "waf.bans", `{"limit":-1}`, pluginapi.E_INVALID},
		{"封禁列表 limit 超 1000", "waf.bans", `{"limit":1001}`, pluginapi.E_INVALID},
		{"日志 limit 负数", "waf.logs", `{"limit":-1}`, pluginapi.E_INVALID},
		{"日志 limit 超 200", "waf.logs", `{"limit":201}`, pluginapi.E_INVALID},
		{"日志 since 超长", "waf.logs", `{"since":"` + longSince + `"}`, pluginapi.E_INVALID},
		{"规则引擎非法值", "waf.rules", `{"engine":"bogus"}`, pluginapi.E_INVALID},
		{"toggle 缺 mode", "waf.toggle", `{}`, pluginapi.E_INVALID},
		{"toggle mode 非法值", "waf.toggle", `{"mode":"bogus"}`, pluginapi.E_INVALID},
		{"未知方法", "waf.bogus", `{}`, pluginapi.E_NOTFOUND},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			perr := callErr(t, rt, tc.method, tc.params)
			if perr.Code != tc.wantErr {
				t.Fatalf("%s(%s) 错误码=%q，期望 %q（message=%q）", tc.method, tc.params, perr.Code, tc.wantErr, perr.Message)
			}
		})
	}
}

// TestInvalidBanTTLBoundary 封禁 TTL 的取值校验位于 root 通道检查之后
// （call.go:281-306），故用带通道 mock 单独覆盖上下界越界 fail-closed。
func TestInvalidBanTTLBoundary(t *testing.T) {
	rt, _ := newRuntime(false, true)
	for _, ttl := range []struct {
		name   string
		params string
	}{
		{"超上限", `{"ip":"1.2.3.4","ttl_s":2592001}`},
		{"低于下限", `{"ip":"1.2.3.4","ttl_s":59}`},
	} {
		t.Run(ttl.name, func(t *testing.T) {
			perr := callErr(t, rt, "waf.ban", ttl.params)
			if perr.Code != pluginapi.E_INVALID {
				t.Fatalf("非法 ttl 期望 %q，实际 %q（message=%q）", pluginapi.E_INVALID, perr.Code, perr.Message)
			}
		})
	}
}

// TestInvalidInputReachesNoExecution 证明畸形输入不会触发任何 root-action：
// 参数校验必须在写通道之前 fail-closed（内存 mock 计数器可精确观测）。
func TestInvalidInputReachesNoExecution(t *testing.T) {
	rt, recorder := newRuntime(false, true)
	for _, params := range []string{"", `[]`, `{"name":"x"}`, `{"name":"x","expr":"ip saddr 1.2.3.4","action":"drop","bogus":1}`} {
		callErr(t, rt, "waf.rule.add", params)
	}
	if got := recorder.count(); got != 0 {
		t.Fatalf("畸形输入触发了 %d 次 root-action，期望 0（必须先在参数层拒绝）", got)
	}
}
