// 权限边界（permission / unauthorized / need_root）：非 admin 主体调用敏感
// 方法（封禁、解封、规则增删/启停）必须被拒绝，返回 E_NEED_ROOT 且带可操作
// 的 hint；关闭防护未确认返回 E_UNAUTHORIZED。fail-closed，绝不静默放行。
//
// 诚实边界：本文件通过注入 Euid=1000 且「不提供 root-action 通道」的 mock
// 环境模拟权限不足，只覆盖插件的权限判定路径，不写真机、不依赖真实用户/系统。
// 因此不因本机 euid==0 而 t.Skip —— 权限由注入的 mock 决定，与本进程无关。
package boundary

import (
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

func TestPermissionDeniedSensitiveMethods(t *testing.T) {
	// withRoot=false：模拟没有 root-action 通道的低权运行态。
	rt, _ := newRuntime(false, false)

	cases := []struct {
		name   string
		method string
		params string
	}{
		{"封禁 IP", "waf.ban", `{"ip":"1.2.3.4","ttl_s":600}`},
		{"解封 IP", "waf.unban", `{"ip":"1.2.3.4"}`},
		{"新增规则", "waf.rule.add", `{"name":"boundary-drop","expr":"ip saddr 1.2.3.4","action":"drop"}`},
		{"删除规则", "waf.rule.remove", `{"name":"boundary-drop"}`},
		{"启停规则", "waf.rule.toggle", `{"name":"boundary-drop","enabled":true}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			perr := callErr(t, rt, tc.method, tc.params)
			if perr.Code != pluginapi.E_NEED_ROOT {
				t.Fatalf("%s 期望 %q，实际 %q（message=%q）", tc.method, pluginapi.E_NEED_ROOT, perr.Code, perr.Message)
			}
			// need_root 必须带引导用户提权的 kored hint（G-33 可操作性）。
			assertHint(t, perr, "kored")
		})
	}
}

// TestToggleOffRequiresConfirm 关闭防护是高危操作：未确认必须拒绝，
// 这是不依赖任何外部通道的纯参数层权限边界。
func TestToggleOffRequiresConfirm(t *testing.T) {
	rt, recorder := newRuntime(false, false)
	perr := callErr(t, rt, "waf.toggle", `{"mode":"off"}`)
	if perr.Code != pluginapi.E_UNAUTHORIZED {
		t.Fatalf("关闭防护未确认期望 %q，实际 %q（message=%q）", pluginapi.E_UNAUTHORIZED, perr.Code, perr.Message)
	}
	if n := recorder.count(); n != 0 {
		t.Fatalf("被拒绝的关闭操作触发了 %d 次 root-action，期望 0", n)
	}
}

// TestDetectionReadsAllowedWithoutRoot 检测/日志类只读查询基于 mock 文件系统，
// 在低权运行态仍应可用——证明权限判定是最小必要，不是一刀切全拒。
// 注意 waf.bans 走 nft 数据面（State→call 需 root），已在敏感方法用例覆盖。
func TestDetectionReadsAllowedWithoutRoot(t *testing.T) {
	rt, _ := newRuntime(false, false)
	for _, method := range []string{"waf.status", "waf.rules", "waf.logs"} {
		result, perr := rt.Call(method, []byte(`{}`))
		if perr != nil {
			t.Fatalf("只读方法 %s 在无通道环境不应报错：%v", method, perr)
		}
		if len(result) == 0 {
			t.Fatalf("只读方法 %s 成功但返回空结果", method)
		}
	}
}

// TestBansReadNeedsRoot 封禁列表读走 nft 数据面，无通道时同样 fail-closed
// 返回 E_NEED_ROOT 与可操作 hint（读路径也受最小权限约束）。
func TestBansReadNeedsRoot(t *testing.T) {
	rt, _ := newRuntime(false, false)
	perr := callErr(t, rt, "waf.bans", `{}`)
	if perr.Code != pluginapi.E_NEED_ROOT {
		t.Fatalf("waf.bans 期望 %q，实际 %q（message=%q）", pluginapi.E_NEED_ROOT, perr.Code, perr.Message)
	}
	assertHint(t, perr, "kored")
}
