// P1 两文件事务（声明面 + 执行面）的故障语义回归：启用中任一道门失败都必须
// 把两文件还原到操作前内容、分别报告 reverted / config_valid / verified、
// 并且不 reload；关闭失败必须写回；只读状态在通道故障时降级但不崩。
package fault

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/pengtang1024/kore-plugin-waf/internal/wafop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// p1EnableParams 是能通过参数门与确认门的最小启用入参。
const p1EnableParams = `{"uaPatterns":["sqlmap"],"blockScanners":["/.git/"],"confirm":true}`

// TestP1EnableFaultRollback 覆盖 P1 启用中的五类故障：
//  1. runner 崩溃（nginx -t 进程被杀）；
//  2. 通道断开（写执行面时内核通道拒绝）；
//  3. 写盘失败（执行面落盘磁盘满）；
//  4. nginx -t 失败；
//  5. nginx -T 覆盖度失败。
//
// 每例都从「两文件已有旧内容」开始：失败后断言两文件逐字还原为旧内容
// （而不是简单删除）、reverted/config_valid/verified 三字段各自正确、没有 reload。
func TestP1EnableFaultRollback(t *testing.T) {
	oldMaps, oldServer := p1OldFragments(t)
	cases := []struct {
		name        string
		prepare     func(channel *p1FaultChannel)
		wantCode    string
		wantMessage []string
		// wantCoverage 非空时断言第 3 道门算出的覆盖度明细。
		wantCoverage *wafop.P1Coverage
	}{
		{
			name: "runner 崩溃-nginx-t-被信号-9-终止",
			prepare: func(channel *p1FaultChannel) {
				channel.crashFirst[wafop.ActionNginxTest] =
					wafop.NewFaultError(wafop.FaultKill, "nginx -t 进程被信号 9 终止")
			},
			wantCode:    pluginapi.E_UPSTREAM,
			wantMessage: []string{"nginx -t 未通过", "信号 9"},
		},
		{
			name: "通道断开-写执行面时内核通道拒绝",
			prepare: func(channel *p1FaultChannel) {
				channel.writeFirstErrs[wafop.ActionP1ServerWrite] = &wafop.ChannelError{
					Code:    wafop.CodeNeedRoot,
					Message: "root-action 通道已断开",
					Hint:    "重启 kore 内核后重试",
				}
			},
			wantCode:    wafop.CodeNeedRoot,
			wantMessage: []string{"写入执行面失败", "root-action 通道已断开"},
		},
		{
			name: "写盘失败-执行面落盘磁盘满",
			prepare: func(channel *p1FaultChannel) {
				channel.writeFirstErrs[wafop.ActionP1ServerWrite] =
					wafop.NewFaultError(wafop.FaultDisk, "no space left on device")
			},
			wantCode:    pluginapi.E_INTERNAL,
			wantMessage: []string{"写入执行面失败", "磁盘满"},
		},
		{
			name: "nginx-t-失败-未知指令",
			prepare: func(channel *p1FaultChannel) {
				channel.failFirst[wafop.ActionNginxTest] = 1
				channel.stderrFor[wafop.ActionNginxTest] = `nginx: [emerg] unknown directive "valid_referers"`
			},
			wantCode:    pluginapi.E_UPSTREAM,
			wantMessage: []string{"nginx -t 未通过", "unknown directive"},
		},
		{
			name: "nginx-T-覆盖度失败-2-个-server-仅-1-个-include",
			prepare: func(channel *p1FaultChannel) {
				channel.dump = p1FaultDump(2, 1, 1, true, true)
			},
			wantCode:    pluginapi.E_UNSUPPORTED,
			wantMessage: []string{"P1 第 3 道门未通过", "覆盖度不足"},
			wantCoverage: &wafop.P1Coverage{
				Expected: 2, Actual: 1, IncSections: 1, Matched: false,
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			env := newP1FaultEnv()
			env.setFile(wafop.P1MapsPath, oldMaps)
			env.setFile(wafop.P1ServerPath, oldServer)
			channel := newP1FaultChannel(env)
			testCase.prepare(channel)
			runtime := newP1FaultRuntime(env, channel)

			raw, perr := runtime.Call("waf.l7.p1Enable", []byte(p1EnableParams))
			if perr == nil {
				t.Fatalf("注入故障后应失败，实际成功：%s", raw)
			}
			if raw != nil {
				t.Fatalf("失败时不得返回结果体：%s", raw)
			}
			if perr.Code != testCase.wantCode {
				t.Fatalf("错误码 = %q，期望 %q（message=%q）", perr.Code, testCase.wantCode, perr.Message)
			}
			for _, want := range testCase.wantMessage {
				if !strings.Contains(perr.Message, want) {
					t.Fatalf("错误信息 %q 未含 %q", perr.Message, want)
				}
			}

			detail := decodeP1Failure(t, perr)
			if !detail.Reverted {
				t.Fatalf("两文件必须还原到操作前内容（reverted=true）：%+v", detail.Steps)
			}
			if !detail.ConfigValid {
				t.Fatalf("回滚后 nginx -t 应通过（config_valid=true）：%+v", detail.Steps)
			}
			if detail.Verified {
				t.Fatal("失败路径 verified 必须为 false（四道门未全绿）")
			}
			if detail.Pair != wafop.P1PairBoth {
				t.Fatalf("失败后报告的操作前配对状态 = %q，期望 both", detail.Pair)
			}
			if testCase.wantCoverage != nil && detail.Coverage != *testCase.wantCoverage {
				t.Fatalf("覆盖度明细 = %+v，期望 %+v", detail.Coverage, *testCase.wantCoverage)
			}

			// 两文件逐字还原（不是只剩空文件 / 被删除）。
			requireFileContent(t, env, wafop.P1MapsPath, oldMaps)
			requireFileContent(t, env, wafop.P1ServerPath, oldServer)
			// 回滚顺序固定：先执行面、后声明面，最后复核一次 nginx -t。
			requireCallTail(t, channel.calls, []string{
				"write:" + wafop.ActionP1ServerWrite + ":" + wafop.P1ServerFileName,
				"write:" + wafop.ActionP1MapsWrite + ":" + wafop.P1MapsFileName,
				"run:" + wafop.ActionNginxTest,
			})
			// 失败路径不得 reload（第 4 道门之前就失败）。
			requireReloadCount(t, channel, 0)
		})
	}
}

// TestP1DisableFaultWritesBack 关闭过程中的 -t / reload 失败必须把两文件写回旧内容，
// 并报告 reverted/config_valid/verified；-t 失败时一次 reload 都不发，reload 失败时
// 只允许第 4 道门本身那一次尝试。
func TestP1DisableFaultWritesBack(t *testing.T) {
	oldMaps, oldServer := p1OldFragments(t)
	cases := []struct {
		name        string
		prepare     func(channel *p1FaultChannel)
		wantReloads int
		wantMessage string
	}{
		{
			name: "删除后-nginx-t-失败",
			prepare: func(channel *p1FaultChannel) {
				channel.failFirst[wafop.ActionNginxTest] = 1
				channel.stderrFor[wafop.ActionNginxTest] = "nginx: [emerg] unknown variable $kore_waf_ua_block"
			},
			wantReloads: 0,
			wantMessage: "删除两文件后 nginx -t 未通过",
		},
		{
			name: "删除后-nginx-s-reload-失败",
			prepare: func(channel *p1FaultChannel) {
				// 删除后 dump 里两 marker 必须消失，才会走到 reload 门。
				channel.dump = p1FaultDump(0, 0, 0, false, false)
				channel.failFirst[wafop.ActionNginxReload] = 1
				channel.stderrFor[wafop.ActionNginxReload] = "nginx: [error] reload failed"
			},
			wantReloads: 1,
			wantMessage: "nginx -s reload 失败",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			env := newP1FaultEnv()
			env.setFile(wafop.P1MapsPath, oldMaps)
			env.setFile(wafop.P1ServerPath, oldServer)
			channel := newP1FaultChannel(env)
			testCase.prepare(channel)
			runtime := newP1FaultRuntime(env, channel)

			raw, perr := runtime.Call("waf.l7.p1Disable", []byte(`{"confirm":true}`))
			if perr == nil {
				t.Fatalf("注入故障后关闭应失败，实际成功：%s", raw)
			}
			if raw != nil {
				t.Fatalf("失败时不得返回结果体：%s", raw)
			}
			if perr.Code != pluginapi.E_UPSTREAM {
				t.Fatalf("错误码 = %q，期望 %q（message=%q）", perr.Code, pluginapi.E_UPSTREAM, perr.Message)
			}
			if !strings.Contains(perr.Message, testCase.wantMessage) {
				t.Fatalf("错误信息 %q 未含 %q", perr.Message, testCase.wantMessage)
			}

			detail := decodeP1Failure(t, perr)
			if !detail.Reverted {
				t.Fatalf("关闭失败必须把两文件写回（reverted=true）：%+v", detail.Steps)
			}
			if !detail.ConfigValid {
				t.Fatalf("写回后 nginx -t 应通过（config_valid=true）：%+v", detail.Steps)
			}
			if detail.Verified {
				t.Fatal("失败路径 verified 必须为 false")
			}
			requireFileContent(t, env, wafop.P1MapsPath, oldMaps)
			requireFileContent(t, env, wafop.P1ServerPath, oldServer)
			requireCallTail(t, channel.calls, []string{
				"write:" + wafop.ActionP1ServerWrite + ":" + wafop.P1ServerFileName,
				"write:" + wafop.ActionP1MapsWrite + ":" + wafop.P1MapsFileName,
				"run:" + wafop.ActionNginxTest,
			})
			requireReloadCount(t, channel, testCase.wantReloads)
			// 写回步骤必须对用户可见（不是静默回滚）。
			foundWriteBack := false
			for _, step := range detail.Steps {
				if strings.Contains(step.Detail, "写回操作前的") {
					foundWriteBack = true
				}
			}
			if !foundWriteBack {
				t.Fatalf("步骤里应记录写回动作：%+v", detail.Steps)
			}
		})
	}
}

// TestP1StatusChannelFailureDegraded 只读状态遇到通道 / 片段读取故障时只降级字段，
// 不返回协议错误（UI 仍要能渲染原因与下一步）。
func TestP1StatusChannelFailureDegraded(t *testing.T) {
	t.Run("根通道执行失败", func(t *testing.T) {
		env := newP1FaultEnv()
		channel := newP1FaultChannel(env)
		channel.runErr = wafop.NewFaultError(wafop.FaultKill, "root-action runner 已崩溃")
		runtime := newP1FaultRuntime(env, channel)

		raw, perr := runtime.Call("waf.l7.p1Status", []byte(`{}`))
		if perr != nil {
			t.Fatalf("status 不得把降级变成协议错误：%+v", perr)
		}
		result := decodeP1Status(t, raw)
		if result.ErrorCode != wafop.CodeNeedRoot {
			t.Fatalf("error_code = %q，期望 %s（summary=%q）", result.ErrorCode, wafop.CodeNeedRoot, result.Summary)
		}
		if result.Enabled || result.ConfigValid {
			t.Fatalf("通道执行失败时不得报告已生效：%+v", result)
		}
		if !result.Available {
			t.Fatal("nginx 与通道都具备、只是本次执行失败时 available 应为 true")
		}
		if !strings.Contains(result.Summary, "nginx -T 无法执行") {
			t.Fatalf("summary 应说明 nginx -T 无法执行：%q", result.Summary)
		}
	})

	t.Run("片段读取失败", func(t *testing.T) {
		env := newP1FaultEnv()
		env.statErrs[wafop.P1MapsPath] = fs.ErrPermission
		channel := newP1FaultChannel(env)
		runtime := newP1FaultRuntime(env, channel)

		raw, perr := runtime.Call("waf.l7.p1Status", []byte(`{}`))
		if perr != nil {
			t.Fatalf("status 不得把读取失败变成协议错误：%+v", perr)
		}
		result := decodeP1Status(t, raw)
		if result.Enabled {
			t.Fatal("读不到声明面时不得报告已生效")
		}
		if !strings.Contains(result.RulesError, "声明面读取失败") {
			t.Fatalf("rules_error 应说明声明面读取失败：%q", result.RulesError)
		}
		// 事实：p1Status 末尾会用通用下一步覆盖 Hint（pair=none 分支），读取失败的
		// 具体原因由 rules_error 承载；这里断言降级信息确实可见，而不是断言它藏在 Hint。
		if result.Hint == "" {
			t.Fatal("降级时 hint 不能为空（至少要给下一步）")
		}
	})

	t.Run("根通道缺失", func(t *testing.T) {
		env := newP1FaultEnv()
		runtime := wafop.New(wafop.Options{Env: env.environment()})

		raw, perr := runtime.Call("waf.l7.p1Status", []byte(`{}`))
		if perr != nil {
			t.Fatalf("缺通道时 status 不得报协议错误：%+v", perr)
		}
		result := decodeP1Status(t, raw)
		if result.ErrorCode != wafop.CodeNeedRoot {
			t.Fatalf("error_code = %q，期望 %s", result.ErrorCode, wafop.CodeNeedRoot)
		}
		if result.Available || result.Enabled {
			t.Fatalf("缺通道时不得报告可用/已生效：%+v", result)
		}
		if !strings.Contains(result.Summary, "缺少 root-action 通道") {
			t.Fatalf("summary 应说明缺通道：%q", result.Summary)
		}
	})
}

// TestP1L7FaultSanityNoFault 是故障套件自身的反证：无故障时 P1 / L7 启用必须成功。
// 否则「把启用逻辑改成永远失败」也能让上面的失败断言全绿，故障套件就失去意义。
func TestP1L7FaultSanityNoFault(t *testing.T) {
	t.Run("P1-启用成功", func(t *testing.T) {
		env := newP1FaultEnv()
		channel := newP1FaultChannel(env)
		runtime := newP1FaultRuntime(env, channel)

		raw, perr := runtime.Call("waf.l7.p1Enable", []byte(p1EnableParams))
		if perr != nil {
			t.Fatalf("无故障时 P1 启用失败：%+v", perr)
		}
		var result wafop.P1ApplyResult
		if err := unmarshalResult(raw, &result); err != nil {
			t.Fatalf("P1 结果解码失败：%v", err)
		}
		if !result.Applied || !result.Enabled || !result.Verified || !result.ConfigValid || result.Reverted {
			t.Fatalf("P1 成功路径字段不对：%+v", result)
		}
		if result.Pair != wafop.P1PairBoth {
			t.Fatalf("pair = %q，期望 both", result.Pair)
		}
		requireFileContent(t, env, wafop.P1MapsPath, channel.writes[0])
		if !strings.Contains(string(env.files[wafop.P1MapsPath]), wafop.P1MapsMarker) ||
			!strings.Contains(string(env.files[wafop.P1ServerPath]), wafop.P1ServerMarker) {
			t.Fatal("两文件都应含各自 marker")
		}
	})

	t.Run("L7-启用成功", func(t *testing.T) {
		env := newP1FaultEnv()
		channel := newP1FaultChannel(env)
		channel.dump = l7FaultDump()
		runtime := newP1FaultRuntime(env, channel)

		raw, perr := runtime.Call("waf.l7.enable", []byte(`{"rate":20,"burst":10,"confirm":true}`))
		if perr != nil {
			t.Fatalf("无故障时 L7 启用失败：%+v", perr)
		}
		var result wafop.L7ApplyResult
		if err := unmarshalResult(raw, &result); err != nil {
			t.Fatalf("L7 结果解码失败：%v", err)
		}
		if !result.Applied || !result.Verified || !result.Enabled || result.RolledBack {
			t.Fatalf("L7 成功路径字段不对：%+v", result)
		}
		if !strings.Contains(string(env.files[wafop.L7FragmentPath]), wafop.L7Marker) {
			t.Fatal("CC 片段未落盘或缺少 marker")
		}
	})
}
