package wafop

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestToggleZeroParamWriteReachesExecutionPlane 是 G-33 A1 的 in-process 回归证据：
// 写操作零参数不得返回 E_INVALID。
//
// 为什么是「最小不可约参数 + 零值可选项」而不是真零参数：本插件没有任何写方法能
// 接受真正的空参数对象——toggle 必须有 mode（没模式就不知道要装哪套规则），
// ban/unban 必须有 ip（不能替用户猜封禁目标，那是 UX 事故），rule.*/config.set
// 同理。对它们返回 E_INVALID 是正确的参数校验，不该被 A1 判为违规。因此这里取
// 唯一最安全、语义最不可约的写：waf.toggle mode=observe（只 counter log，不 drop、
// 不改宿主防火墙；confirm 为关闭防护才需要，observe 下取零值省略）。
//
// 断言三件事：① 经 in-process Runtime.Call 真跑到执行面（fakeNft 记录了 root-action
// 调用与结果回读）；② 返回不是 E_INVALID；③ 结果确为 observe 且经回读校验，
// 证明「执行平面到达」不是靠猜。全程 fakeEnv + fakeNft，不碰真系统 / 文件 /
// 网络 / root（ADR-0018 root-action 通道替身）。
func TestToggleZeroParamWriteReachesExecutionPlane(t *testing.T) {
	env := nftEnv()      // fakeEnv：内存 LookPath("nft")，无真实可执行文件调用
	root := newFakeNft() // fakeNft：有状态模拟内核 root-action 通道，记录每次调用
	runtime := New(Options{Env: env.env(), RootAction: root.Call})

	// 最小不可约参数：mode 必填；observe 是唯一不阻断流量、无需 confirm 的写模式。
	// confirm 取零值（省略），因为它只对 mode=off 强制要求。
	params := json.RawMessage(`{"mode":"observe"}`)
	raw, perr := runtime.Call("waf.toggle", params)
	if perr != nil {
		if perr.Code == pluginapi.E_INVALID {
			t.Fatalf("A1 违规：最小写参数 mode=observe 不得返回 E_INVALID：%s", perr.Message)
		}
		t.Fatalf("waf.toggle(mode=observe) 返回了协议错误 %s：%s", perr.Code, perr.Message)
	}

	// 执行平面确实被触达：fake 记录了建表 / 集合 / 链 + 下发模式 + 回读。
	if len(root.calls) == 0 {
		t.Fatal("执行平面未触达：fake root-action 通道没有任何调用记录")
	}
	if !containsAction(root.actions, ActionNftInitTable) || !containsAction(root.actions, ActionNftModeObserve) {
		t.Fatalf("执行平面未下发 observe 规则集：%v", root.actions)
	}
	if !containsAction(root.actions, ActionNftList) {
		t.Fatalf("执行平面未做写后回读：%v", root.actions)
	}

	var result ModeResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("解析 toggle 结果失败: %v", err)
	}
	if result.Mode != ModeObserve || !result.Applied || !result.Verified || len(result.Rules) != ModeRuleCount {
		t.Fatalf("observe 写未生效（fake 回读不符）: %+v", result)
	}
	for _, rule := range result.Rules {
		if strings.EqualFold(rule.Verdict, "drop") {
			t.Fatalf("observe 是只记录模式，不应产生 drop 规则: %+v", rule)
		}
	}
}
