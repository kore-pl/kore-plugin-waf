// L7（CC 限速）故障语义回归：启用过程中 reload 失败必须把片段还原为操作前的
// 旧内容（而不是留下半生效的新片段），并如实报告 rolled_back。
package fault

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pengtang1024/kore-plugin-waf/internal/wafop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestL7EnableReloadFaultRestoresPreviousFragment 预置一份旧 CC 片段，启用新片段时
// 注入 reload 失败：断言旧片段被逐字写回、rolled_back=true、只尝试过那一次 reload。
func TestL7EnableReloadFaultRestoresPreviousFragment(t *testing.T) {
	env := newP1FaultEnv()
	previous, err := wafop.RenderL7Fragment(wafop.L7Options{Rate: 5})
	if err != nil {
		t.Fatalf("渲染旧 CC 片段失败：%v", err)
	}
	env.setFile(wafop.L7FragmentPath, previous)

	channel := newP1FaultChannel(env)
	channel.dump = l7FaultDump()
	channel.failFirst[wafop.ActionNginxReload] = 1
	channel.stderrFor[wafop.ActionNginxReload] = "nginx: [error] reload failed"
	runtime := newP1FaultRuntime(env, channel)

	raw, perr := runtime.Call("waf.l7.enable", []byte(`{"rate":20,"burst":10,"status":429,"confirm":true}`))
	if perr == nil {
		t.Fatalf("reload 注入失败后应返回错误，实际成功：%s", raw)
	}
	if raw != nil {
		t.Fatalf("失败时不得返回结果体：%s", raw)
	}
	if perr.Code != pluginapi.E_UPSTREAM {
		t.Fatalf("错误码 = %q，期望 %q（message=%q）", perr.Code, pluginapi.E_UPSTREAM, perr.Message)
	}
	if !strings.Contains(perr.Message, "reload 失败") {
		t.Fatalf("错误信息应说明 reload 失败：%q", perr.Message)
	}

	var detail struct {
		Hint       string   `json:"hint"`
		RolledBack bool     `json:"rolled_back"`
		Steps      []L7Step `json:"steps"`
	}
	if err := json.Unmarshal(perr.Detail, &detail); err != nil {
		t.Fatalf("失败 detail 解码失败：%v（%s）", err, perr.Detail)
	}
	if !detail.RolledBack {
		t.Fatalf("reload 失败后必须回滚成功（rolled_back=true）：%+v", detail.Steps)
	}

	// 片段逐字还原为操作前内容（不是删除、也不是留下新片段）。
	requireFileContent(t, env, wafop.L7FragmentPath, previous)
	if len(channel.writes) != 2 {
		t.Fatalf("受控写次数 = %d，期望 2（先写新片段、回滚写回旧片段）", len(channel.writes))
	}
	if string(channel.writes[0]) == string(previous) {
		t.Fatal("首次写入应是新片段，不能与旧片段相同（否则没测到覆盖再回滚）")
	}
	if string(channel.writes[1]) != string(previous) {
		t.Fatalf("回滚写入的不是旧片段：\n%s", channel.writes[1])
	}
	requireCallTail(t, channel.calls, []string{
		"write:" + wafop.ActionL7ConfWrite + ":" + wafop.L7FragmentName,
		"run:" + wafop.ActionNginxTest,
	})
	requireReloadCount(t, channel, 1)
}

// L7Step 是 wafop.L7Step 的本地别名，避免测试里反复写长包名。
type L7Step = wafop.L7Step
