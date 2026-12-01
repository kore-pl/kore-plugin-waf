//go:build linux

package fault

import (
	"os/exec"
	"syscall"
	"testing"

	"github.com/pengtang1024/kore-plugin-waf/internal/wafop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestRealKill9NginxTestRollback 真实 SIGKILL：启动 nginx 替身进程，等它进入运行态后
// 用 kill -9（SIGKILL）终止，root-action runner 返回原生 "signal: killed"。
// 断言 P1 启用第 2 道门 E_UPSTREAM、两文件逐字回滚、回滚后 -t 复核通过、绝不 reload。
func TestRealKill9NginxTestRollback(t *testing.T) {
	requireRealFault(t)
	if _, err := exec.LookPath("sh"); err != nil {
		skipRealFault(t, "不可用环境：PATH 中无 sh（"+err.Error()+"），无法启动 nginx 替身并 kill -9；复现命令 `sh -c 'exec sleep 30'` + `kill -9 <pid>`")
	}

	env := newRealFaultEnv(t)
	oldMaps, oldServer := p1OldFragments(t)
	env.setFile(t, wafop.P1MapsPath, oldMaps)
	env.setFile(t, wafop.P1ServerPath, oldServer)

	channel := newRealFaultChannel(t, env)
	channel.killFirstTest = true
	runtime := wafop.New(wafop.Options{Env: env.environment(), L7: channel.channel()})

	raw, perr := runtime.Call("waf.l7.p1Enable", []byte(p1EnableParams))
	if perr == nil {
		t.Fatalf("真实 SIGKILL 注入后应失败，实际成功：%s", raw)
	}
	if raw != nil {
		t.Fatalf("失败时不得返回结果体：%s", raw)
	}

	requireRealFailure(t, perr, pluginapi.E_UPSTREAM,
		[]string{"nginx -t 未通过", "signal: killed"}, env, oldMaps, oldServer, channel)

	// 证据：真正被 kill -9 终止的是 nginx 替身的真实子进程。
	if channel.killPID <= 0 {
		t.Fatal("没有记录到被终止的真实子进程 PID")
	}
	if channel.killSignal != syscall.SIGKILL {
		t.Fatalf("子进程终止信号 = %v，期望 SIGKILL", channel.killSignal)
	}
	if channel.testCalls < 2 {
		t.Fatalf("nginx -t 调用次数 = %d，期望 ≥2（首次真实被杀、回滚后真实复跑通过）", channel.testCalls)
	}
	t.Logf("真实 SIGKILL 证据：真实子进程 pid=%d 终止信号=%v；nginx -t 调用 %d 次；错误=%s",
		channel.killPID, channel.killSignal, channel.testCalls, perr.Message)
}
