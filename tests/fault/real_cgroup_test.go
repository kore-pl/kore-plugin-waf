//go:build linux

package fault

import (
	"syscall"
	"testing"

	"github.com/pengtang1024/kore-plugin-waf/internal/wafop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestRealCgroupOOMRollback 真实 cgroup：用 systemd-run --user --scope -p MemoryMax=32M
// 跑 nginx 替身，替身在限额内申请并触碰 128 MiB，被内核 OOM 以 SIGKILL 杀死。
// 断言 E_UPSTREAM + 可读错误（含 cgroup memory.max 证据）、两文件回滚、不 reload。
func TestRealCgroupOOMRollback(t *testing.T) {
	requireRealFault(t)
	probeRealCgroupOOM(t)

	env := newRealFaultEnv(t)
	oldMaps, oldServer := p1OldFragments(t)
	env.setFile(t, wafop.P1MapsPath, oldMaps)
	env.setFile(t, wafop.P1ServerPath, oldServer)

	channel := newRealFaultChannel(t, env)
	channel.oomFirstTest = true
	runtime := wafop.New(wafop.Options{Env: env.environment(), L7: channel.channel()})

	raw, perr := runtime.Call("waf.l7.p1Enable", []byte(p1EnableParams))
	if perr == nil {
		t.Fatalf("真实 cgroup OOM 注入后应失败，实际成功：%s", raw)
	}
	if raw != nil {
		t.Fatalf("失败时不得返回结果体：%s", raw)
	}

	requireRealFailure(t, perr, pluginapi.E_UPSTREAM,
		[]string{"nginx -t 未通过", "cgroup OOM", "SIGKILL", "memory.max=" + realCgroupMaxBytes},
		env, oldMaps, oldServer, channel)

	// 证据：替身真实死于 SIGKILL，且它所在的 scope 确实被限制在 32 MiB 且禁用 swap。
	if channel.oomSignal != syscall.SIGKILL {
		t.Fatalf("替身终止信号 = %v，期望 SIGKILL", channel.oomSignal)
	}
	if channel.oomMax != realCgroupMaxBytes {
		t.Fatalf("scope memory.max = %q，期望 %q（输出：%s）", channel.oomMax, realCgroupMaxBytes, channel.oomOutput)
	}
	if channel.oomSwap != "0" {
		t.Fatalf("scope memory.swap.max = %q，期望 0（输出：%s）", channel.oomSwap, channel.oomOutput)
	}
	t.Logf("真实 cgroup OOM 证据：终止信号=%v memory.max=%s memory.swap.max=%s；错误=%s",
		channel.oomSignal, channel.oomMax, channel.oomSwap, perr.Message)
}
