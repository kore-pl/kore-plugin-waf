//go:build linux

// 真实超时用例：root-action runner 替身是真实子进程 sleep 5，context 100ms 到点后由
// os/exec 杀掉并回收。默认由 KORE_REAL_FAULT=1 门控；环境不具备时 skip 并打印原因。
package fault

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/pengtang1024/kore-plugin-waf/internal/wafop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestRealTimeoutRunnerCleanup 真实超时：sleep 5 子进程在 context 100ms 到点后被
// SIGKILL 并由 Wait 回收。断言 P1 第 2 道门返回 E_UPSTREAM + 超时文案、两文件逐字
// 回滚、回滚后 -t 复核通过、绝不 reload，且子进程确实被清理（不是「只报超时、
// 进程还活着」）。
func TestRealTimeoutRunnerCleanup(t *testing.T) {
	requireRealFault(t)
	if _, err := exec.LookPath("sleep"); err != nil {
		skipRealFault(t, "不可用环境：PATH 中无 sleep（"+err.Error()+"），无法启动真实超时替身；复现命令 `timeout 0.1s sleep 5`")
	}

	env := newRealFaultEnv(t)
	oldMaps, oldServer := p1OldFragments(t)
	env.setFile(t, wafop.P1MapsPath, oldMaps)
	env.setFile(t, wafop.P1ServerPath, oldServer)

	channel := newRealFaultChannel(t, env)
	channel.timeoutFirstTest = true
	channel.timeout = realTimeoutRunnerContext
	runtime := wafop.New(wafop.Options{Env: env.environment(), L7: channel.channel()})

	begin := time.Now()
	raw, perr := runtime.Call("waf.l7.p1Enable", []byte(p1EnableParams))
	totalElapsed := time.Since(begin)
	if perr == nil {
		t.Fatalf("真实 context 超时后应失败，实际成功：%s", raw)
	}
	if raw != nil {
		t.Fatalf("失败时不得返回结果体：%s", raw)
	}

	requireRealFailure(t, perr, pluginapi.E_UPSTREAM,
		[]string{"nginx -t 未通过", "超时", "context deadline exceeded"}, env, oldMaps, oldServer, channel)

	// 证据 1：超时是真实的 context.DeadlineExceeded，子进程由 os/exec 用 SIGKILL 回收。
	if !errors.Is(channel.timeoutCtxErr, context.DeadlineExceeded) {
		t.Fatalf("超时错误 = %v，期望 context.DeadlineExceeded", channel.timeoutCtxErr)
	}
	if channel.timeoutSignal != syscall.SIGKILL {
		t.Fatalf("替身子进程终止信号 = %v，期望 SIGKILL", channel.timeoutSignal)
	}
	if channel.timeoutElapsed < realTimeoutRunnerContext {
		t.Fatalf("子进程存活 %s，短于 context 上限 %s，超时未被真正触发",
			channel.timeoutElapsed, realTimeoutRunnerContext)
	}
	if channel.timeoutElapsed >= realTimeoutRunnerSleep || totalElapsed >= realTimeoutRunnerSleep {
		t.Fatalf("子进程存活 %s（整条启用链路 %s）未在 sleep %s 之前结束，说明等到的不是 context 超时",
			channel.timeoutElapsed, totalElapsed, realTimeoutRunnerSleep)
	}
	// 证据 2：子进程已被回收 —— Wait 之后 PID 不再存活（ESRCH）。
	if channel.timeoutPID <= 0 {
		t.Fatal("没有记录到真实替身子进程 PID")
	}
	if err := syscall.Kill(channel.timeoutPID, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("替身子进程 pid=%d 未被清理（kill(pid,0)=%v，期望 ESRCH）", channel.timeoutPID, err)
	}
	if channel.testCalls < 2 {
		t.Fatalf("nginx -t 调用次数 = %d，期望 ≥2（首次真实超时、回滚后真实复跑通过）",
			channel.testCalls)
	}
	t.Logf("真实超时证据：pid=%d 存活 %s 后收到 %v（context.DeadlineExceeded）；kill(pid,0)=ESRCH；nginx -t 调用 %d 次；错误=%s",
		channel.timeoutPID, channel.timeoutElapsed, channel.timeoutSignal, channel.testCalls, perr.Message)
}
