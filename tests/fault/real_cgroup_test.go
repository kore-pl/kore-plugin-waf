//go:build linux

package fault

// 真实 cgroup 内存软限用例（替代旧的硬限 OOM 用例）。
//
// 资源红线是目标，不是斩杀线：不在 systemd-run 瞬时 scope 里施加 MemoryMax 让内核
// OOM SIGKILL 替身，而是在当前进程所属 cgroup 的可写祖先上建委派子树（公共基础设施
// 见 cgroup_softlimit_test.go），memory.max / memory.swap.max 显式钉在 max，只写
// memory.high 软限。替换替身在 -t 阶段真实触碰约 8 MiB，触发高水位节流（回收 / 背压）
// 而不是被内核杀死；观测到高水位后放宽软限，生产 waf.l7.p1Enable 正常走完四道门成功。
//
// 断言内核事实：memory.events high ≥ 1、oom = oom_kill = 0；替身存活并正常退出；
// 生产启用成功且两份片段落盘为启用后的内容。真实注入仍由 KORE_REAL_FAULT=1 门控。

import (
	"bytes"
	"os"
	"testing"

	"github.com/pengtang1024/kore-plugin-waf/internal/wafop"
)

// TestRealCgroupMemoryHighThrottle 真实 cgroup 内存软限：委派子树内先收紧 memory.high，
// 替身 -t 越过软限触发节流后放开，生产启用照常成功。
func TestRealCgroupMemoryHighThrottle(t *testing.T) {
	requireRealFault(t)
	cgroupDir := createFaultCgroup(t, "waf-nginx")

	env := newRealFaultEnv(t)
	oldMaps, oldServer := p1OldFragments(t)
	env.setFile(t, wafop.P1MapsPath, oldMaps)
	env.setFile(t, wafop.P1ServerPath, oldServer)

	channel := newRealFaultChannel(t, env)
	channel.cgroupDir = cgroupDir
	channel.throttleFirstTest = true
	runtime := wafop.New(wafop.Options{Env: env.environment(), L7: channel.channel()})

	// 软限节流不是斩杀：生产启用应正常完成，不靠 OOM 制造失败。
	raw, perr := runtime.Call("waf.l7.p1Enable", []byte(p1EnableParams))
	if perr != nil {
		t.Fatalf("软限节流下生产启用应成功，实际返回错误 %s：%s", perr.Code, perr.Message)
	}
	var result wafop.P1ApplyResult
	if err := unmarshalResult(raw, &result); err != nil {
		t.Fatalf("P1 成功结果解码失败：%v（%s）", err, raw)
	}
	if !result.Applied || !result.Enabled || !result.Verified || !result.ConfigValid || result.Reverted {
		t.Fatalf("软限下 P1 成功结果字段不对：%+v", result)
	}
	if result.Pair != wafop.P1PairBoth {
		t.Fatalf("pair = %q，期望 both", result.Pair)
	}

	// 两文件确实是启用后的内容（含各自 marker），不是操作前的旧片段。
	requireRealMarker(t, env, wafop.P1MapsPath, wafop.P1MapsMarker)
	requireRealMarker(t, env, wafop.P1ServerPath, wafop.P1ServerMarker)

	// 内核事实：软限真的触发（节流 / 回收），但没有任何 OOM 斩杀。
	events := channel.throttleEvents
	if events.High < 1 {
		t.Fatalf("memory.events high=%d，期望 ≥1（软限未触发，用例没有验证到节流）\n%s", events.High, events.raw)
	}
	if events.OOM != 0 || events.OOMKill != 0 {
		t.Fatalf("软限期间出现 OOM 事件（违反资源红线）：oom=%d oom_kill=%d\n%s",
			events.OOM, events.OOMKill, events.raw)
	}
	// 替身已正常退出：子树内不留进程。
	if pids := cgroupPids(cgroupDir); len(pids) != 0 {
		t.Fatalf("启用结束后委派子树仍有残留进程：%v", pids)
	}
	t.Logf("软限节流证据：memory.high=%s high=%d（节流次数）oom=%d oom_kill=%d；生产启用成功，pair=%s",
		readTrimmed(t, cgroupDir+"/memory.high"), events.High, events.OOM, events.OOMKill, result.Pair)
}

// requireRealMarker 断言真实文件存在且含指定 marker（启用后的内容，而非旧片段）。
func requireRealMarker(t *testing.T, env *realFaultEnv, path, marker string) {
	t.Helper()
	content, err := os.ReadFile(env.realPath(path))
	if err != nil {
		t.Fatalf("读取真实片段 %s 失败：%v", path, err)
	}
	if !bytes.Contains(content, []byte(marker)) {
		t.Fatalf("片段 %s 未含 marker %q（不是启用后的内容）：\n%s", path, marker, content)
	}
}

// readTrimmed 读取小文本文件并去空白（失败返回空串，仅用于日志）。
func readTrimmed(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(bytes.TrimSpace(data))
}
