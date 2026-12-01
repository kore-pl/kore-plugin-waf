//go:build linux

// 真实故障用例的公共夹具：真实子进程（nginx 替身脚本）、真实文件系统写入、
// 真实 cgroup 限额。默认由 KORE_REAL_FAULT=1 门控；环境不具备时 skip 并打印
// 可复现命令与原始输出，不把 skip 当成通过。
package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pengtang1024/kore-plugin-waf/internal/wafop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

const (
	// realFaultGate 是真实故障套件的环境门控；只有值为 "1" 时才真正注入。
	realFaultGate = "KORE_REAL_FAULT"

	// realCgroupMemoryMax 是真实 cgroup 用例的 MemoryMax（32 MiB）。
	realCgroupMemoryMax = "32M"
	// realCgroupMaxBytes 是 32 MiB 对应的 memory.max 字节数（用于核对限额确已生效）。
	realCgroupMaxBytes = "33554432"

	// realTimeoutRunnerContext / realTimeoutRunnerSleep 是真实超时用例的参数量：
	// 子进程 sleep 5 充当 root-action runner，context 100ms 到点由 os/exec 杀进程并回收。
	realTimeoutRunnerContext = 100 * time.Millisecond
	realTimeoutRunnerSleep   = 5 * time.Second
)

// fakeNginxScript 是 nginx 替身：真实可执行脚本，只实现 P1 用到的 -t / -T / -s。
//
//   - 普通 -t：打印成功并退出 0（回滚后的复核走这条真实路径）；
//   - FAKE_NGINX_KILL_READY：写就绪文件后 exec sleep，等待外部 kill -9；
//   - FAKE_NGINX_OOM：先打印自身 cgroup 的 memory.max / memory.swap.max，
//     再 exec python3 申请并触碰 128 MiB，用于真实 cgroup OOM。
const fakeNginxScript = `#!/bin/sh
case "$1" in
  -t)
    if [ -n "${FAKE_NGINX_KILL_READY:-}" ]; then
      : > "$FAKE_NGINX_KILL_READY"
      exec sleep 30
    fi
    if [ -n "${FAKE_NGINX_OOM:-}" ]; then
      CG="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"
      echo "fake-nginx cgroup memory.max=$(cat "$CG/memory.max") memory.swap.max=$(cat "$CG/memory.swap.max")"
      exec python3 -c 'x=bytearray(134217728)
for i in range(0,len(x),4096): x[i]=1
print("survived")'
    fi
    echo "nginx: configuration file /etc/nginx/nginx.conf test is successful"
    exit 0
    ;;
  -T)
    if [ -n "${FAKE_NGINX_DUMP:-}" ] && [ -f "$FAKE_NGINX_DUMP" ]; then
      cat "$FAKE_NGINX_DUMP"
      exit 0
    fi
    echo "nginx: [emerg] no dump configured" >&2
    exit 1
    ;;
  -s)
    exit 0
    ;;
esac
exit 0
`

// requireRealFault 检查门控；未开启时 skip 并打印原因（默认 go test 只跑非真实用例）。
func requireRealFault(t *testing.T) {
	t.Helper()
	if os.Getenv(realFaultGate) == "1" {
		return
	}
	skipRealFault(t, fmt.Sprintf(
		"环境门控未开启：只有 %s=1 才运行真实故障用例；当前 %s=%q（默认 go test 不碰真实进程/真实 cgroup）",
		realFaultGate, realFaultGate, os.Getenv(realFaultGate)))
}

// skipRealFault 打印 skip 原因（含可复现命令与原文）并跳过当前用例。
func skipRealFault(t *testing.T, reason string) {
	t.Helper()
	fmt.Printf("[SKIP] %s: %s\n", t.Name(), reason)
	t.Skip(reason)
}

// realFaultEnv 是真实落盘环境：把 wafop 的逻辑路径映射到 t.TempDir() 下的真实文件。
type realFaultEnv struct {
	root    string
	confDir string
	script  string
	dump    string
	paths   map[string]string
}

// newRealFaultEnv 创建「真实文件系统 + nginx 替身脚本」的环境。
func newRealFaultEnv(t *testing.T) *realFaultEnv {
	t.Helper()
	root := t.TempDir()
	confDir := filepath.Join(root, "etc", "nginx", "conf.d")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatalf("创建真实片段目录失败：%v", err)
	}
	script := filepath.Join(root, "fake-nginx.sh")
	if err := os.WriteFile(script, []byte(fakeNginxScript), 0o755); err != nil {
		t.Fatalf("写入 nginx 替身脚本失败：%v", err)
	}
	dump := filepath.Join(root, "nginx-T.conf")
	if err := os.WriteFile(dump, []byte(p1FaultDump(1, 1, 1, true, true)), 0o644); err != nil {
		t.Fatalf("写入 nginx -T 替身输出失败：%v", err)
	}
	return &realFaultEnv{
		root:    root,
		confDir: confDir,
		script:  script,
		dump:    dump,
		paths: map[string]string{
			wafop.P1MapsPath:     filepath.Join(confDir, wafop.P1MapsFileName),
			wafop.P1ServerPath:   filepath.Join(confDir, wafop.P1ServerFileName),
			wafop.L7FragmentPath: filepath.Join(confDir, wafop.L7FragmentName),
		},
	}
}

// realPath 把逻辑路径映射到临时目录下的真实路径；未映射的路径返回不存在的占位。
func (e *realFaultEnv) realPath(path string) string {
	if mapped, ok := e.paths[path]; ok {
		return mapped
	}
	return filepath.Join(e.root, "unmapped", filepath.Base(path))
}

// environment 返回接真实文件系统的 wafop 环境。
func (e *realFaultEnv) environment() wafop.Environment {
	return wafop.Environment{
		Stat: func(path string) (wafop.FileMeta, error) {
			info, err := os.Stat(e.realPath(path))
			if err != nil {
				return wafop.FileMeta{}, err
			}
			return wafop.FileMeta{Path: path, IsDir: info.IsDir(), Size: info.Size(), Mode: info.Mode()}, nil
		},
		ReadDir: func(string) ([]wafop.DirEntry, error) { return nil, fs.ErrNotExist },
		ReadFile: func(path string) ([]byte, error) {
			return os.ReadFile(e.realPath(path))
		},
		Tail: func(string, int64) ([]byte, bool, error) { return nil, false, fs.ErrNotExist },
		LookPath: func(name string) (string, bool) {
			if name == "nginx" {
				return e.script, true
			}
			return "", false
		},
		Run: func(string, ...string) (wafop.CommandResult, error) {
			return wafop.CommandResult{ExitCode: 127}, nil
		},
		Euid: os.Geteuid,
		Now:  time.Now,
	}
}

// setFile 在真实临时目录里预置一份片段（操作前内容）。
func (e *realFaultEnv) setFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(e.realPath(path), content, 0o644); err != nil {
		t.Fatalf("预置真实片段 %s 失败：%v", path, err)
	}
}

// realFaultChannel 是 P1 的宿主动作通道：动作落到真实子进程，受控写落到真实文件。
type realFaultChannel struct {
	env *realFaultEnv
	t   *testing.T

	calls  []string
	writes [][]byte

	// 三类真实故障的开关（只影响第一次对应动作；回滚复核走真实成功路径）。
	killFirstTest bool
	oomFirstTest  bool
	enospcServer  bool

	// 真实超时：第一次 nginx -t 换成「真实子进程 sleep 5 + context 上限」。
	timeoutFirstTest bool
	timeout          time.Duration

	testCalls int

	killPID    int
	killSignal syscall.Signal
	oomSignal  syscall.Signal
	oomOutput  string
	oomMax     string
	oomSwap    string

	enospcAttempted bool
	enospcDone      bool
	enospcErr       error

	timeoutPID     int
	timeoutSignal  syscall.Signal
	timeoutElapsed time.Duration
	timeoutCtxErr  error
}

// newRealFaultChannel 构造接在真实环境上的通道。
func newRealFaultChannel(t *testing.T, env *realFaultEnv) *realFaultChannel {
	return &realFaultChannel{env: env, t: t}
}

// channel 返回注入 Runtime 的宿主通道。
func (c *realFaultChannel) channel() wafop.L7Channel {
	return wafop.L7Channel{Run: c.run, Write: c.write, Delete: c.delete}
}

// run 模拟内核 root-action 的执行面：nginx 动作是真子进程。
func (c *realFaultChannel) run(actionID string, _ []string) (wafop.RootActionOutput, error) {
	c.calls = append(c.calls, "run:"+actionID)
	switch actionID {
	case wafop.ActionNginxTest:
		c.testCalls++
		if c.killFirstTest && c.testCalls == 1 {
			return c.runKilledTest()
		}
		if c.oomFirstTest && c.testCalls == 1 {
			return c.runOOMTest()
		}
		if c.timeoutFirstTest && c.testCalls == 1 {
			return c.runTimeoutTest()
		}
		return c.execFakeNginx("-t")
	case wafop.ActionNginxDump:
		return c.execFakeNginx("-T")
	case wafop.ActionNginxReload:
		return c.execFakeNginx("-s", "reload")
	default:
		return wafop.RootActionOutput{ExitCode: 0}, nil
	}
}

// execFakeNginx 启动真实替身脚本；非零退出按 root-action 语义作为结果返回。
func (c *realFaultChannel) execFakeNginx(args ...string) (wafop.RootActionOutput, error) {
	cmd := exec.Command(c.env.script, args...)
	cmd.Env = append(os.Environ(), "FAKE_NGINX_DUMP="+c.env.dump)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return wafop.RootActionOutput{ExitCode: 0, Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return wafop.RootActionOutput{
			ExitCode: exitErr.ExitCode(), Stdout: stdout.Bytes(), Stderr: stderr.Bytes(),
		}, nil
	}
	return wafop.RootActionOutput{ExitCode: -1}, fmt.Errorf("启动 nginx 替身失败（命令：%s）：%w", cmd.String(), err)
}

// runTimeoutTest 用真实子进程 sleep 5 充当 root-action runner：context 到点后由
// os/exec 杀进程并 Wait 回收（ADR-0049：超时由 runner 自己回收进程组），再按内核
// 提权动作超时的错误契约返回 E_UPSTREAM。超时来自真实的 context.DeadlineExceeded，
// 不是进程内故障旗标。
func (c *realFaultChannel) runTimeoutTest() (wafop.RootActionOutput, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sleep", fmt.Sprintf("%d", int(realTimeoutRunnerSleep/time.Second)))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return wafop.RootActionOutput{ExitCode: -1},
			fmt.Errorf("启动真实超时替身失败（命令：%s）：%w", cmd.String(), err)
	}
	c.timeoutPID = cmd.Process.Pid
	waitErr := cmd.Wait()
	c.timeoutElapsed = time.Since(start)
	if waitErr == nil {
		return wafop.RootActionOutput{ExitCode: 0, Stdout: stdout.Bytes()},
			errors.New("sleep 5 在 context 超时前自行退出，无法证明真实超时")
	}
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return wafop.RootActionOutput{ExitCode: -1, Stderr: stderr.Bytes()},
			fmt.Errorf("替身子进程先于 context 退出（ctx=%v，err=%v）", ctx.Err(), waitErr)
	}
	c.timeoutCtxErr = ctx.Err()
	if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		c.timeoutSignal = status.Signal()
	}
	message := fmt.Sprintf("提权动作超时（%s），已 kill 整个进程组：%v", c.timeout, ctx.Err())
	return wafop.RootActionOutput{ExitCode: -1, Stderr: []byte(message)},
		&wafop.ChannelError{Code: pluginapi.E_UPSTREAM, Message: message,
			Hint: "缩短操作范围或调大 timeout_s（≤300）后重试"}
}

// runKilledTest 启动真实替身进程，等它进入 sleep 后用 SIGKILL（kill -9）终止；
// 返回 Wait 的原生错误（"signal: killed"），模拟 root-action runner 被信号杀死。
func (c *realFaultChannel) runKilledTest() (wafop.RootActionOutput, error) {
	ready := filepath.Join(c.env.root, "nginx-ready")
	cmd := exec.Command(c.env.script, "-t")
	cmd.Env = append(os.Environ(), "FAKE_NGINX_KILL_READY="+ready)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return wafop.RootActionOutput{ExitCode: -1}, fmt.Errorf("启动 nginx 替身失败（命令：%s）：%w", cmd.String(), err)
	}
	if err := waitForFile(ready, 5*time.Second); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return wafop.RootActionOutput{ExitCode: -1}, fmt.Errorf("nginx 替身未就绪（命令：%s）：%w", cmd.String(), err)
	}
	c.killPID = cmd.Process.Pid
	if err := syscall.Kill(c.killPID, syscall.SIGKILL); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return wafop.RootActionOutput{ExitCode: -1}, fmt.Errorf("kill -9 失败（pid=%d）：%w", c.killPID, err)
	}
	waitErr := cmd.Wait()
	if waitErr == nil {
		return wafop.RootActionOutput{ExitCode: 0}, errors.New("nginx 替身被 kill -9 后仍正常退出")
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		return wafop.RootActionOutput{ExitCode: -1}, fmt.Errorf("等待被杀进程失败：%w", waitErr)
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		return wafop.RootActionOutput{ExitCode: -1}, fmt.Errorf("nginx 替身未死于 SIGKILL：%v", waitErr)
	}
	c.killSignal = status.Signal()
	return wafop.RootActionOutput{ExitCode: -1, Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}, waitErr
}

// runOOMTest 用 systemd-run --user --scope -p MemoryMax=32M 跑替身；替身申请 128 MiB，
// 被 cgroup OOM 用 SIGKILL 杀死。返回带 memory.max 证据的可读错误。
func (c *realFaultChannel) runOOMTest() (wafop.RootActionOutput, error) {
	// 统一命名 + 登记收尾：scope 可预测、可枚举，跑完不留 failed 记账。
	// 断言口径完全不变——仍只看替身是否被内核 OOM SIGKILL 且返回可读错误。
	unit := newFaultScopeUnit("real-oom")
	registerFaultScopeCleanup(c.t, unit)
	args := []string{
		"--user", "--quiet", "--scope", "--collect",
		"-p", "MemoryMax=" + realCgroupMemoryMax,
		"-p", "MemorySwapMax=0",
		"--unit=" + unit,
		c.env.script, "-t",
	}
	cmd := exec.Command("systemd-run", args...)
	cmd.Env = append(os.Environ(), "FAKE_NGINX_OOM=1")
	out, err := cmd.CombinedOutput()
	c.oomOutput = string(out)
	c.oomMax = cgroupValue(c.oomOutput, "memory.max")
	c.oomSwap = cgroupValue(c.oomOutput, "memory.swap.max")
	command := "systemd-run " + strings.Join(args, " ")
	if err == nil {
		return wafop.RootActionOutput{ExitCode: 0, Stdout: out}, fmt.Errorf(
			"cgroup OOM 未触发：替身进程正常退出（命令：%s；输出：%s）", command, lastNonEmptyLine(c.oomOutput))
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return wafop.RootActionOutput{ExitCode: -1}, fmt.Errorf(
			"无法执行 systemd-run（命令：%s）：%w；输出：%s", command, err, lastNonEmptyLine(c.oomOutput))
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		return wafop.RootActionOutput{ExitCode: exitErr.ExitCode(), Stdout: out}, fmt.Errorf(
			"cgroup 限额进程未死于 SIGKILL（命令：%s；状态：%v；输出：%s）",
			command, err, lastNonEmptyLine(c.oomOutput))
	}
	c.oomSignal = status.Signal()
	return wafop.RootActionOutput{ExitCode: 137, Stderr: out}, fmt.Errorf(
		"nginx -t 进程被 cgroup OOM 杀死（SIGKILL；memory.max=%s memory.swap.max=%s；命令：%s；输出：%s）",
		valueOrUnknown(c.oomMax), valueOrUnknown(c.oomSwap), command, lastNonEmptyLine(c.oomOutput))
}

// write 模拟受控写：真实 tmp 文件 + rename；ENOSPC 用例把正文写到 /dev/full，
// 由内核返回真实 ENOSPC，且不触碰目标片段（不会留下半写文件）。
func (c *realFaultChannel) write(actionID, name string, content []byte) error {
	c.calls = append(c.calls, "write:"+actionID+":"+name)
	c.writes = append(c.writes, append([]byte{}, content...))
	if c.enospcServer && name == wafop.P1ServerFileName && !c.enospcDone {
		c.enospcDone = true
		c.enospcAttempted = true
		c.enospcErr = os.WriteFile("/dev/full", content, 0o644)
		return c.enospcErr
	}
	dest := filepath.Join(c.env.confDir, name)
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// delete 模拟受控删除。
func (c *realFaultChannel) delete(actionID, name string) error {
	c.calls = append(c.calls, "delete:"+actionID+":"+name)
	err := os.Remove(filepath.Join(c.env.confDir, name))
	if err == nil {
		return nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return &wafop.ChannelError{Code: pluginapi.E_NOTFOUND, Message: "片段不存在"}
	}
	return err
}

// waitForFile 等待真实进程写出的就绪文件。
func waitForFile(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("等待 %s 超时（%s）", path, timeout)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// probeRealENOSPC 确认 /dev/full 存在且内核对写入返回 ENOSPC；否则 skip 并打印命令与原文。
func probeRealENOSPC(t *testing.T) {
	t.Helper()
	const command = "dd if=/dev/zero of=/dev/full bs=1 count=1"
	if _, err := os.Stat("/dev/full"); err != nil {
		skipRealFault(t, fmt.Sprintf("不可用环境：/dev/full 不存在（%v）；复现命令 `%s`", err, command))
	}
	err := os.WriteFile("/dev/full", []byte("kore-waf-real-enospc-probe"), 0o644)
	if err != nil && errors.Is(err, syscall.ENOSPC) {
		return
	}
	out, runErr := exec.Command("dd", "if=/dev/zero", "of=/dev/full", "bs=1", "count=1").CombinedOutput()
	skipRealFault(t, fmt.Sprintf(
		"不可用环境：写 /dev/full 未返回 ENOSPC（err=%v）；复现命令 `%s`（退出 %v，原文：%s）",
		err, command, runErr, strings.TrimSpace(string(out))))
}

// probeRealCgroupOOM 确认 user scope 能应用 MemoryMax=32M 且关闭 swap；否则 skip 并打印命令与原文。
func probeRealCgroupOOM(t *testing.T) {
	t.Helper()
	for _, bin := range []string{"systemd-run", "python3", "sh"} {
		if _, err := exec.LookPath(bin); err != nil {
			skipRealFault(t, fmt.Sprintf(
				"不可用环境：PATH 中无 %s（%v）；复现命令 `systemd-run --user --scope --collect -p MemoryMax=32M -p MemorySwapMax=0 sh -c 'cat /sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/memory.max'`",
				bin, err))
		}
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		skipRealFault(t, fmt.Sprintf("不可用环境：未挂载 cgroup v2（%v）；复现命令 `stat /sys/fs/cgroup/cgroup.controllers`", err))
	}
	unit := newFaultScopeUnit("real-probe")
	registerFaultScopeCleanup(t, unit)
	args := []string{
		"--user", "--quiet", "--scope", "--collect",
		"-p", "MemoryMax=" + realCgroupMemoryMax,
		"-p", "MemorySwapMax=0",
		"--unit=" + unit,
		"sh", "-c", `CG="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)"; printf 'memory.max=%s\n' "$(cat "$CG/memory.max")"; printf 'memory.swap.max=%s\n' "$(cat "$CG/memory.swap.max")"`,
	}
	out, err := exec.Command("systemd-run", args...).CombinedOutput()
	command := "systemd-run " + strings.Join(args, " ")
	if err != nil {
		skipRealFault(t, fmt.Sprintf(
			"不可用环境：systemd-run --user --scope 启动失败（命令：`%s`；退出：%v；原文：%s）",
			command, err, strings.TrimSpace(string(out))))
	}
	max := cgroupValue(string(out), "memory.max")
	swap := cgroupValue(string(out), "memory.swap.max")
	if max != realCgroupMaxBytes || swap != "0" {
		skipRealFault(t, fmt.Sprintf(
			"不可用环境：cgroup 限额未按预期生效（命令：`%s`；memory.max=%q memory.swap.max=%q；原文：%s）",
			command, max, swap, strings.TrimSpace(string(out))))
	}
}

// requireRealFailure 断言 P1 失败的三字段 / 回滚 / 不 reload / 无半写，并核对两文件逐字还原。
func requireRealFailure(t *testing.T, perr *pluginapi.Error, wantCode string, wantMessage []string,
	env *realFaultEnv, oldMaps, oldServer []byte, channel *realFaultChannel) p1FailureDetail {
	t.Helper()
	if perr == nil {
		t.Fatal("真实故障注入后应返回协议错误，实际成功")
	}
	if perr.Code != wantCode {
		t.Fatalf("错误码 = %q，期望 %q（message=%q）", perr.Code, wantCode, perr.Message)
	}
	for _, want := range wantMessage {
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
	requireRealFileContent(t, env, wafop.P1MapsPath, oldMaps)
	requireRealFileContent(t, env, wafop.P1ServerPath, oldServer)
	if count := reloadCount(channel); count != 0 {
		t.Fatalf("失败路径不得 reload，实际尝试 %d 次：%v", count, channel.calls)
	}
	requireNoTmpResidue(t, env.confDir)
	requireRealCallTail(t, channel.calls, []string{
		"write:" + wafop.ActionP1ServerWrite + ":" + wafop.P1ServerFileName,
		"write:" + wafop.ActionP1MapsWrite + ":" + wafop.P1MapsFileName,
		"run:" + wafop.ActionNginxTest,
	})
	return detail
}

// requireRealFileContent 断言真实文件存在且内容逐字等于期望。
func requireRealFileContent(t *testing.T, env *realFaultEnv, path string, want []byte) {
	t.Helper()
	content, err := os.ReadFile(env.realPath(path))
	if err != nil {
		t.Fatalf("文件 %s 不存在（期望还原为操作前内容）：%v", path, err)
	}
	if !bytes.Equal(content, want) {
		t.Fatalf("文件 %s 未逐字还原：\nwant:\n%s\ngot:\n%s", path, want, content)
	}
}

// requireNoTmpResidue 断言受控写的临时文件没有残留（失败不会留下半写文件）。
func requireNoTmpResidue(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读取片段目录失败：%v", err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("发现半写临时文件残留：%s", entry.Name())
		}
	}
}

// reloadCount 统计 nginx reload 尝试次数。
func reloadCount(channel *realFaultChannel) int {
	count := 0
	for _, call := range channel.calls {
		if call == "run:"+wafop.ActionNginxReload {
			count++
		}
	}
	return count
}

// requireRealCallTail 断言调用序列以给定子序列结尾（回滚动作必须落在最后）。
func requireRealCallTail(t *testing.T, calls, want []string) {
	t.Helper()
	if len(calls) < len(want) {
		t.Fatalf("调用序列过短：期望以 %v 结尾，实际 %v", want, calls)
	}
	tail := calls[len(calls)-len(want):]
	for index := range want {
		if tail[index] != want[index] {
			t.Fatalf("调用序列结尾不匹配：期望 %v，实际 %v", want, calls)
		}
	}
}

// cgroupValue 从 systemd-run 输出里解析 "key=value" 字段。
func cgroupValue(output, key string) string {
	for _, field := range strings.Fields(output) {
		if strings.HasPrefix(field, key+"=") {
			return strings.TrimPrefix(field, key+"=")
		}
	}
	return ""
}

// lastNonEmptyLine 取输出最后一条非空行（错误信息里带原文证据，不刷屏）。
func lastNonEmptyLine(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	for index := len(lines) - 1; index >= 0; index-- {
		if line := strings.TrimSpace(lines[index]); line != "" {
			return line
		}
	}
	return ""
}

// valueOrUnknown 补空值占位，避免错误信息出现空证据。
func valueOrUnknown(value string) string {
	if value == "" {
		return "unknown"
	}
	return value
}
