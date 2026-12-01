//go:build linux

package fault

// 本文件是故障注入 scope 的收尾收口（task-fault-cleanup-fix）。
//
// 根因（实测复核）：`systemd-run --user --scope` 创建的瞬时单元在 scope 内进程被内核
// OOM killer 杀掉后，systemd 会把该单元记为 failed。`--collect` 只负责回收 cgroup，
// **不清 failed 记账**；不带 `--unit` 时还会生成不可预测的 `run-p<pid>-i<n>.scope`。
// 两种写法都会在宿主上无限累积 failed 单元，表现为“一直 OOM、failed scope 越堆越多”。
//
// 收口口径（纯粹是基础设施收尾，不放宽任何故障断言、不改任何判据）：
//  1. 每个 scope 创建处登记 registerFaultScopeCleanup——登记归属 + 无条件 reset-failed；
//  2. reset-failed 幂等、失败不 fail 测试（收尾不可靠不该改变故障注入结论）；
//  3. 收尾后断言本进程登记的单元不在 failed 列表——这才是“跑完不留账”的验收。
//
// 归属判定用显式登记（ownedScopes），不靠名字前缀猜：只对本进程创建的单元做
// 清理与断言，同一台机器上其它 agent 并发跑 fault 测试的残留不在本测试职责内
// （否则会互相打假红）。

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// faultScopeUnitPrefix 是本仓 fault 测试新增 scope 的统一命名前缀。
// 命名形态：kore-test-<pkg>-<kind>-<pid>-<seq>，pid+seq 保证并发唯一、可枚举可清理。
const faultScopeUnitPrefix = "kore-test-waf-"

var faultScopeSeq atomic.Uint64

// ownedScopes 记录本测试进程创建过的 scope 单元全名（含 .scope）。
// 只在 registerFaultScopeCleanup 里写，只在 assertNoOwnFailedScopes 里读。
var (
	ownedScopesMu sync.Mutex
	ownedScopes   = map[string]bool{}
)

// newFaultScopeUnit 生成可预测、可清理的 scope 单元基名（不带 .scope 后缀）。
// 用于把原先不带 --unit 的 `systemd-run --scope` 收编为可枚举命名。
func newFaultScopeUnit(kind string) string {
	return fmt.Sprintf("%s%s-%d-%d", faultScopeUnitPrefix, kind, os.Getpid(), faultScopeSeq.Add(1))
}

// faultScopeFullName 把单元基名补成 systemd 单元全名：scope 单元必须带 .scope。
func faultScopeFullName(unit string) string {
	if strings.HasSuffix(unit, ".scope") {
		return unit
	}
	return unit + ".scope"
}

func recordOwnedScope(full string) {
	ownedScopesMu.Lock()
	ownedScopes[full] = true
	ownedScopesMu.Unlock()
}

// resetFailedFaultScope 是幂等收尾：清掉该单元的 failed 记账。失败不 fail 测试。
//
// 「not loaded」不是失败：单元从未进过 failed 状态（正常 OOM 路径下 --collect 已回收），
// 此时 reset-failed 本就无事可做，属预期幂等结果，不产生噪音日志。
func resetFailedFaultScope(unit string) {
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		return
	}
	full := faultScopeFullName(unit)
	out, runErr := exec.Command(systemctl, "--user", "reset-failed", full).CombinedOutput()
	if runErr == nil {
		return
	}
	if strings.Contains(string(out), "not loaded") {
		return
	}
}

// failedUnitNames 返回当前用户 failed 单元全名列表；systemctl 不可用时返回 nil。
func failedUnitNames() []string {
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		return nil
	}
	out, err := exec.Command(systemctl, "--user", "list-units", "--failed",
		"--all", "--plain", "--no-legend").CombinedOutput()
	if err != nil {
		return nil
	}
	names := make([]string, 0, 8)
	for _, line := range strings.Split(string(out), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			names = append(names, fields[0])
		}
	}
	return names
}

// registerFaultScopeCleanup 在 scope 创建处登记统一收尾：记录归属、调度 reset-failed，
// 收尾后断言该单元不在 failed 列表。必须在 cmd.Start 之前调用（t.Cleanup LIFO 保证
// 它在杀进程之后才执行）。
func registerFaultScopeCleanup(t *testing.T, unit string) {
	t.Helper()
	full := faultScopeFullName(unit)
	recordOwnedScope(full)
	t.Cleanup(func() {
		resetFailedFaultScope(full)
		assertNoOwnFailedScopes(t)
	})
}

// sweepFailedFaultScopes 清掉本进程登记过、且仍留在 failed 列表的单元，
// 返回清理条数。供 TestMain 在 m.Run() 之后兜底：覆盖用例 panic、t.Fatal 后
// 清理钩子未执行等 t.Cleanup 覆盖不到的路径。不改变退出码语义。
func sweepFailedFaultScopes() int {
	failedSet := map[string]bool{}
	for _, unit := range failedUnitNames() {
		failedSet[unit] = true
	}
	ownedScopesMu.Lock()
	pending := make([]string, 0, len(ownedScopes))
	for full := range ownedScopes {
		if failedSet[full] {
			pending = append(pending, full)
		}
	}
	ownedScopesMu.Unlock()

	swept := 0
	for _, full := range pending {
		resetFailedFaultScope(full)
		swept++
	}
	return swept
}

// assertNoOwnFailedScopes 是验收断言：本进程登记过的 scope 不得残留在 failed 列表。
// 用 t.Errorf（不是 Fatalf）：清理阶段已无测试体可中断，要把全部残留一次报全。
func assertNoOwnFailedScopes(t *testing.T) {
	t.Helper()
	failedSet := map[string]bool{}
	for _, unit := range failedUnitNames() {
		failedSet[unit] = true
	}
	ownedScopesMu.Lock()
	defer ownedScopesMu.Unlock()
	var residue []string
	for full := range ownedScopes {
		if failedSet[full] {
			residue = append(residue, full)
		}
	}
	if len(residue) > 0 {
		t.Errorf("本进程的 fault scope 仍留在 failed 列表（收尾未闭环）：%v", residue)
	}
}
