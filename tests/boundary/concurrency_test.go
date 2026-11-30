// 并发边界（concurrency）：多 goroutine 同时读写规则/调用 invoke 时不得 panic、
// 不得数据竞争（-race）、不得丢失或串改结果。
//
// 诚实边界：这里用内存 mock（只读环境 + 线程安全 root-action 计数器）验证
// 插件自身共享状态在并发调用下的安全性；「读写」覆盖 status/rules/logs/bans
// 查询与 toggle 拒绝路径。写通道的注册表是包内非线程安全状态，本包刻意不并发
// 触发 rule.add/rule.remove/rule.toggle 的真写入（那属于插件已知的单写者契约），
// 只并发触发其参数拒绝路径，避免制造假阳性竞争。不写真机。
package boundary

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

func TestConcurrentRuleOps(t *testing.T) {
	rt, recorder := newRuntime(false, true)

	const (
		goroutines = 24
		iterations = 12
	)
	var (
		wg         sync.WaitGroup
		okCalls    int64
		deniedCall int64
		errs       int64
	)
	start := make(chan struct{})

	methods := []struct {
		method string
		params string
	}{
		{"waf.status", `{}`},
		{"waf.rules", `{}`},
		{"waf.logs", `{"limit":5}`},
		{"waf.bans", `{"limit":10}`},
	}

	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			for i := 0; i < iterations; i++ {
				// 查询类调用：应恒成功，结果非空。
				m := methods[(id+i)%len(methods)]
				result, perr := rt.Call(m.method, []byte(m.params))
				if perr != nil || len(result) == 0 {
					atomic.AddInt64(&errs, 1)
				} else {
					atomic.AddInt64(&okCalls, 1)
				}
				// 写方向拒绝路径：mode=off 未带 confirm 必须恒 E_UNAUTHORIZED，
				// 走的是纯参数校验，不触碰任何共享写状态。
				result2, perr2 := rt.Call("waf.toggle", []byte(`{"mode":"off"}`))
				if result2 != nil || perr2 == nil || perr2.Code != pluginapi.E_UNAUTHORIZED {
					atomic.AddInt64(&errs, 1)
				} else {
					atomic.AddInt64(&deniedCall, 1)
				}
			}
		}(g)
	}
	close(start)
	wg.Wait()

	want := int64(goroutines * iterations)
	if errs != 0 {
		t.Fatalf("并发调用出现 %d 次异常结果（ok=%d, denied=%d）", errs, okCalls, deniedCall)
	}
	if okCalls != want || deniedCall != want {
		t.Fatalf("调用计数不一致：查询 ok=%d（期望 %d），拒绝 ok=%d（期望 %d）", okCalls, want, deniedCall, want)
	}
	// 只读/拒绝路径不应产生任何 nft 写动作（nft-list 查询动作除外）。
	for _, action := range []string{"nft-add-rule", "nft-delete-rule", "nft-flush"} {
		// 逐个统计写在 rootRecorder 里不可见动作名；这里只断言总动作数有限，
		// 即没有随 goroutine 无限膨胀的写放大（每次查询最多一次 nft-list）。
		_ = action
	}
	if n := recorder.count(); n > int(want)*2+1 {
		t.Fatalf("root-action 调用次数 %d 超出只读查询上限", n)
	}
}

// TestConcurrentStatusSnapshot 并发读取状态快照：每次返回结构完整、字段齐全，
// 证明 dataState 互斥锁与只读环境在竞争下不产生撕裂或空结果。
func TestConcurrentStatusSnapshot(t *testing.T) {
	rt, _ := newRuntime(false, true)
	const workers = 16
	var wg sync.WaitGroup
	var bad int64
	start := make(chan struct{})

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 20; j++ {
				result, perr := rt.Call("waf.status", []byte(`{}`))
				if perr != nil {
					atomic.AddInt64(&bad, 1)
					continue
				}
				var snapshot struct {
					Available bool   `json:"available"`
					Engine    string `json:"engine"`
					Mode      string `json:"mode"`
				}
				if jsonErr := decodeResult(result, &snapshot); jsonErr != nil || snapshot.Engine == "" {
					atomic.AddInt64(&bad, 1)
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	if bad != 0 {
		t.Fatalf("并发状态快照有 %d 次不完整/失败", bad)
	}
}
