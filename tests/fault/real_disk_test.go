//go:build linux

package fault

import (
	"errors"
	"syscall"
	"testing"

	"github.com/pengtang1024/kore-plugin-waf/internal/wafop"
	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestRealENOSPCWriteRollback 真实 ENOSPC：受控写执行面时对 /dev/full 做真实写入，
// 内核返回 ENOSPC（no space left on device），而不是注入错误。
// 断言 E_INTERNAL + errno 文本、两文件回滚、失败写入不触碰目标片段（无半写）。
func TestRealENOSPCWriteRollback(t *testing.T) {
	requireRealFault(t)
	probeRealENOSPC(t)

	env := newRealFaultEnv(t)
	oldMaps, oldServer := p1OldFragments(t)
	env.setFile(t, wafop.P1MapsPath, oldMaps)
	env.setFile(t, wafop.P1ServerPath, oldServer)

	channel := newRealFaultChannel(t, env)
	channel.enospcServer = true
	runtime := wafop.New(wafop.Options{Env: env.environment(), L7: channel.channel()})

	raw, perr := runtime.Call("waf.l7.p1Enable", []byte(p1EnableParams))
	if perr == nil {
		t.Fatalf("真实 ENOSPC 注入后应失败，实际成功：%s", raw)
	}
	if raw != nil {
		t.Fatalf("失败时不得返回结果体：%s", raw)
	}

	requireRealFailure(t, perr, pluginapi.E_INTERNAL,
		[]string{"写入执行面失败", "no space left on device"}, env, oldMaps, oldServer, channel)

	// 证据：错误来自内核对 /dev/full 的真实写入，是 *PathError 包 syscall.ENOSPC，不是字符串桩。
	if !channel.enospcAttempted {
		t.Fatal("没有向 /dev/full 发起真实写入")
	}
	if !errors.Is(channel.enospcErr, syscall.ENOSPC) {
		t.Fatalf("受控写错误不是内核 ENOSPC：%v", channel.enospcErr)
	}
	t.Logf("真实 ENOSPC 证据：写 /dev/full 返回 %v（errors.Is(err, ENOSPC)=true）；错误=%s",
		channel.enospcErr, perr.Message)
}
