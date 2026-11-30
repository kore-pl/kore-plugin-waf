package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/pengtang1024/kore-plugin-waf/internal/wafop"
)

// rootActionTimeout 是插件经内核 root-action 通道执行动作的上限。
// 通道侧由动作声明的 timeout_s 兜底，这里只防 HTTP 层永久挂住。
const rootActionTimeout = 60 * time.Second

// rootActionClient 是插件→内核提权通道的客户端（ADR-0018）。
//
// 传输：内核 UDS 上的 HTTP（KORE_KERNEL_SOCK 由 supervisor 注入）；
// 身份：KORE_PLUGIN_TOKEN bearer，内核只允许插件调用自己的 root_actions，
// 且要求该插件已获 system:admin。插件自身永不 exec sudo/setuid。
type rootActionClient struct {
	pluginID string
	token    string
	client   *http.Client
}

// newRootActionClient 在三个环境变量齐备时构造客户端；缺一返回 nil（通道不可用）。
func newRootActionClient() *rootActionClient {
	socket := os.Getenv("KORE_KERNEL_SOCK")
	token := os.Getenv("KORE_PLUGIN_TOKEN")
	pluginID := os.Getenv("KORE_PLUGIN_ID")
	if socket == "" || token == "" || pluginID == "" {
		return nil
	}
	dialer := &net.Dialer{}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		},
	}
	return &rootActionClient{
		pluginID: pluginID, token: token,
		client: &http.Client{Transport: transport, Timeout: rootActionTimeout},
	}
}

// rootActionRequest / rootActionResponse / rootActionError 是通道的 JSON 契约。
//
// Content 只用于 file_write 动作（受控写）：exec 动作携带正文会被内核拒绝，因此这里
// 用 omitempty，只在 WriteFile 里填。
type rootActionRequest struct {
	ActionID string   `json:"action_id"`
	Args     []string `json:"args,omitempty"`
	Content  string   `json:"content,omitempty"`
}

type rootActionResponse struct {
	Executed bool   `json:"executed"`
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	DurMS    int64  `json:"dur_ms"`
	Unit     string `json:"unit"`
}

type rootActionError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Detail  string `json:"detail"`
}

// Call 经内核执行一个声明过的 root 动作，返回 stdout/stderr/退出码。
//
// 退出码非 0 不是 error：那是命令自己的结果（nft 在对象不存在时退出 1），由方法面
// 按语义判断；只有「内核拒绝」「传输失败」才返回 error。
func (c *rootActionClient) Call(actionID string, args []string) (wafop.RootActionOutput, error) {
	result, err := c.post(rootActionRequest{ActionID: actionID, Args: args})
	if err != nil {
		return wafop.RootActionOutput{}, err
	}
	return wafop.RootActionOutput{
		Stdout: []byte(result.Stdout), Stderr: []byte(result.Stderr), ExitCode: result.ExitCode,
	}, nil
}

// WriteFile 经受控写类目落盘一个片段（file_write：单层文件名 + 正文）。
//
// 目录、权限、内容策略都由内核按 info.json 的 file_write 声明与协议类目决定，插件
// **不能**自报路径；这里只传文件名与正文，避免出现第二条注入面。
func (c *rootActionClient) WriteFile(actionID, name string, content []byte) error {
	_, err := c.post(rootActionRequest{ActionID: actionID, Args: []string{name}, Content: string(content)})
	return err
}

// DeleteFile 经受控删除类目删掉一个片段（file_delete：只有单层文件名，无正文）。
func (c *rootActionClient) DeleteFile(actionID, name string) error {
	_, err := c.post(rootActionRequest{ActionID: actionID, Args: []string{name}})
	return err
}

// post 是通道请求的公共 HTTP 层：序列化 → UDS → 解析协议错误 / 结果。
func (c *rootActionClient) post(payload rootActionRequest) (rootActionResponse, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return rootActionResponse{}, fmt.Errorf("序列化 root-action 请求失败：%w", err)
	}
	req, err := http.NewRequest(http.MethodPost,
		"http://kore/api/v1/plugins/"+c.pluginID+"/root-action", strings.NewReader(string(body)))
	if err != nil {
		return rootActionResponse{}, fmt.Errorf("构造 root-action 请求失败：%w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.client.Do(req)
	if err != nil {
		return rootActionResponse{}, fmt.Errorf("调用内核 root-action 失败：%w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return rootActionResponse{}, fmt.Errorf("读取 root-action 响应失败：%w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var protocolErr rootActionError
		if json.Unmarshal(raw, &protocolErr) == nil && protocolErr.Code != "" {
			return rootActionResponse{}, &wafop.ChannelError{
				Code: protocolErr.Code, Message: protocolErr.Message, Hint: protocolErr.Detail,
			}
		}
		return rootActionResponse{}, fmt.Errorf("内核 root-action 返回 HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var result rootActionResponse
	if err := json.Unmarshal(raw, &result); err != nil {
		return rootActionResponse{}, fmt.Errorf("解析 root-action 响应失败：%w", err)
	}
	return result, nil
}

// rootActionFunc 在客户端可用时返回方法面的调用面；nil 表示内核未注入通道。
func rootActionFunc() wafop.RootActionFunc {
	client := newRootActionClient()
	if client == nil {
		return nil
	}
	return client.Call
}

// l7Channel 在客户端可用时返回 CC 防护的宿主通道（nginx 动作 + 受控写 / 受控删）。
func l7Channel() wafop.L7Channel {
	client := newRootActionClient()
	if client == nil {
		return wafop.L7Channel{}
	}
	return wafop.L7Channel{Run: client.Call, Write: client.WriteFile, Delete: client.DeleteFile}
}
