package root

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wrapgate/internal/adb"
)

type mockRunner struct {
	shellFn func(ctx context.Context, serial, cmd string) (string, error)
	pushFn  func(ctx context.Context, serial, local, remote string) error
}

func (m *mockRunner) List(context.Context) ([]adb.Device, error) { return nil, nil }
func (m *mockRunner) Shell(ctx context.Context, serial, cmd string) (string, error) {
	if m.shellFn == nil {
		return "", nil
	}
	return m.shellFn(ctx, serial, cmd)
}
func (m *mockRunner) Push(ctx context.Context, serial, local, remote string) error {
	if m.pushFn == nil {
		return nil
	}
	return m.pushFn(ctx, serial, local, remote)
}
func (m *mockRunner) Pull(context.Context, string, string, string) error { return nil }

func TestFindAssetsOverrideAndEnv(t *testing.T) {
	tmp := t.TempDir()
	agentFile := filepath.Join(tmp, "dw_netd_root_full")
	if err := os.WriteFile(agentFile, []byte("ELF"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. 显式 override 路径
	a, err := FindAssets(agentFile)
	if err != nil || a.AgentPath != agentFile {
		t.Fatalf("override 查找失败: a=%+v err=%v", a, err)
	}

	// 2. WRAPGATE_AGENT 环境变量
	t.Setenv("WRAPGATE_AGENT", agentFile)
	a, err = FindAssets("")
	if err != nil || a.AgentPath != agentFile {
		t.Fatalf("环境变量查找失败: a=%+v err=%v", a, err)
	}
}

func TestDeployAndRun(t *testing.T) {
	var pushed bool
	var chmodCalled bool
	r := &mockRunner{
		pushFn: func(_ context.Context, serial, local, remote string) error {
			pushed = (serial == "SER1" && local == "/tmp/agent" && remote == RemoteBin)
			return nil
		},
		shellFn: func(_ context.Context, _ string, cmd string) (string, error) {
			switch {
			case strings.HasPrefix(cmd, "chmod 755 "):
				chmodCalled = true
				return "", nil
			case strings.Contains(cmd, " full "):
				return "[+] KernelSU late-load ok\n", nil
			case strings.Contains(cmd, "test -x /system/bin/su"):
				return "yes\n", nil
			case strings.Contains(cmd, "su -c id"):
				return "uid=0(root) gid=0(root)\n", nil
			case strings.Contains(cmd, ":B26E"):
				return "no\n", nil
			default:
				return "", nil
			}
		},
	}

	if err := Deploy(context.Background(), r, "SER1", &Assets{AgentPath: "/tmp/agent"}); err != nil {
		t.Fatalf("Deploy 失败: %v", err)
	}
	if !pushed || !chmodCalled {
		t.Fatalf("期望执行 push 和 chmod，实际 pushed=%v chmod=%v", pushed, chmodCalled)
	}

	res, err := Run(context.Background(), r, "SER1")
	if err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if !res.Su || res.Listener {
		t.Fatalf("期望 Su=true, Listener=false，实际 %+v", res)
	}
}

func TestDeployError(t *testing.T) {
	if err := Deploy(context.Background(), &mockRunner{}, "SER1", nil); err == nil {
		t.Fatalf("nil assets 应报错")
	}
	r := &mockRunner{
		pushFn: func(context.Context, string, string, string) error {
			return errors.New("push failed")
		},
	}
	if err := Deploy(context.Background(), r, "SER1", &Assets{AgentPath: "/tmp/a"}); err == nil {
		t.Fatalf("Push 失败时应返回错误")
	}
}

func TestInspectStates(t *testing.T) {
	r := &mockRunner{
		shellFn: func(_ context.Context, _ string, cmd string) (string, error) {
			switch {
			case strings.Contains(cmd, "test -x /system/bin/su"):
				return "no\n", nil
			case strings.Contains(cmd, ":B26E"):
				return "yes\n", nil
			case strings.Contains(cmd, "getenforce"):
				return "Permissive\n", nil
			case strings.Contains(cmd, "/proc/modules"):
				return "UNREADABLE\n", nil
			default:
				return "", nil
			}
		},
	}

	st := Inspect(context.Background(), r, "SER1")
	if st.RootMode != "listener" || !st.Listener || st.SELinux != "Permissive" || st.KernelSUModule != "unreadable" {
		t.Fatalf("Inspect 状态不符预期: %+v", st)
	}
	lines := st.Lines()
	if len(lines) != 4 {
		t.Fatalf("期望 4 行状态摘要，实际 %d: %v", len(lines), lines)
	}
}
