package status

import (
	"context"
	"errors"
	"strings"
	"testing"

	"wrapgate/internal/adb"
)

type mockRunner struct {
	shellFn func(ctx context.Context, serial, cmd string) (string, error)
}

func (m *mockRunner) List(context.Context) ([]adb.Device, error) { return nil, nil }
func (m *mockRunner) Shell(ctx context.Context, serial, cmd string) (string, error) {
	return m.shellFn(ctx, serial, cmd)
}
func (m *mockRunner) Push(context.Context, string, string, string) error { return nil }
func (m *mockRunner) Pull(context.Context, string, string, string) error { return nil }

func TestRecordNoOverwriteAndForce(t *testing.T) {
	store := &Store{Dir: t.TempDir()}
	hash1 := strings.Repeat("a", 64)
	hash2 := strings.Repeat("b", 64)
	currentHash := hash1

	r := &mockRunner{
		shellFn: func(_ context.Context, _ string, cmd string) (string, error) {
			switch {
			case strings.Contains(cmd, "sha256sum"):
				return currentHash + "\n", nil
			case strings.Contains(cmd, "ro.product.model"):
				return "24129PN74C\n", nil
			case strings.Contains(cmd, "uname -r"):
				return "6.6.77-android15-8\n", nil
			default:
				return "", nil
			}
		},
	}

	// 首次记录应成功
	b, err := Record(context.Background(), r, store, "SER1", false)
	if err != nil || b.Iptables != hash1 {
		t.Fatalf("首次 Record 失败: b=%+v err=%v", b, err)
	}

	// 非 force 再次记录不应覆盖已有基线
	currentHash = hash2
	existing, err := Record(context.Background(), r, store, "SER1", false)
	if !errors.Is(err, ErrBaselineExists) || existing.Iptables != hash1 {
		t.Fatalf("期望返回 ErrBaselineExists 并保留原基线，实际 existing=%+v err=%v", existing, err)
	}

	// force=true 允许显式覆盖
	updated, err := Record(context.Background(), r, store, "SER1", true)
	if err != nil || updated.Iptables != hash2 {
		t.Fatalf("force=true 覆盖失败: updated=%+v err=%v", updated, err)
	}

	// 不同序列号设备应独立存储，互不干扰
	b2, err := Record(context.Background(), r, store, "SER2", false)
	if err != nil || b2.Serial != "SER2" {
		t.Fatalf("第二台设备独立基线记录失败: b2=%+v err=%v", b2, err)
	}
}

func TestCheckCleanAndDirty(t *testing.T) {
	expect := strings.Repeat("c", 64)

	cleanRunner := &mockRunner{
		shellFn: func(_ context.Context, _ string, cmd string) (string, error) {
			switch {
			case strings.Contains(cmd, "getenforce"):
				return "Enforcing\n", nil
			case strings.Contains(cmd, "/proc/modules"):
				return "UNREADABLE\n", nil
			case strings.Contains(cmd, ":B26E"):
				return "no\n", nil
			case strings.Contains(cmd, "/dev/df*"):
				return "0\n", nil
			case strings.Contains(cmd, "sha256sum"):
				return expect + "\n", nil
			default:
				return "", nil
			}
		},
	}
	rec := Check(context.Background(), cleanRunner, "SER1", expect)
	if !rec.Clean || len(rec.Items) != 5 {
		t.Fatalf("期望干净状态，实际: %+v", rec)
	}
	if rec.Items[1].Status != "INFO" {
		t.Fatalf("/proc/modules 不可读时应标记为 INFO，实际: %+v", rec.Items[1])
	}

	dirtyRunner := &mockRunner{
		shellFn: func(_ context.Context, _ string, cmd string) (string, error) {
			switch {
			case strings.Contains(cmd, "getenforce"):
				return "Permissive\n", nil
			case strings.Contains(cmd, "/proc/modules"):
				return "1\n", nil
			case strings.Contains(cmd, ":B26E"):
				return "yes\n", nil
			case strings.Contains(cmd, "/dev/df*"):
				return "2\n", nil
			case strings.Contains(cmd, "sha256sum"):
				return strings.Repeat("d", 64) + "\n", nil
			default:
				return "", nil
			}
		},
	}
	recDirty := Check(context.Background(), dirtyRunner, "SER1", expect)
	if recDirty.Clean {
		t.Fatalf("残留状态下 Clean 应为 false")
	}
}
