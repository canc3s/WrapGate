package compat

import "testing"

func TestLoadAndLookup(t *testing.T) {
	lib, err := Load()
	if err != nil {
		t.Fatalf("加载内嵌 devices.json 失败: %v", err)
	}
	if len(lib.Records) < 2 {
		t.Fatalf("期望至少包含 2 条已验证设备记录，实际 %d", len(lib.Records))
	}

	// 1. 精确匹配（大小写不敏感的 model + 完整 kernel）
	m := lib.Lookup("24129pn74c", "6.6.77-android15-8-gf9a1d4bd8353-abogki440974771-4k", "android15-6.6")
	if m.Level != "exact" || m.Record == nil || m.Record.Device != "dada" {
		t.Fatalf("期望 exact 匹配 dada，实际: %+v", m)
	}

	// 2. 同机型 + 同 KMI 但不同 kernel build
	m = lib.Lookup("CPH2653", "6.6.150-android15-8-g0000000", "android15-6.6")
	if m.Level != "model-kmi" || m.Record == nil {
		t.Fatalf("期望 model-kmi 匹配，实际: %+v", m)
	}

	// 3. 仅机型匹配（不同 KMI）
	m = lib.Lookup("CPH2653", "6.12.10-android16-0", "android16-6.12")
	if m.Level != "model" || m.Record == nil {
		t.Fatalf("期望 model 匹配，实际: %+v", m)
	}

	// 4. 未知机型与边界条件
	if m := lib.Lookup("UNKNOWN_MODEL", "6.6.1", "android15-6.6"); m.Level != "unknown" {
		t.Fatalf("期望 unknown，实际: %+v", m)
	}
	if m := lib.Lookup("", "6.6.1", "android15-6.6"); m.Level != "unknown" {
		t.Fatalf("空机型期望 unknown，实际: %+v", m)
	}
	var nilLib *Library
	if m := nilLib.Lookup("CPH2653", "", ""); m.Level != "unknown" {
		t.Fatalf("nil Library 期望 unknown，实际: %+v", m)
	}
}

func TestParseInvalidJSON(t *testing.T) {
	if _, err := Parse([]byte("{invalid")); err == nil {
		t.Fatalf("非法 JSON 应返回错误")
	}
}
