// Package compat 维护内嵌的已验证设备兼容性库，用于回答指定机型与内核是否经过实测验证。
package compat

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed devices.json
var devicesJSON []byte

// Record 表示兼容性库中的单条设备验证记录。
type Record struct {
	Model    string `json:"model"`
	Device   string `json:"device"`
	Build    string `json:"build"`
	Kernel   string `json:"kernel"`
	KMI      string `json:"kmi"`
	Status   string `json:"status"` // verified | partial | failed
	Note     string `json:"note"`
	Verified string `json:"verified"`
}

// Library 保存所有已收录的设备验证记录。
type Library struct {
	Records []Record `json:"devices"`
}

// Load 加载内嵌的已验证设备兼容性库。
func Load() (*Library, error) {
	return Parse(devicesJSON)
}

// Parse 从 JSON 字节流解析兼容性库，便于外部扩展与单元测试。
func Parse(data []byte) (*Library, error) {
	var l Library
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, err
	}
	return &l, nil
}

// Match 表示一次兼容性查询的匹配结果。
type Match struct {
	Record *Record `json:"record,omitempty"`
	Level  string  `json:"level"` // exact | model-kmi | model | unknown
}

// Lookup 按优先级匹配设备兼容性：精确匹配（机型+完整内核）> 机型+KMI > 仅机型 > 未知。
func (l *Library) Lookup(model, kernel, kmi string) Match {
	if l == nil || strings.TrimSpace(model) == "" {
		return Match{Level: "unknown"}
	}

	var byModel []*Record
	for i := range l.Records {
		r := &l.Records[i]
		if !strings.EqualFold(r.Model, model) {
			continue
		}
		byModel = append(byModel, r)
		if kernel != "" && r.Kernel == kernel {
			return Match{Record: r, Level: "exact"}
		}
	}
	if kmi != "" {
		for _, r := range byModel {
			if r.KMI == kmi {
				return Match{Record: r, Level: "model-kmi"}
			}
		}
	}
	if len(byModel) > 0 {
		return Match{Record: byModel[0], Level: "model"}
	}
	return Match{Level: "unknown"}
}
