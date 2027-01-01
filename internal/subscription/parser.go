package subscription

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/mosajjal/sniproxy/v2/internal/policy"
)

var (
	// ErrEmptyRuleFile 表示订阅内容为空或不包含任何有效域名规则。
	ErrEmptyRuleFile = errors.New("订阅内容为空，未解析到任何有效规则")
	// ErrHTMLContent 表示订阅返回了 HTML 页面（如 404/网关错误/登录页）而非纯文本规则。
	ErrHTMLContent = errors.New("订阅返回了 HTML 页面而非纯文本域名规则")
	// ErrTooManyRules 表示订阅规则数量超过安全上限。
	ErrTooManyRules = errors.New("订阅规则数量超过安全上限")
)

// ParseRuleList 解析开放纯文本域名黑名单订阅内容。
// 格式规则：每行一条域名或 *.example.com，支持 # 注释，忽略空行，自动清理空格/大小写/末尾点并去重。
// 严格仅作为数据解析，绝不执行任何内容；若为空文件或 HTML 错误页直接返回错误。
func ParseRuleList(data []byte, sourceID, sourceName string, maxRules int) (*ParseResult, error) {
	if maxRules <= 0 {
		maxRules = DefaultMaxRules
	}
	trimmedAll := bytes.TrimSpace(data)
	// 去除 UTF-8 BOM
	trimmedAll = bytes.TrimPrefix(trimmedAll, []byte{0xEF, 0xBB, 0xBF})
	if len(trimmedAll) == 0 {
		return nil, ErrEmptyRuleFile
	}

	// 快速检测 HTML 错误页面 / 二进制内容
	head := trimmedAll
	if len(head) > 1024 {
		head = head[:1024]
	}
	if bytes.IndexByte(head, 0x00) >= 0 {
		return nil, errors.New("订阅内容包含非法二进制数据")
	}
	headLower := strings.ToLower(string(head))
	for _, sig := range []string{"<!doctype html", "<html", "<head>", "<body", "<script", "<?xml"} {
		if strings.Contains(headLower, sig) {
			return nil, ErrHTMLContent
		}
	}

	res := &ParseResult{}
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(trimmedAll))
	// 允许较长行（含注释）但不超过 16 KiB
	scanner.Buffer(make([]byte, 4096), 16384)

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		raw := scanner.Text()
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// 仅剥离前导带空白的行内注释，防止误改普通文本
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		} else if idx := strings.Index(line, "\t#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}

		// 若发现明显 HTML 标签片段，立即按异常内容拒收
		lowerLine := strings.ToLower(line)
		if strings.Contains(lowerLine, "<html") || strings.Contains(lowerLine, "</") {
			return nil, ErrHTMLContent
		}

		mt, norm, err := policy.NormalizeRulePattern(line, "")
		if err != nil {
			res.InvalidLines = append(res.InvalidLines, InvalidLine{
				Line:   lineNum,
				Raw:    truncateStr(line, 120),
				Reason: err.Error(),
			})
			continue
		}

		key := string(mt) + "|" + norm
		if _, dup := seen[key]; dup {
			res.DuplicateCnt++
			continue
		}
		seen[key] = struct{}{}

		if len(res.Rules) >= maxRules {
			return nil, fmt.Errorf("%w（最多 %d 条）", ErrTooManyRules, maxRules)
		}

		res.Rules = append(res.Rules, policy.BlacklistRule{
			ID:         fmt.Sprintf("%s-%d", sourceID, len(res.Rules)+1),
			Pattern:    norm,
			MatchType:  mt,
			Enabled:    true,
			SourceID:   sourceID,
			SourceName: sourceName,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("解析订阅文本失败：%w", err)
	}
	res.ValidCount = len(res.Rules)
	if res.ValidCount == 0 {
		if len(res.InvalidLines) > 0 {
			return nil, fmt.Errorf("订阅内容不包含有效域名规则（无效行 %d 条）", len(res.InvalidLines))
		}
		return nil, ErrEmptyRuleFile
	}
	return res, nil
}

// SerializeNormalizedRules 将已校验规则序列化为规范纯文本（用于本地持久化缓存）。
func SerializeNormalizedRules(rules []policy.BlacklistRule) []byte {
	var buf bytes.Buffer
	buf.WriteString("# SNIProxy-Gateway normalized subscription cache\n")
	for _, r := range rules {
		buf.WriteString(r.Pattern)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
