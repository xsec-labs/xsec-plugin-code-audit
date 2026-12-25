package audit

import (
	"fmt"
	"strings"
)

var seedStrategies = []string{
	"从对外入口（HTTP 路由、RPC、消息消费、命令行参数、文件解析）开始，顺着数据往下读。",
	"从危险接口（查询拼接、命令执行、模板渲染、文件读写、反序列化、网络请求）开始，反向追溯数据来源。",
	"先读最大、最复杂的文件，再读其调用方，最后补读小文件。",
	"先读认证、授权、会话、配置和中间件，再读业务代码。",
	"按目录字母序倒着读，每个目录先看测试和样例里暴露的用法，再看实现。",
}

var viewText = map[string]string{
	"dataflow": "全局视角「数据流」：找出所有外部输入进入系统的入口，逐条追到敏感操作（数据库、命令、文件、网络、模板），不限于某个模块。",
	"boundary": "全局视角「认证授权边界」：列出所有受保护和应受保护的接口，检查每一个的认证、授权、租户隔离是否一致，找出缺失或可绕过的地方。",
	"secrets":  "全局视角「配置与密钥」：检查配置文件、环境变量读取、默认口令、密钥管理、加密用法、调试开关、CI 与部署配置、依赖声明。",
}

func scopeText(s Scope) string {
	switch s.Mode {
	case "paths":
		return "范围：只审计这些路径：" + strings.Join(s.Paths, "、") + "。"
	case "diff":
		return fmt.Sprintf("范围：只审计这次改动（%s..%s）涉及的 %d 个文件。改动文件列表可以用 code_audit_pass_start 取到；调用链可以跨出这些文件，但漏洞必须与这次改动有关。", s.Base, s.Head, len(s.ChangedFiles))
	}
	return "范围：整个仓库。"
}

func classList(ids []string) string {
	var b strings.Builder
	for _, id := range ids {
		c := classByID(id)
		fmt.Fprintf(&b, "- %s（%s）：%s\n", c.ID, c.Label, c.Hint)
	}
	return b.String()
}

const commonRules = `规则（必须遵守）：
1. 只读源码。不要编译、运行、安装依赖，不要访问被审计系统的网络地址，不要修改任何文件。只用读文件、搜索和下面列出的 code_audit_* 工具。
2. 不要读取或列出审计数据目录，不要调用名单以外的 code_audit_* 工具。
3. 宁缺毋滥：只报告你能在源码里指出触发点和数据来源的问题。不要因为数量不够而凑数；没有发现时直接收尾。
4. 每个候选必须有精确的触发点（file 为仓库相对路径，line 为触发行），并尽量给出从入口到触发点的 trace。文件和行号会被校验，写错会被退回。
5. 候选写入用 code_audit_candidate_put，每次最多 20 条，local_id 自己取（小写字母、数字和连字符，一路内唯一），重复提交同一个 local_id 会覆盖。
6. 看过的目录用 code_audit_coverage_put 报告，标 reviewed、partial 或 skipped，这决定「已修复」的判断，请如实填写。
7. 读大仓库时每读完一个目录就调用一次 code_audit_coverage_put（它同时告诉系统你还在工作；长时间不调用任何 code_audit_* 工具会被当成中断）。
8. 结束前必须调用 code_audit_pass_finish：全部读完用 done，没读完用 partial 并在 summary 里写原因，出错用 failed。`

func renderPassPrompt(a *Audit, p *PassPlan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "你是一次代码安全审计里的第 %s 路（审计 %s，共 %d 路）。目标源码目录：%s\n", p.PassID, a.AuditID, a.Config.Passes, a.Target)
	b.WriteString(scopeText(a.Config.Scope) + "\n\n")
	b.WriteString("第一步：调用 code_audit_pass_start，参数 audit_id=" + a.AuditID + "，pass_id=" + p.PassID + "。它返回你的分工和限额。\n\n")
	b.WriteString("你的分工：\n")
	switch p.Kind {
	case "module":
		b.WriteString("模块路：负责下面这些目录，对其中的全部漏洞类型做完整审计；调用链跨出这些目录时可以跟进。\n")
		for _, u := range p.Units {
			b.WriteString("- " + u + "\n")
		}
		b.WriteString("（「x/*」表示 x 目录下直接的文件，「./*」表示仓库根目录下直接的文件，都不含子目录。）\n")
	case "class":
		b.WriteString("类型路：在整个范围内只找下面这一类漏洞，要找得比通用审计深。\n" + classList(p.FocusClasses))
	case "global":
		view := ""
		if len(p.FocusClasses) > 0 {
			view = strings.TrimPrefix(p.FocusClasses[0], "view:")
		}
		b.WriteString(viewText[view] + "\n")
	}
	fmt.Fprintf(&b, "\n阅读策略（第 %d 种）：%s\n多路会重复同一分工，换不同的切入点是为了提高命中率，请按这个策略开始，读完后再补其他地方。\n", p.Seed%len(seedStrategies)+1, seedStrategies[p.Seed%len(seedStrategies)])
	if len(a.Config.Focus) > 0 {
		b.WriteString("\n用户特别关注：" + strings.Join(a.Config.Focus, "；") + "\n")
	}
	b.WriteString("\n漏洞类型 vuln_class 只能取：" + strings.Join(ClassIDs(), "、") + "（不确定用 other）。severity 取 informational/low/medium/high/critical，confidence 取 low/medium/high。\n\n")
	b.WriteString(commonRules)
	b.WriteString("\n")
	return b.String()
}

// RenderShardPrompt is the prompt of one verification task.
func renderShardPrompt(a *Audit, sh *Shard) string {
	var b strings.Builder
	fmt.Fprintf(&b, "你是一次代码安全审计的独立验证者（审计 %s，验证分片 %s，共 %d 条待验证）。目标源码目录：%s\n\n", a.AuditID, sh.ShardID, len(sh.MergeKeys), a.Target)
	b.WriteString("你没有参与前面的审计。下面每一条是别人报告的疑似漏洞，你的任务是尽力证伪它，而不是帮它成立。\n\n")
	b.WriteString("流程：反复调用 code_audit_verify_next（audit_id=" + a.AuditID + "，shard_id=" + sh.ShardID + "）取下一条，直到它返回 done。对每一条：\n")
	b.WriteString("1. 自己读源码，核对触发点、数据来源和调用链是否真实存在，攻击者输入能否到达触发点，路径上有没有校验、转义、权限检查或框架层的防护。\n")
	b.WriteString("2. 用 code_audit_verify_put 给出结论：confirmed（你独立确认了可被利用，至少给一条 evidence：file、line、说明）；rejected（给出反证 counter_evidence，至少一条，指出哪一行的什么保护使它不成立）；inconclusive（读不出结论，说明缺什么）。\n")
	b.WriteString("3. reason 至少 20 字，写清依据。reachability 取 reachable、conditional、unreachable、unknown。如果严重度明显偏高或偏低，在 severity 里给出你的判断。\n")
	b.WriteString("4. 需要更多上下文时用 code_audit_candidate_peek 或直接读文件。\n\n")
	b.WriteString("规则：只读源码，不编译、不运行、不联网访问目标，不修改文件，不读取审计数据目录。不要因为报告写得有道理就确认，也不要因为不确定就否定；不确定用 inconclusive。\n")
	b.WriteString("全部处理完后调用 code_audit_verify_finish。\n")
	return b.String()
}
