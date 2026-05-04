#!/bin/bash
# PR Review Agent
# 自动：diff分析、编码规范检查、安全漏洞检测、复杂逻辑摘要
set -euo pipefail

REPORT="/tmp/pr-review-report.md"
DIFF_FILE="/tmp/pr.diff"
SCORE_FILE="/tmp/review-score.txt"

# ---------- 辅助函数 ----------
section() {
  echo "" >> "$REPORT"
  echo "### $1" >> "$REPORT"
  echo "" >> "$REPORT"
}

put() {
  echo "$1" >> "$REPORT"
}

codeblock() {
  echo '```' >> "$REPORT"
  echo "$1" >> "$REPORT"
  echo '```' >> "$REPORT"
}

check_pattern() {
  local pattern="$1" severity="$2" title="$3" advice="$4"
  local matches
  matches=$(grep -n "$pattern" "$DIFF_FILE" || true)
  if [ -n "$matches" ]; then
    echo "Found: $title" >> /tmp/review-warnings.txt
    put "- [$severity] $title" >> "$REPORT"
    codeblock "$matches"
    put "  > 建议：$advice" >> "$REPORT"
    echo "1" >> "$SCORE_FILE"
  fi
}

init_report() {
  cat > "$REPORT" <<- EOF
## PR Review Agent 报告

> **PR**: #${PR_NUMBER:-unknown} | **变更文件数**: ${CHANGED_FILES:-0} | **文件类型**: ${FILE_EXTENSIONS:-N/A}
> **分支**: ${BASE_SHA:0:7}..${HEAD_SHA:0:7} | **审查时间**: $(date '+%Y-%m-%d %H:%M:%S')

---
EOF
}

# ---------- 1. Diff 变更范围分析 ----------
analyze_scope() {
  section "1. 变更范围分析"

  local files_added files_deleted files_modified
  files_added=$(git diff origin/main...HEAD --diff-filter=A --name-only | wc -l)
  files_deleted=$(git diff origin/main...HEAD --diff-filter=D --name-only | wc -l)
  files_modified=$(git diff origin/main...HEAD --diff-filter=M --name-only | wc -l)

  put "- **新增文件**: $files_added | **删除文件**: $files_deleted | **修改文件**: $files_modified"
  put "- **总变更行数**: $(wc -l < "$DIFF_FILE")"

  local lang_stats
  lang_stats=$(git diff origin/main...HEAD --name-only | grep -oE '\.[a-z]+$' | sort | uniq -c | sort -rn | head -5)
  if [ -n "$lang_stats" ]; then
    put ""; put "按文件类型分布："; codeblock "$lang_stats"
  fi

  # 检测风险区域
  local risk_files
  risk_files=$(git diff origin/main...HEAD --name-only | grep -iE '(config|secret|password|credential|\.env|token)' || true)
  if [ -n "$risk_files" ]; then
    put ""
    put "- ⚠️ **敏感文件变更**:"
    codeblock "$risk_files"
  fi
}

# ---------- 2. 编码规范检查 ----------
check_code_style() {
  section "2. 编码规范检查"

  # 2a. 检查调试代码残留
  check_pattern '(console\.log|print\(|printf|fmt\.Print|puts|p\b|debugger)' \
    "中" "调试代码残留" "移除调试输出，使用日志框架替代"

  # 2b. 检查 TODO/FIXME
  local todos
  todos=$(grep -n 'TODO\|FIXME\|HACK\|XXX\|WORKAROUND' "$DIFF_FILE" || true)
  if [ -n "$todos" ]; then
    put "- [信息] 存在待办标记（TODO/FIXME/HACK）"
    codeblock "$todos"
    put "  > 建议：评估是否在当前 PR 中处理，或创建跟踪 Issue"
  fi

  # 2c. 检查文件长度
  local large_files=()
  while IFS= read -r file; do
    [ -z "$file" ] && continue
    if [ -f "$file" ]; then
      local lines
      lines=$(wc -l < "$file")
      if [ "$lines" -gt 400 ]; then
        large_files+=("$file ($lines 行)")
      fi
    fi
  done < <(git diff origin/main...HEAD --name-only)
  if [ ${#large_files[@]} -gt 0 ]; then
    put "- [建议] 以下文件超过 400 行，建议拆分："
    for f in "${large_files[@]}"; do
      put "  - $f"
    done
  fi

  # 2d. 检查魔法数字
  check_pattern '(?<!\w)(if|else if|case|return|switch|while|for)\s*\(?[^)]*\b[0-9]{4,}\b' \
    "建议" "魔法数字（Magic Number）" "将常量提取为具名常量或枚举"
}

# ---------- 3. 安全漏洞检测 ----------
check_security() {
  section "3. 安全漏洞检测"

  # 3a. SQL 注入
  check_pattern '(executeQuery|executeUpdate|rawQuery|query\s*\()["\x27]\s*\+\s*' \
    "严重" "SQL 注入风险" "使用参数化查询或 ORM 预编译语句，禁止字符串拼接 SQL"

  check_pattern 'SELECT\s+.*\s+FROM\s+.*\s*[\+%]' \
    "严重" "SQL 注入风险（字符串拼接 SELECT）" "使用参数化查询替代字符串拼接"

  # 3b. XSS
  check_pattern '(innerHTML|outerHTML|dangerouslySetInnerHTML|v-html|dangerouslySetInnerHTML)' \
    "高" "XSS 风险（直接 HTML 注入）" "使用 textContent / innerText / sanitize 库处理用户输入"

  check_pattern '(eval\(|setTimeout\s*\([\x27"\`]|setInterval\s*\([\x27"\`]|new Function\()' \
    "严重" "动态代码执行风险" "禁止使用 eval / 动态 setTimeout，使用安全的替代方案"

  # 3c. 硬编码密钥
  check_pattern '(-----BEGIN\s*(RSA|EC|DSA|PGP|OPENSSH)\s*PRIVATE\s*KEY-----)' \
    "严重" "硬编码私钥" "使用密钥管理服务（Vault / AWS Secrets Manager / 环境变量）"

  check_pattern '(password\s*[:=]\s*["\x27][^"\x27]{3,}|secret\s*[:=]\s*["\x27][^"\x27]{3,}|api[_-]?key\s*[:=]\s*["\x27][^"\x27]{8,})' \
    "高" "疑似硬编码凭据" "使用环境变量或密钥管理服务"

  check_pattern '(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{32,}|ghp_[A-Za-z0-9]{36,}|gho_[A-Za-z0-9]{36,})' \
    "严重" "云服务/API 密钥泄漏" "立即轮换该密钥，使用 CI 密钥变量注入"

  # 3d. 路径遍历
  check_pattern '(readFile|readFileSync|writeFile|writeFileSync|existsSync|unlinkSync|createReadStream)\s*\([^)]*req\.' \
    "高" "路径遍历风险" "使用 path.resolve + 白名单校验，限制文件访问范围"

  # 3e. 依赖注入检查
  check_pattern '(child_process\.exec\(|execSync\(|spawn\s*\([^,]*,\s*["\x27]\s*\$|system\(|passthru\(|shell_exec)' \
    "严重" "命令注入风险" "使用 execFile / spawn（参数分离模式），避免 shell 执行"
}

# ---------- 4. 复杂逻辑解释 ----------
analyze_complexity() {
  section "4. 复杂逻辑摘要"

  # 检测复杂函数（大块新增代码）
  local diff_content
  diff_content=$(cat "$DIFF_FILE")

  # 检测新增的大块代码（>=15行连续新增）
  local large_additions
  large_additions=$(grep -n '^+' "$DIFF_FILE" | grep -v '^+[[:space:]]*$' | grep -v '^+import' | grep -v '^+//' | grep -v '^+#' | grep -v '^+/\*' | grep -v '^+ \*' || true)

  # 检测正则表达式变更
  local regex_changes
  regex_changes=$(grep -nE '/([^/]+)/\.(test|exec|match)' "$DIFF_FILE" || true)
  if [ -n "$regex_changes" ]; then
    put "- 涉及正则表达式变更，建议补充边界测试用例"
  fi

  # 检测异步/并发变更
  local async_changes
  async_changes=$(grep -nE '(async|await|Promise|\.then\(|callback|setTimeout|setInterval|lock|mutex|semaphore)' "$DIFF_FILE" || true)
  if [ -n "$async_changes" ]; then
    put "- 涉及异步/并发逻辑变更，关注竞态条件和错误处理路径"
  fi

  # 检测数据库迁移
  local migration_changes
  migration_changes=$(grep -nE '(ALTER TABLE|CREATE TABLE|DROP TABLE|RENAME TABLE|ADD COLUMN|migrate|rollback)' "$DIFF_FILE" || true)
  if [ -n "$migration_changes" ]; then
    put "- 包含数据库 Schema 变更，确认包含回滚脚本"
  fi

  # 检测接口/协议变更
  local api_changes
  api_changes=$(git diff origin/main...HEAD --name-only | grep -iE '(api|endpoint|route|controller|service|grpc|proto)' || true)
  if [ -n "$api_changes" ]; then
    put "- 涉及 API/接口层变更，确认："
    put "  - 向后兼容性是否被破坏"
    put "  - 接口文档是否同步更新"
    put "  - 调用方是否需要适配"
  fi

  put ""; put "---"; put ""
  put "_以上由 PR Review Agent 自动生成，仅供参考，建议结合人工审查确认。_"
}

# ---------- 5. 评分汇总 ----------
summary() {
  local critical=0 high=0 medium=0 suggestion=0
  if [ -f /tmp/review-warnings.txt ]; then
    critical=$(grep -c '严重' /tmp/review-warnings.txt || true)
    high=$(grep -c '高' /tmp/review-warnings.txt || true)
    medium=$(grep -c '中' /tmp/review-warnings.txt || true)
    suggestion=$(grep -c '建议' /tmp/review-warnings.txt || true)
  fi

  local total=$((critical * 10 + high * 5 + medium * 2 + suggestion))
  local score=100
  [ "$total" -gt 80 ] && score=20
  [ "$total" -le 80 ] && score=$((100 - total))
  [ "$score" -lt 0 ] && score=0

  local badge="🟢"
  [ "$score" -lt 80 ] && badge="🟡"
  [ "$score" -lt 50 ] && badge="🔴"

  local header
  header=$(head -5 "$REPORT")
  cat > "$REPORT" <<- EOF
${header}

### 审查评分

| 指标 | 数值 |
|------|------|
| 🟢 代码质量评分 | **${score}/100** ${badge} |
| 🔴 严重问题 | ${critical} |
| 🟠 高风险问题 | ${high} |
| 🟡 中风险问题 | ${medium} |
| 🔵 建议项 | ${suggestion} |

---
EOF
}

# ---------- 执行 ----------
rm -f /tmp/review-warnings.txt "$SCORE_FILE"
init_report
analyze_scope
check_code_style
check_security
analyze_complexity
summary

echo "PR Review Agent 报告已生成: $REPORT"
exit 0
