import { Fragment } from "react";
import type { MouseEvent, ReactNode } from "react";
import { openUrl } from "@tauri-apps/plugin-opener";
import { isTauri } from "../lib/api";

/** 列表行：前导缩进 + 无序符号或数字序号 + 内容。 */
const LIST_RE = /^(\s*)(?:([-*+])|(\d+)[.)])\s+(.*)$/;
/** 表格分隔行：| --- | :---: |，允许单列与省略两端竖线。 */
const TABLE_SEP_RE = /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/;

function handleLink(e: MouseEvent<HTMLAnchorElement>, url: string) {
  e.preventDefault();
  if (isTauri) {
    void openUrl(url).catch(() => {
      void navigator.clipboard.writeText(url).catch(() => undefined);
    });
  } else {
    window.open(url, "_blank", "noopener,noreferrer");
  }
}

/**
 * 行内 Markdown：转义、行内代码、链接、粗体 / 斜体 / 删除线。
 * 只生成 React 节点，不拼 HTML 字符串，模型输出里的标签按纯文本展示，不存在注入面。
 */
function renderInline(text: string, prefix: string): ReactNode[] {
  const nodes: ReactNode[] = [];
  let buf = "";
  let i = 0;
  let n = 0;
  const flush = () => {
    if (buf) {
      nodes.push(buf);
      buf = "";
    }
  };
  const push = (node: ReactNode) => {
    flush();
    nodes.push(node);
  };

  while (i < text.length) {
    const ch = text[i];

    // 反斜杠转义常见 Markdown 标点
    if (ch === "\\" && i + 1 < text.length && "\\`*_{}[]()#+-.!~|>".includes(text[i + 1])) {
      buf += text[i + 1];
      i += 2;
      continue;
    }

    // 行内代码：允许连续多个反引号，内部不再解析
    if (ch === "`") {
      let ticks = 1;
      while (text[i + ticks] === "`") ticks += 1;
      const fence = "`".repeat(ticks);
      const end = text.indexOf(fence, i + ticks);
      if (end > i + ticks) {
        push(
          <code key={`${prefix}-c${n++}`} className="md-code">
            {text.slice(i + ticks, end)}
          </code>,
        );
        i = end + ticks;
        continue;
      }
    }

    // 链接 [文字](地址)：仅放行 http(s) 与 mailto，其余按普通文本处理
    if (ch === "[") {
      const close = text.indexOf("](", i + 1);
      if (close > i) {
        const end = text.indexOf(")", close + 2);
        if (end > close) {
          const label = text.slice(i + 1, close);
          const raw = text.slice(close + 2, end).trim().replace(/^<|>$/g, "");
          if (/^(https?:\/\/|mailto:)/i.test(raw)) {
            const key = `${prefix}-a${n++}`;
            push(
              <a
                key={key}
                href={raw}
                target="_blank"
                rel="noreferrer noopener"
                onClick={(e) => handleLink(e, raw)}
              >
                {renderInline(label || raw, `${key}-l`)}
              </a>,
            );
            i = end + 1;
            continue;
          }
        }
      }
    }

    // 粗斜体 ***文字*** / ___文字___
    if (text.startsWith("***", i) || text.startsWith("___", i)) {
      const mark = text.slice(i, i + 3);
      const end = text.indexOf(mark, i + 3);
      if (end > i + 3) {
        const key = `${prefix}-bi${n++}`;
        push(
          <strong key={key}>
            <em>{renderInline(text.slice(i + 3, end), `${key}-i`)}</em>
          </strong>,
        );
        i = end + 3;
        continue;
      }
    }

    // 粗体 **文字** / __文字__；下划线不处理单字符斜体，避免误伤 ping_host 这类标识符
    if (text.startsWith("**", i) || text.startsWith("__", i)) {
      const mark = text.slice(i, i + 2);
      const end = text.indexOf(mark, i + 2);
      if (end > i + 2) {
        const key = `${prefix}-b${n++}`;
        push(<strong key={key}>{renderInline(text.slice(i + 2, end), `${key}-s`)}</strong>);
        i = end + 2;
        continue;
      }
    }

    // 删除线 ~~文字~~
    if (text.startsWith("~~", i)) {
      const end = text.indexOf("~~", i + 2);
      if (end > i + 2) {
        const key = `${prefix}-d${n++}`;
        push(<del key={key}>{renderInline(text.slice(i + 2, end), `${key}-s`)}</del>);
        i = end + 2;
        continue;
      }
    }

    // 斜体 *文字*：两侧不能紧邻空白或星号
    if (ch === "*" && i + 1 < text.length && text[i + 1] !== " " && text[i + 1] !== "*") {
      const end = text.indexOf("*", i + 1);
      if (end > i + 1 && text[end - 1] !== " " && text[end + 1] !== "*") {
        const key = `${prefix}-e${n++}`;
        push(<em key={key}>{renderInline(text.slice(i + 1, end), `${key}-s`)}</em>);
        i = end + 1;
        continue;
      }
    }

    buf += ch;
    i += 1;
  }
  flush();
  return nodes;
}

function indentWidth(s: string): number {
  return s.replace(/\t/g, "  ").length;
}

function isTableSeparator(line: string): boolean {
  return line.includes("-") && TABLE_SEP_RE.test(line);
}

function splitTableRow(line: string): string[] {
  let s = line.trim();
  if (s.startsWith("|")) s = s.slice(1);
  if (s.endsWith("|")) s = s.slice(0, -1);
  const cells: string[] = [];
  let cur = "";
  for (let i = 0; i < s.length; i += 1) {
    if (s[i] === "\\" && s[i + 1] === "|") {
      cur += "|";
      i += 1;
      continue;
    }
    if (s[i] === "|") {
      cells.push(cur.trim());
      cur = "";
      continue;
    }
    cur += s[i];
  }
  cells.push(cur.trim());
  return cells;
}

function isTableStart(lines: string[], i: number): boolean {
  return lines[i].includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1]);
}

function isBlockStart(lines: string[], i: number): boolean {
  const line = lines[i];
  if (/^\s*(```+|~~~+)/.test(line)) return true;
  if (/^\s{0,3}#{1,6}\s+/.test(line)) return true;
  if (/^\s{0,3}([-*_])(\s*\1){2,}\s*$/.test(line)) return true;
  if (/^\s{0,3}>/.test(line)) return true;
  if (LIST_RE.test(line)) return true;
  return isTableStart(lines, i);
}

/** 解析有序 / 无序列表，按缩进递归嵌套；返回节点与下一个待处理行号。 */
function renderList(
  lines: string[],
  start: number,
  prefix: string,
  nextKey: () => string,
): [ReactNode, number] {
  const first = lines[start].match(LIST_RE);
  if (!first) return [null, start + 1];
  const baseIndent = indentWidth(first[1]);
  const ordered = Boolean(first[3]);
  const startNum = ordered ? Math.max(1, Number(first[3])) : 1;
  const items: ReactNode[][] = [];
  let cur: ReactNode[] | null = null;
  let i = start;
  let seq = 0;

  while (i < lines.length) {
    const line = lines[i];
    const m = line.match(LIST_RE);
    if (m) {
      const indent = indentWidth(m[1]);
      if (indent < baseIndent) break;
      if (indent === baseIndent) {
        if (Boolean(m[3]) !== ordered) break;
        cur = renderInline(m[4], `${prefix}-i${seq++}`);
        items.push(cur);
        i += 1;
        continue;
      }
      if (!cur) break;
      const [nested, next] = renderList(lines, i, `${prefix}-n${i}`, nextKey);
      cur.push(nested);
      i = next;
      continue;
    }
    if (!line.trim()) {
      const nm = (lines[i + 1] ?? "").match(LIST_RE);
      if (nm && indentWidth(nm[1]) === baseIndent && Boolean(nm[3]) === ordered) {
        i += 1;
        continue;
      }
      break;
    }
    // 缩进续行拼到当前列表项末尾
    if (cur && indentWidth(line) > baseIndent) {
      cur.push(<br key={`${prefix}-br${i}`} />, ...renderInline(line.trim(), `${prefix}-x${i}`));
      i += 1;
      continue;
    }
    break;
  }

  const Tag = ordered ? "ol" : "ul";
  const node = (
    <Tag
      key={nextKey()}
      className="md-list"
      start={ordered && startNum !== 1 ? startNum : undefined}
    >
      {items.map((parts, idx) => (
        <li key={idx}>{parts}</li>
      ))}
    </Tag>
  );
  return [node, i];
}

function renderBlocks(lines: string[], prefix: string): ReactNode[] {
  const out: ReactNode[] = [];
  let i = 0;
  let k = 0;
  const nextKey = () => `${prefix}-b${k++}`;

  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) {
      i += 1;
      continue;
    }

    // 围栏代码块：流式生成时围栏可能还没闭合，未闭合就吃到消息结尾
    const fence = line.match(/^\s*(```+|~~~+)\s*([\w+#.-]*)\s*$/);
    if (fence) {
      const marker = fence[1].slice(0, 3);
      const lang = fence[2];
      const code: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith(marker)) {
        code.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1;
      out.push(
        <pre key={nextKey()} className="md-pre" data-lang={lang || undefined}>
          <code>{code.join("\n")}</code>
        </pre>,
      );
      continue;
    }

    // 标题
    const heading = line.match(/^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/);
    if (heading) {
      const level = Math.min(heading[1].length, 4);
      const key = nextKey();
      out.push(
        <div key={key} className={`md-h md-h${level}`}>
          {renderInline(heading[2], key)}
        </div>,
      );
      i += 1;
      continue;
    }

    // 分隔线
    if (/^\s{0,3}([-*_])(\s*\1){2,}\s*$/.test(line)) {
      out.push(<hr key={nextKey()} className="md-hr" />);
      i += 1;
      continue;
    }

    // 引用块
    if (/^\s{0,3}>/.test(line)) {
      const quoted: string[] = [];
      while (i < lines.length && /^\s{0,3}>/.test(lines[i])) {
        quoted.push(lines[i].replace(/^\s{0,3}>\s?/, ""));
        i += 1;
      }
      const key = nextKey();
      out.push(
        <blockquote key={key} className="md-quote">
          {renderBlocks(quoted, key)}
        </blockquote>,
      );
      continue;
    }

    // 表格（GFM）：表头行 + 分隔行 + 数据行
    if (isTableStart(lines, i)) {
      const headers = splitTableRow(line);
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
        rows.push(splitTableRow(lines[i]));
        i += 1;
      }
      const key = nextKey();
      out.push(
        <div key={key} className="md-table-wrap">
          <table>
            <thead>
              <tr>
                {headers.map((cell, idx) => (
                  <th key={idx}>{renderInline(cell, `${key}-h${idx}`)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, rIdx) => (
                <tr key={rIdx}>
                  {headers.map((_, cIdx) => (
                    <td key={cIdx}>
                      {renderInline(row[cIdx] ?? "", `${key}-r${rIdx}c${cIdx}`)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    // 列表
    if (LIST_RE.test(line)) {
      const [node, next] = renderList(lines, i, `${prefix}-l${i}`, nextKey);
      out.push(node);
      i = next;
      continue;
    }

    // 段落：连续非空、非块起始行组成一段，段内换行保留为 <br/>
    const para: string[] = [];
    while (i < lines.length) {
      const l = lines[i];
      if (!l.trim()) break;
      if (para.length > 0 && isBlockStart(lines, i)) break;
      para.push(l);
      i += 1;
    }
    if (para.length > 0) {
      const key = nextKey();
      out.push(
        <p key={key} className="md-p">
          {para.map((l, idx) => (
            <Fragment key={idx}>
              {idx > 0 && <br />}
              {renderInline(l, `${key}-${idx}`)}
            </Fragment>
          ))}
        </p>,
      );
    } else {
      i += 1;
    }
  }
  return out;
}

/** 对话气泡里的 Markdown 渲染：支持标题、段落、列表、表格、引用、代码块与常见行内格式。 */
export default function Markdown({ text }: { text: string }) {
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  return <div className="md">{renderBlocks(lines, "md")}</div>;
}
