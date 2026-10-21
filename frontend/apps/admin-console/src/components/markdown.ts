/**
 * 极简 Markdown 解析器（只用于研判报告的展示）。
 *
 * 为什么不用现成的 Markdown → HTML 库再 `v-html`：报告正文是模型生成的
 * **不可信文本**，一旦允许 HTML 直出，一次提示词注入就能升级成 XSS。
 * 这里只产出结构化 token，由 Vue 用文本插值渲染，页面里不会出现任何
 * 来自报告的 HTML 标签；链接也只允许 http/https（其余按纯文本展示）。
 *
 * 支持范围：标题、段落、粗体、斜体、行内代码、链接、有序/无序列表、
 * 引用、代码块、分隔线与表格。未覆盖的语法按普通文本显示，不会报错。
 */

export interface InlineToken {
  type: 'text' | 'strong' | 'em' | 'code' | 'link';
  text: string;
  href?: string;
}

export interface ListItem {
  level: number;
  marker: string;
  tokens: InlineToken[];
}

export type Block =
  | { type: 'heading'; level: number; tokens: InlineToken[] }
  | { type: 'paragraph'; tokens: InlineToken[] }
  | { type: 'quote'; tokens: InlineToken[] }
  | { type: 'code'; language: string; content: string }
  | { type: 'list'; items: ListItem[] }
  | { type: 'table'; headers: InlineToken[][]; rows: InlineToken[][] }
  | { type: 'hr' };

const INLINE_PATTERN =
  /(`[^`\n]+`|\*\*[^*\n]+\*\*|__[^_\n]+__|\*[^*\n]+\*|_[^_\n]+_|\[[^\]\n]+\]\([^)\s]+\))/g;

function linkHref(raw: string): { label: string; href: string } | null {
  const match = raw.match(/^\[([^\]]+)\]\(([^)]+)\)$/);
  if (!match) return null;
  const label = match[1];
  const href = match[2];
  // 只放行 http/https：javascript:/data: 等协议按普通文本展示。
  return /^https?:\/\//i.test(href) ? { label, href } : null;
}

/** 解析一行内的格式；不处理嵌套（报告里的粗体/代码通常不会互相嵌套）。 */
export function parseInline(text: string): InlineToken[] {
  const tokens: InlineToken[] = [];
  let last = 0;

  for (const match of text.matchAll(INLINE_PATTERN)) {
    const index = match.index ?? 0;
    if (index > last) tokens.push({ type: 'text', text: text.slice(last, index) });

    const raw = match[0];
    if (raw.startsWith('`')) {
      tokens.push({ type: 'code', text: raw.slice(1, -1) });
    } else if (raw.startsWith('**') || raw.startsWith('__')) {
      tokens.push({ type: 'strong', text: raw.slice(2, -2) });
    } else if (raw.startsWith('*') || raw.startsWith('_')) {
      tokens.push({ type: 'em', text: raw.slice(1, -1) });
    } else {
      const link = linkHref(raw);
      if (link) tokens.push({ type: 'link', text: link.label, href: link.href });
      else tokens.push({ type: 'text', text: raw });
    }
    last = index + raw.length;
  }

  if (last < text.length) tokens.push({ type: 'text', text: text.slice(last) });
  return tokens.length ? tokens : [{ type: 'text', text }];
}

function isListLine(line: string): boolean {
  return /^\s*([-*+]|\d+[.)])\s+\S/.test(line);
}

function listMatch(line: string): RegExpMatchArray | null {
  return line.match(/^(\s*)([-*+]|\d+[.)])\s+(.*)$/);
}

function splitTableRow(line: string): string[] {
  return line
    .trim()
    .replace(/^\|/, '')
    .replace(/\|$/, '')
    .split('|')
    .map((cell) => cell.trim());
}

function isTableSeparator(line: string): boolean {
  if (!line.includes('|')) return false;
  const cells = splitTableRow(line);
  return cells.length > 0 && cells.every((cell) => /^:?-{3,}:?$/.test(cell.replace(/\s+/g, '')));
}

function isHorizontalRule(line: string): boolean {
  return /^([-*_])\1{2,}$/.test(line.replace(/\s+/g, ''));
}

/** 当前行是否开启一个新的块（用于在收集段落时正确收尾）。 */
function isBlockBoundary(lines: string[], index: number): boolean {
  const raw = lines[index] ?? '';
  const line = raw.trim();
  if (!line) return true;
  if (/^```/.test(line)) return true;
  if (/^#{1,6}\s+/.test(line)) return true;
  if (isHorizontalRule(line)) return true;
  if (line.startsWith('>')) return true;
  if (isListLine(raw)) return true;
  if (line.includes('|') && isTableSeparator(lines[index + 1] ?? '')) return true;
  return false;
}

export function parseMarkdown(source: string): Block[] {
  const lines = (source ?? '').replace(/\r\n?/g, '\n').split('\n');
  const blocks: Block[] = [];
  let index = 0;

  while (index < lines.length) {
    const raw = lines[index];
    const line = raw.trim();
    if (!line) {
      index += 1;
      continue;
    }

    // 围栏代码块
    const fence = line.match(/^```[ \t]*([\w+-]*)[ \t]*$/);
    if (fence) {
      const language = fence[1] ?? '';
      index += 1;
      const body: string[] = [];
      while (index < lines.length && !lines[index].trim().startsWith('```')) {
        body.push(lines[index]);
        index += 1;
      }
      if (index < lines.length) index += 1; // 跳过结束围栏
      blocks.push({ type: 'code', language, content: body.join('\n') });
      continue;
    }

    // 标题
    const heading = line.match(/^(#{1,6})\s+(.*)$/);
    if (heading) {
      blocks.push({
        type: 'heading',
        level: heading[1].length,
        tokens: parseInline(heading[2]),
      });
      index += 1;
      continue;
    }

    // 分隔线
    if (isHorizontalRule(line)) {
      blocks.push({ type: 'hr' });
      index += 1;
      continue;
    }

    // 引用
    if (line.startsWith('>')) {
      const quote: string[] = [];
      while (index < lines.length && lines[index].trim().startsWith('>')) {
        quote.push(lines[index].trim().replace(/^>\s?/, ''));
        index += 1;
      }
      blocks.push({ type: 'quote', tokens: parseInline(quote.join(' ')) });
      continue;
    }

    // 表格（表头 + 分隔行）
    if (line.includes('|') && isTableSeparator(lines[index + 1] ?? '')) {
      const headers = splitTableRow(line).map(parseInline);
      index += 2;
      const rows: InlineToken[][] = [];
      while (index < lines.length && lines[index].trim() && lines[index].includes('|')) {
        rows.push(splitTableRow(lines[index]).map(parseInline));
        index += 1;
      }
      blocks.push({ type: 'table', headers, rows });
      continue;
    }

    // 列表（同一块内允许不同缩进层级）
    if (isListLine(raw)) {
      const items: ListItem[] = [];
      while (index < lines.length && isListLine(lines[index])) {
        const match = listMatch(lines[index]);
        if (!match) break;
        const indent = match[1].replace(/\t/g, '  ').length;
        const marker = match[2];
        items.push({
          level: Math.min(3, Math.floor(indent / 2)),
          marker: /\d/.test(marker) ? marker.replace(/\)$/, '.') : '•',
          tokens: parseInline(match[3]),
        });
        index += 1;
      }
      blocks.push({ type: 'list', items });
      continue;
    }

    // 段落：连续的非空、非块起始行合并为一行（Markdown 的软换行语义）
    const paragraph: string[] = [];
    while (index < lines.length && !isBlockBoundary(lines, index)) {
      paragraph.push(lines[index].trim());
      index += 1;
    }
    if (paragraph.length === 0) {
      // 理论上每个分支都已覆盖；兜底避免异常输入造成死循环。
      index += 1;
      continue;
    }
    blocks.push({ type: 'paragraph', tokens: parseInline(paragraph.join(' ')) });
  }

  return blocks;
}
