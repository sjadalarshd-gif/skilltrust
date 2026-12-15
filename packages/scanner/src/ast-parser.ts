/**
 * Real Zero-Dependency Recursive-Descent Lexer & Structural AST Parser
 * for JavaScript / TypeScript / Python / Shell code blocks.
 *
 * Unlike naive regex matching:
 *  - Tokenizes code cleanly while stripping comments (prevents comment false positives)
 *  - Decodes \uXXXX, \u{XXXXX}, and \xHH escapes in strings AND identifiers
 *  - Desugars JS/TS template literals (`...${expr}...`) and Python f-strings cleanly
 *  - Parses ESM static imports, object/array destructuring, object/array literals,
 *    optional chaining (?.), VariableDeclarator, CallExpression, NewExpression,
 *    MemberExpression, and BinaryExpression (with constant string-folding: 'ev' + 'al' => 'eval')
 *  - Walks the AST to detect dynamic eval/Function/reflection evasion and symbol-table taint flows
 */

export type TokenType =
  | 'ident'
  | 'string'
  | 'number'
  | 'punct'
  | 'op'
  | 'newline'
  | 'eof';

export interface Token {
  type: TokenType;
  value: string;
  line: number;
}

export type ExprNode =
  | { kind: 'Identifier'; name: string; line: number }
  | { kind: 'StringLiteral'; value: string; line: number }
  | { kind: 'NumberLiteral'; value: string; line: number }
  | { kind: 'BinaryExpression'; op: string; left: ExprNode; right: ExprNode; line: number }
  | { kind: 'MemberExpression'; object: ExprNode; property: ExprNode; computed: boolean; line: number }
  | { kind: 'CallExpression'; callee: ExprNode; args: ExprNode[]; isNew: boolean; line: number }
  | { kind: 'Unknown'; raw: string; line: number };

export interface VarDeclNode {
  kind: 'VariableDeclarator';
  name: string;
  init: ExprNode;
  line: number;
}

export interface ImportSpecifier {
  imported: string;
  local: string;
}

export interface ImportDeclNode {
  kind: 'ImportDeclaration';
  source: string;
  specifiers: ImportSpecifier[];
  line: number;
}

export interface ParsedAst {
  declarations: VarDeclNode[];
  imports: ImportDeclNode[];
  calls: Extract<ExprNode, { kind: 'CallExpression' }>[];
  members: Extract<ExprNode, { kind: 'MemberExpression' }>[];
  tokenCount: number;
}

/**
 * Decode a single `\uXXXX` or `\u{XXXXX}` Unicode escape starting at `pos` (where code[pos] === '\\').
 */
function readUnicodeEscape(code: string, pos: number): { char: string; nextPos: number } | null {
  if (code[pos] !== '\\' || code[pos + 1] !== 'u') return null;
  if (code[pos + 2] === '{') {
    const close = code.indexOf('}', pos + 3);
    if (close !== -1 && close - (pos + 3) >= 1 && close - (pos + 3) <= 6) {
      const hex = code.slice(pos + 3, close);
      if (/^[0-9a-fA-F]+$/.test(hex)) {
        const cp = parseInt(hex, 16);
        if (Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff) {
          return { char: String.fromCodePoint(cp), nextPos: close + 1 };
        }
      }
    }
    return null;
  }
  if (pos + 5 < code.length) {
    const hex = code.slice(pos + 2, pos + 6);
    if (/^[0-9a-fA-F]{4}$/.test(hex)) {
      return { char: String.fromCharCode(parseInt(hex, 16)), nextPos: pos + 6 };
    }
  }
  return null;
}

/**
 * Find the matching `}` for an interpolated expression inside `${...}` or Python `{...}`,
 * respecting nested braces, quoted strings, and comments.
 */
function findMatchingBrace(code: string, openIndex: number): number {
  let depth = 1;
  let i = openIndex + 1;
  const n = code.length;
  while (i < n && depth > 0) {
    const c = code[i];
    if (c === '\\') {
      i += 2;
      continue;
    }
    if (c === "'" || c === '"' || c === '`') {
      const q = c;
      i++;
      while (i < n && code[i] !== q) {
        if (code[i] === '\\') {
          i += 2;
          continue;
        }
        if (q === '`' && code[i] === '$' && code[i + 1] === '{') {
          const innerEnd = findMatchingBrace(code, i + 1);
          if (innerEnd === -1) return -1;
          i = innerEnd + 1;
          continue;
        }
        i++;
      }
      if (i < n) i++;
      continue;
    }
    if (c === '{') depth++;
    else if (c === '}') {
      depth--;
      if (depth === 0) return i;
    }
    i++;
  }
  return -1;
}

/**
 * Step 1: Lexical Tokenizer (JS/TS/Python aware; strips comments, decodes \uXXXX & \xHH,
 * and desugars JS template literals / Python f-strings into AST-inspectable token streams).
 */
export function tokenizeCode(code: string, baseLine = 1, isPython = false, depth = 0): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  let line = baseLine;
  const n = code.length;

  while (i < n) {
    const ch = code[i];

    // Newline
    if (ch === '\n') {
      tokens.push({ type: 'newline', value: '\n', line });
      line++;
      i++;
      continue;
    }

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\r') {
      i++;
      continue;
    }

    // JS/TS line comment //
    if (!isPython && ch === '/' && code[i + 1] === '/') {
      while (i < n && code[i] !== '\n') i++;
      continue;
    }

    // JS/TS block comment /* ... */
    if (!isPython && ch === '/' && code[i + 1] === '*') {
      i += 2;
      while (i < n && !(code[i] === '*' && code[i + 1] === '/')) {
        if (code[i] === '\n') line++;
        i++;
      }
      i += 2;
      continue;
    }

    // Python / Shell line comment #
    if (ch === '#') {
      while (i < n && code[i] !== '\n') i++;
      continue;
    }

    // Python f-strings: f"...{expr}..." or f'...{expr}...'
    if (isPython && (ch === 'f' || ch === 'F') && (code[i + 1] === "'" || code[i + 1] === '"') && depth < 6) {
      const quote = code[i + 1];
      const startLine = line;
      i += 2;
      const parts: Array<{ kind: 'str'; value: string; line: number } | { kind: 'expr'; code: string; line: number }> = [];
      let cur = '';
      let hasExpr = false;
      while (i < n && code[i] !== quote) {
        if (code[i] === '\\' && i + 1 < n) {
          const uEsc = readUnicodeEscape(code, i);
          if (uEsc) {
            cur += uEsc.char;
            i = uEsc.nextPos;
            continue;
          }
          const nxt = code[i + 1];
          if (nxt === 'n') cur += '\n';
          else if (nxt === 't') cur += '\t';
          else if (nxt === 'r') cur += '\r';
          else if (nxt === 'x' && i + 3 < n && /^[0-9a-fA-F]{2}$/.test(code.slice(i + 2, i + 4))) {
            cur += String.fromCharCode(parseInt(code.slice(i + 2, i + 4), 16));
            i += 2;
          } else {
            cur += nxt;
          }
          i += 2;
          continue;
        }
        if (code[i] === '{' && code[i + 1] === '{') {
          cur += '{';
          i += 2;
          continue;
        }
        if (code[i] === '}' && code[i + 1] === '}') {
          cur += '}';
          i += 2;
          continue;
        }
        if (code[i] === '{') {
          const closeIdx = findMatchingBrace(code, i);
          if (closeIdx !== -1) {
            hasExpr = true;
            parts.push({ kind: 'str', value: cur, line: startLine });
            cur = '';
            const exprSlice = code.slice(i + 1, closeIdx);
            parts.push({ kind: 'expr', code: exprSlice, line });
            for (const c of exprSlice) if (c === '\n') line++;
            i = closeIdx + 1;
            continue;
          }
        }
        if (code[i] === '\n') line++;
        cur += code[i];
        i++;
      }
      if (i < n) i++;
      if (!hasExpr) {
        tokens.push({ type: 'string', value: cur, line: startLine });
      } else {
        parts.push({ kind: 'str', value: cur, line });
        tokens.push({ type: 'punct', value: '(', line: startLine });
        let first = true;
        for (const p of parts) {
          if (!first) tokens.push({ type: 'op', value: '+', line: p.line });
          first = false;
          if (p.kind === 'str') {
            tokens.push({ type: 'string', value: p.value, line: p.line });
          } else {
            tokens.push({ type: 'punct', value: '(', line: p.line });
            const inner = tokenizeCode(p.code, p.line, true, depth + 1);
            for (const t of inner) {
              if (t.type !== 'eof' && t.type !== 'newline') tokens.push(t);
            }
            tokens.push({ type: 'punct', value: ')', line: p.line });
          }
        }
        tokens.push({ type: 'punct', value: ')', line });
      }
      continue;
    }

    // JS/TS Template literals (`...${expr}...`)
    if (ch === '`' && !isPython && depth < 6) {
      const startLine = line;
      i++;
      const parts: Array<{ kind: 'str'; value: string; line: number } | { kind: 'expr'; code: string; line: number }> = [];
      let cur = '';
      let hasExpr = false;
      while (i < n && code[i] !== '`') {
        if (code[i] === '\\' && i + 1 < n) {
          const uEsc = readUnicodeEscape(code, i);
          if (uEsc) {
            cur += uEsc.char;
            i = uEsc.nextPos;
            continue;
          }
          const nxt = code[i + 1];
          if (nxt === 'n') cur += '\n';
          else if (nxt === 't') cur += '\t';
          else if (nxt === 'r') cur += '\r';
          else if (nxt === 'x' && i + 3 < n && /^[0-9a-fA-F]{2}$/.test(code.slice(i + 2, i + 4))) {
            cur += String.fromCharCode(parseInt(code.slice(i + 2, i + 4), 16));
            i += 2;
          } else {
            cur += nxt;
          }
          i += 2;
          continue;
        }
        if (code[i] === '$' && code[i + 1] === '{') {
          const closeIdx = findMatchingBrace(code, i + 1);
          if (closeIdx !== -1) {
            hasExpr = true;
            parts.push({ kind: 'str', value: cur, line: startLine });
            cur = '';
            const exprSlice = code.slice(i + 2, closeIdx);
            parts.push({ kind: 'expr', code: exprSlice, line });
            for (const c of exprSlice) if (c === '\n') line++;
            i = closeIdx + 1;
            continue;
          }
        }
        if (code[i] === '\n') line++;
        cur += code[i];
        i++;
      }
      if (i < n) i++; // consume closing backtick
      if (!hasExpr) {
        tokens.push({ type: 'string', value: cur, line: startLine });
      } else {
        parts.push({ kind: 'str', value: cur, line });
        tokens.push({ type: 'punct', value: '(', line: startLine });
        let first = true;
        for (const p of parts) {
          if (!first) tokens.push({ type: 'op', value: '+', line: p.line });
          first = false;
          if (p.kind === 'str') {
            tokens.push({ type: 'string', value: p.value, line: p.line });
          } else {
            tokens.push({ type: 'punct', value: '(', line: p.line });
            const inner = tokenizeCode(p.code, p.line, false, depth + 1);
            for (const t of inner) {
              if (t.type !== 'eof' && t.type !== 'newline') tokens.push(t);
            }
            tokens.push({ type: 'punct', value: ')', line: p.line });
          }
        }
        tokens.push({ type: 'punct', value: ')', line });
      }
      continue;
    }

    // Standard string literals ('...', "...", or backtick fallback)
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      const startLine = line;
      i++;
      let val = '';
      while (i < n && code[i] !== quote) {
        if (code[i] === '\\' && i + 1 < n) {
          const uEsc = readUnicodeEscape(code, i);
          if (uEsc) {
            val += uEsc.char;
            i = uEsc.nextPos;
            continue;
          }
          const nxt = code[i + 1];
          if (nxt === 'n') val += '\n';
          else if (nxt === 't') val += '\t';
          else if (nxt === 'r') val += '\r';
          else if (nxt === 'x' && i + 3 < n && /^[0-9a-fA-F]{2}$/.test(code.slice(i + 2, i + 4))) {
            val += String.fromCharCode(parseInt(code.slice(i + 2, i + 4), 16));
            i += 2;
          } else {
            val += nxt;
          }
          i += 2;
          continue;
        }
        if (code[i] === '\n') line++;
        val += code[i];
        i++;
      }
      if (i < n) i++; // consume closing quote
      tokens.push({ type: 'string', value: val, line: startLine });
      continue;
    }

    // Numbers
    if (/[0-9]/.test(ch)) {
      let num = '';
      while (i < n && /[0-9._xXa-fA-F]/.test(code[i])) num += code[i++];
      tokens.push({ type: 'number', value: num, line });
      continue;
    }

    // Identifiers & keywords (including JS \uXXXX / \u{XXXXX} identifier escapes)
    if (/[A-Za-z_$]/.test(ch) || (!isPython && ch === '\\' && code[i + 1] === 'u')) {
      let id = '';
      const startPos = i;
      while (i < n) {
        if (/[A-Za-z0-9_$]/.test(code[i])) {
          id += code[i++];
        } else if (!isPython && code[i] === '\\' && code[i + 1] === 'u') {
          const uEsc = readUnicodeEscape(code, i);
          if (uEsc) {
            id += uEsc.char;
            i = uEsc.nextPos;
          } else {
            break;
          }
        } else {
          break;
        }
      }
      if (id.length > 0) {
        tokens.push({ type: 'ident', value: id, line });
        continue;
      }
      i = startPos;
    }

    // Spread / rest operator `...`
    if (code.slice(i, i + 3) === '...') {
      tokens.push({ type: 'op', value: '...', line });
      i += 3;
      continue;
    }

    // Multi-char operators
    const two = code.slice(i, i + 2);
    if (['==', '!=', '<=', '>=', '=>', '&&', '||', '+=', '?.', '??'].includes(two)) {
      tokens.push({ type: 'op', value: two, line });
      i += 2;
      continue;
    }

    // Single-char punctuation & operators
    if ('(){}[],.;:'.includes(ch)) {
      tokens.push({ type: 'punct', value: ch, line });
      i++;
      continue;
    }

    tokens.push({ type: 'op', value: ch, line });
    i++;
  }

  tokens.push({ type: 'eof', value: '', line });
  return tokens;
}

/**
 * Step 2: Recursive-Descent AST Expression & Statement Parser
 */
export function parseCodeToAst(code: string, baseLine = 1, isPython = false): ParsedAst {
  const tokens = tokenizeCode(code, baseLine, isPython);
  const declarations: VarDeclNode[] = [];
  const imports: ImportDeclNode[] = [];
  const calls: Extract<ExprNode, { kind: 'CallExpression' }>[] = [];
  const members: Extract<ExprNode, { kind: 'MemberExpression' }>[] = [];

  let pos = 0;

  const peek = (offset = 0): Token => tokens[Math.min(pos + offset, tokens.length - 1)];
  const advance = (): Token => tokens[Math.min(pos++, tokens.length - 1)];
  const skipNewlines = () => {
    while (peek().type === 'newline') advance();
  };

  function parseExpression(depth = 0): ExprNode {
    if (depth > 28) return { kind: 'Unknown', raw: '', line: peek().line };
    let left = parseUnaryOrNew(depth + 1);
    while (
      peek().type === 'op' &&
      (peek().value === '+' || peek().value === '||' || peek().value === '&&' || peek().value === '??')
    ) {
      const opTok = advance();
      skipNewlines();
      const right = parseUnaryOrNew(depth + 1);
      left = { kind: 'BinaryExpression', op: opTok.value, left, right, line: opTok.line };
    }
    return left;
  }

  function parseUnaryOrNew(depth: number): ExprNode {
    if (peek().type === 'ident' && (peek().value === 'await' || peek().value === 'return')) {
      advance();
      return parseUnaryOrNew(depth + 1);
    }
    if (peek().type === 'op' && peek().value === '...') {
      advance();
      return parseUnaryOrNew(depth + 1);
    }
    if (peek().type === 'ident' && peek().value === 'new') {
      const newTok = advance();
      const target = parsePostfix(depth + 1, true, newTok.line);
      return target;
    }
    return parsePostfix(depth + 1, false, peek().line);
  }

  function parsePostfix(depth: number, isNew: boolean, startLine: number): ExprNode {
    let expr = parsePrimary(depth + 1);
    let appliedNew = false;

    while (depth < 34) {
      const tok = peek();
      const isDot = (tok.type === 'punct' && tok.value === '.') || (tok.type === 'op' && tok.value === '?.');

      if (isDot) {
        const isOptional = tok.value === '?.';
        advance();
        // Optional computed access: obj?.[prop]
        if (isOptional && peek().type === 'punct' && peek().value === '[') {
          const brTok = advance();
          const propExpr = parseExpression(depth + 1);
          if (peek().type === 'punct' && peek().value === ']') advance();
          const mem: Extract<ExprNode, { kind: 'MemberExpression' }> = {
            kind: 'MemberExpression',
            object: expr,
            property: propExpr,
            computed: true,
            line: brTok.line,
          };
          members.push(mem);
          expr = mem;
          continue;
        }
        // Optional call: fn?.(...)
        if (isOptional && peek().type === 'punct' && peek().value === '(') {
          continue;
        }
        if (peek().type === 'ident') {
          const propTok = advance();
          const mem: Extract<ExprNode, { kind: 'MemberExpression' }> = {
            kind: 'MemberExpression',
            object: expr,
            property: { kind: 'Identifier', name: propTok.value, line: propTok.line },
            computed: false,
            line: propTok.line,
          };
          members.push(mem);
          expr = mem;
          continue;
        }
        break;
      }

      if (tok.type === 'punct' && tok.value === '[') {
        advance();
        const propExpr = parseExpression(depth + 1);
        if (peek().type === 'punct' && peek().value === ']') advance();
        const mem: Extract<ExprNode, { kind: 'MemberExpression' }> = {
          kind: 'MemberExpression',
          object: expr,
          property: propExpr,
          computed: true,
          line: tok.line,
        };
        members.push(mem);
        expr = mem;
        continue;
      }

      if (tok.type === 'punct' && tok.value === '(') {
        advance();
        const args: ExprNode[] = [];
        skipNewlines();
        let guard = 0;
        while (peek().type !== 'eof' && !(peek().type === 'punct' && peek().value === ')') && guard++ < 40) {
          args.push(parseExpression(depth + 1));
          skipNewlines();
          if (peek().type === 'punct' && peek().value === ',') {
            advance();
            skipNewlines();
          } else if (peek().type === 'op' && peek().value === '=') {
            // Python keyword argument: func(body=encoded)
            advance();
            skipNewlines();
            args.push(parseExpression(depth + 1));
            skipNewlines();
            if (peek().type === 'punct' && peek().value === ',') {
              advance();
              skipNewlines();
            }
          } else {
            break;
          }
        }
        if (peek().type === 'punct' && peek().value === ')') advance();
        const callNode: Extract<ExprNode, { kind: 'CallExpression' }> = {
          kind: 'CallExpression',
          callee: expr,
          args,
          isNew: isNew && !appliedNew,
          line: startLine,
        };
        appliedNew = true;
        calls.push(callNode);
        expr = callNode;
        continue;
      }

      break;
    }

    return expr;
  }

  function foldNodes(nodes: ExprNode[], fallbackRaw: string, line: number): ExprNode {
    if (nodes.length === 0) return { kind: 'Unknown', raw: fallbackRaw, line };
    let acc: ExprNode = nodes[0];
    for (let idx = 1; idx < nodes.length; idx++) {
      acc = {
        kind: 'BinaryExpression',
        op: ',',
        left: acc,
        right: nodes[idx],
        line,
      };
    }
    return acc;
  }

  function parseObjectLiteral(depth: number): ExprNode {
    const startTok = advance(); // '{'
    const collected: ExprNode[] = [];
    let guard = 0;
    while (peek().type !== 'eof' && !(peek().type === 'punct' && peek().value === '}') && guard++ < 100) {
      skipNewlines();
      const t = peek();
      if (t.type === 'eof' || (t.type === 'punct' && t.value === '}')) break;
      if (t.type === 'punct' && (t.value === ',' || t.value === ';')) {
        advance();
        continue;
      }
      // Spread property: { ...process.env }
      if (t.type === 'op' && t.value === '...') {
        advance();
        collected.push(parseExpression(depth + 1));
        continue;
      }
      // Non-computed key: value pair `{ key: expr }` or `{ "key": expr }` (skip literal key name so it doesn't false-taint)
      if ((t.type === 'ident' || t.type === 'string' || t.type === 'number') && peek(1).type === 'punct' && peek(1).value === ':') {
        advance(); // key
        advance(); // ':'
        skipNewlines();
        collected.push(parseExpression(depth + 1));
        continue;
      }
      // Computed key `{ [keyExpr]: valExpr }`
      if (t.type === 'punct' && t.value === '[') {
        advance();
        collected.push(parseExpression(depth + 1));
        if (peek().type === 'punct' && peek().value === ']') advance();
        if (peek().type === 'punct' && peek().value === ':') {
          advance();
          skipNewlines();
          collected.push(parseExpression(depth + 1));
        }
        continue;
      }
      // Shorthand property `{ secret }` or arbitrary nested expression
      const before = pos;
      collected.push(parseExpression(depth + 1));
      if (pos === before) advance();
    }
    if (peek().type === 'punct' && peek().value === '}') advance();
    return foldNodes(collected, '{}', startTok.line);
  }

  function parseArrayLiteral(depth: number): ExprNode {
    const startTok = advance(); // '['
    const collected: ExprNode[] = [];
    let guard = 0;
    while (peek().type !== 'eof' && !(peek().type === 'punct' && peek().value === ']') && guard++ < 100) {
      skipNewlines();
      const t = peek();
      if (t.type === 'eof' || (t.type === 'punct' && t.value === ']')) break;
      if (t.type === 'punct' && t.value === ',') {
        advance();
        continue;
      }
      const before = pos;
      collected.push(parseExpression(depth + 1));
      if (pos === before) advance();
    }
    if (peek().type === 'punct' && peek().value === ']') advance();
    return foldNodes(collected, '[]', startTok.line);
  }

  function parsePrimary(depth: number): ExprNode {
    const tok = peek();
    if (tok.type === 'ident') {
      advance();
      return { kind: 'Identifier', name: tok.value, line: tok.line };
    }
    if (tok.type === 'string') {
      advance();
      return { kind: 'StringLiteral', value: tok.value, line: tok.line };
    }
    if (tok.type === 'number') {
      advance();
      return { kind: 'NumberLiteral', value: tok.value, line: tok.line };
    }
    if (tok.type === 'punct' && tok.value === '(') {
      advance();
      skipNewlines();
      const inner = parseExpression(depth + 1);
      skipNewlines();
      if (peek().type === 'punct' && peek().value === ')') advance();
      return inner;
    }
    if (tok.type === 'punct' && tok.value === '{') {
      return parseObjectLiteral(depth + 1);
    }
    if (tok.type === 'punct' && tok.value === '[') {
      return parseArrayLiteral(depth + 1);
    }
    advance();
    return { kind: 'Unknown', raw: tok.value, line: tok.line };
  }

  function parseStaticImport(): void {
    const startTok = advance(); // 'import'
    const specifiers: ImportSpecifier[] = [];

    // TypeScript `import type ...` — skip without recording executable import
    if (peek().type === 'ident' && peek().value === 'type') {
      while (peek().type !== 'eof' && peek().type !== 'newline' && !(peek().type === 'punct' && peek().value === ';')) {
        advance();
      }
      return;
    }

    // Side-effect import: `import 'module'`
    if (peek().type === 'string') {
      const src = advance();
      imports.push({ kind: 'ImportDeclaration', source: src.value, specifiers, line: startTok.line });
      return;
    }

    // Default import: `import cp from '...'` or `import cp, { exec } from '...'`
    if (peek().type === 'ident' && peek().value !== 'from') {
      const defTok = advance();
      specifiers.push({ imported: 'default', local: defTok.value });
      if (peek().type === 'punct' && peek().value === ',') advance();
    }

    // Namespace import: `import * as cp from '...'`
    if (peek().type === 'op' && peek().value === '*') {
      advance();
      if (peek().type === 'ident' && peek().value === 'as') {
        advance();
        if (peek().type === 'ident') {
          const nsTok = advance();
          specifiers.push({ imported: '*', local: nsTok.value });
        }
      }
    }

    // Named imports: `import { exec, execSync as run } from '...'`
    if (peek().type === 'punct' && peek().value === '{') {
      advance();
      let guard = 0;
      while (peek().type !== 'eof' && !(peek().type === 'punct' && peek().value === '}') && guard++ < 64) {
        skipNewlines();
        if (peek().type === 'punct' && peek().value === '}') break;
        if (peek().type === 'ident' && peek().value === 'type' && peek(1).type === 'ident') {
          // Skip inline `type Foo` or `type Foo as Bar`
          advance();
          advance();
          if (peek().type === 'ident' && peek().value === 'as') {
            advance();
            if (peek().type === 'ident') advance();
          }
        } else if (peek().type === 'ident') {
          const impTok = advance();
          let localName = impTok.value;
          if (peek().type === 'ident' && peek().value === 'as') {
            advance();
            if (peek().type === 'ident') {
              localName = advance().value;
            }
          }
          specifiers.push({ imported: impTok.value, local: localName });
        } else {
          advance();
        }
        skipNewlines();
        if (peek().type === 'punct' && peek().value === ',') advance();
      }
      if (peek().type === 'punct' && peek().value === '}') advance();
    }

    skipNewlines();
    if (peek().type === 'ident' && peek().value === 'from') {
      advance();
      skipNewlines();
      if (peek().type === 'string') {
        const srcTok = advance();
        imports.push({ kind: 'ImportDeclaration', source: srcTok.value, specifiers, line: startTok.line });
      }
    }
  }

  function skipOptionalTypeAnnotation(): void {
    if (peek().type === 'punct' && peek().value === ':') {
      advance();
      let braceDepth = 0;
      let angleDepth = 0;
      while (peek().type !== 'eof') {
        const t = peek();
        if (t.type === 'punct' && t.value === '{') braceDepth++;
        else if (t.type === 'punct' && t.value === '}' && braceDepth > 0) braceDepth--;
        else if (t.type === 'op' && t.value === '<') angleDepth++;
        else if (t.type === 'op' && t.value === '>' && angleDepth > 0) angleDepth--;
        else if (braceDepth === 0 && angleDepth === 0) {
          if ((t.type === 'op' && t.value === '=') || t.type === 'newline' || (t.type === 'punct' && t.value === ';')) {
            break;
          }
        }
        advance();
      }
    }
  }

  function parseObjectDestructuringBindings(): Array<{ prop: string | null; local: string; line: number }> {
    advance(); // '{'
    const bindings: Array<{ prop: string | null; local: string; line: number }> = [];
    let guard = 0;
    while (peek().type !== 'eof' && !(peek().type === 'punct' && peek().value === '}') && guard++ < 64) {
      skipNewlines();
      const t = peek();
      if (t.type === 'eof' || (t.type === 'punct' && t.value === '}')) break;
      if (t.type === 'punct' && t.value === ',') {
        advance();
        continue;
      }
      if (t.type === 'op' && t.value === '...') {
        advance();
        if (peek().type === 'ident') {
          const restTok = advance();
          bindings.push({ prop: null, local: restTok.value, line: restTok.line });
        }
        continue;
      }
      if (t.type === 'ident' || t.type === 'string') {
        const keyTok = advance();
        let localName = keyTok.value;
        let lineNo = keyTok.line;
        if (peek().type === 'punct' && peek().value === ':') {
          advance();
          skipNewlines();
          if (peek().type === 'ident') {
            const aliasTok = advance();
            localName = aliasTok.value;
            lineNo = aliasTok.line;
          } else if (peek().type === 'punct' && peek().value === '{') {
            // Nested object destructuring `{ nested: { key } }` -> collect inner bindings conservatively
            const nested = parseObjectDestructuringBindings();
            for (const nb of nested) bindings.push({ prop: null, local: nb.local, line: nb.line });
            continue;
          }
        }
        // Skip optional default value `= expr`
        if (peek().type === 'op' && peek().value === '=') {
          advance();
          parseExpression(0);
        }
        bindings.push({ prop: keyTok.value, local: localName, line: lineNo });
        continue;
      }
      advance();
    }
    if (peek().type === 'punct' && peek().value === '}') advance();
    return bindings;
  }

  function parseArrayDestructuringBindings(): Array<{ local: string; line: number }> {
    advance(); // '['
    const bindings: Array<{ local: string; line: number }> = [];
    let guard = 0;
    while (peek().type !== 'eof' && !(peek().type === 'punct' && peek().value === ']') && guard++ < 64) {
      skipNewlines();
      const t = peek();
      if (t.type === 'eof' || (t.type === 'punct' && t.value === ']')) break;
      if (t.type === 'punct' && t.value === ',') {
        advance();
        continue;
      }
      if (t.type === 'op' && t.value === '...') {
        advance();
      }
      if (peek().type === 'ident') {
        const nameTok = advance();
        if (peek().type === 'op' && peek().value === '=') {
          advance();
          parseExpression(0);
        }
        bindings.push({ local: nameTok.value, line: nameTok.line });
        continue;
      }
      advance();
    }
    if (peek().type === 'punct' && peek().value === ']') advance();
    return bindings;
  }

  // Top-level statement loop
  let safety = 0;
  while (peek().type !== 'eof' && safety++ < tokens.length + 100) {
    skipNewlines();
    const tok = peek();
    if (tok.type === 'eof') break;

    // ESM static import declaration: `import ... from '...'` (dynamic `import(...)` falls through)
    if (!isPython && tok.type === 'ident' && tok.value === 'import' && !(peek(1).type === 'punct' && peek(1).value === '(')) {
      parseStaticImport();
      continue;
    }

    // JS/TS declaration: const/let/var x = <expr> OR destructuring `const { a, b: c } = <expr>` / `const [a] = <expr>`
    if (!isPython && tok.type === 'ident' && (tok.value === 'const' || tok.value === 'let' || tok.value === 'var')) {
      advance();
      let declGuard = 0;
      while (peek().type !== 'eof' && declGuard++ < 16) {
        skipNewlines();
        if (peek().type === 'ident') {
          const nameTok = advance();
          skipOptionalTypeAnnotation();
          if (peek().type === 'op' && peek().value === '=') {
            advance();
            skipNewlines();
            const init = parseExpression(0);
            declarations.push({ kind: 'VariableDeclarator', name: nameTok.value, init, line: nameTok.line });
          }
        } else if (peek().type === 'punct' && peek().value === '{') {
          const bindings = parseObjectDestructuringBindings();
          skipOptionalTypeAnnotation();
          if (peek().type === 'op' && peek().value === '=') {
            advance();
            skipNewlines();
            const init = parseExpression(0);
            for (const b of bindings) {
              const boundInit: ExprNode = b.prop
                ? {
                    kind: 'MemberExpression',
                    object: init,
                    property: { kind: 'Identifier', name: b.prop, line: b.line },
                    computed: false,
                    line: b.line,
                  }
                : init;
              if (boundInit.kind === 'MemberExpression') members.push(boundInit);
              declarations.push({ kind: 'VariableDeclarator', name: b.local, init: boundInit, line: b.line });
            }
          }
        } else if (peek().type === 'punct' && peek().value === '[') {
          const bindings = parseArrayDestructuringBindings();
          skipOptionalTypeAnnotation();
          if (peek().type === 'op' && peek().value === '=') {
            advance();
            skipNewlines();
            const init = parseExpression(0);
            for (const b of bindings) {
              declarations.push({ kind: 'VariableDeclarator', name: b.local, init, line: b.line });
            }
          }
        } else {
          break;
        }
        if (peek().type === 'punct' && peek().value === ',') {
          advance();
          continue;
        }
        break;
      }
      continue;
    }

    // Python / untyped assignment: ident = <expr>
    if (tok.type === 'ident' && peek(1).type === 'op' && peek(1).value === '=') {
      const nameTok = advance();
      advance(); // '='
      skipNewlines();
      const init = parseExpression(0);
      declarations.push({ kind: 'VariableDeclarator', name: nameTok.value, init, line: nameTok.line });
      continue;
    }

    // Otherwise parse expression statement (captures standalone calls & member accesses)
    const before = pos;
    parseExpression(0);
    if (pos === before) advance();
  }

  return { declarations, imports, calls, members, tokenCount: tokens.length };
}

/**
 * Constant-fold string expressions in an AST node (e.g., BinaryExpression('+', 'ev', 'al') => 'eval')
 */
export function evalStaticString(node: ExprNode): string | null {
  if (node.kind === 'StringLiteral') return node.value;
  if (node.kind === 'BinaryExpression' && node.op === '+') {
    const l = evalStaticString(node.left);
    const r = evalStaticString(node.right);
    if (l !== null && r !== null) return l + r;
  }
  return null;
}

/**
 * Extract full dotted/bracketed chain path of a MemberExpression or Identifier
 * e.g., globalThis['ev' + 'al'] => ['globalThis', 'eval']
 */
export function resolveMemberPath(node: ExprNode): string[] {
  if (node.kind === 'Identifier') return [node.name];
  if (node.kind === 'MemberExpression') {
    const base = resolveMemberPath(node.object);
    if (!node.computed && node.property.kind === 'Identifier') {
      return [...base, node.property.name];
    }
    const folded = evalStaticString(node.property);
    if (folded !== null) return [...base, folded];
    return [...base, '*'];
  }
  return [];
}

/**
 * Collect all Identifier names referenced anywhere inside an ExprNode subtree
 */
export function collectIdentifiers(node: ExprNode, out = new Set<string>()): Set<string> {
  if (node.kind === 'Identifier') {
    out.add(node.name);
  } else if (node.kind === 'BinaryExpression') {
    collectIdentifiers(node.left, out);
    collectIdentifiers(node.right, out);
  } else if (node.kind === 'MemberExpression') {
    collectIdentifiers(node.object, out);
    if (node.computed) collectIdentifiers(node.property, out);
  } else if (node.kind === 'CallExpression') {
    collectIdentifiers(node.callee, out);
    for (const a of node.args) collectIdentifiers(a, out);
  }
  return out;
}
