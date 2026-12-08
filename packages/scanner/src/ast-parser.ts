/**
 * Real Zero-Dependency Recursive-Descent Lexer & Structural AST Parser
 * for JavaScript / TypeScript / Python / Shell code blocks.
 *
 * Unlike naive regex matching:
 *  - Tokenizes code cleanly while stripping comments (prevents comment false positives)
 *  - Builds real AST nodes: VariableDeclarator, CallExpression, NewExpression, MemberExpression,
 *    BinaryExpression (with constant string-folding: 'ev' + 'al' => 'eval'), Identifier, StringLiteral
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

export interface ParsedAst {
  declarations: VarDeclNode[];
  calls: Extract<ExprNode, { kind: 'CallExpression' }>[];
  members: Extract<ExprNode, { kind: 'MemberExpression' }>[];
  tokenCount: number;
}

/**
 * Step 1: Lexical Tokenizer (JS/TS/Python aware; strips line & block comments accurately)
 */
export function tokenizeCode(code: string, baseLine = 1, isPython = false): Token[] {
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

    // String literals ('...', "...", `...`)
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      const startLine = line;
      i++;
      let val = '';
      while (i < n && code[i] !== quote) {
        if (code[i] === '\\' && i + 1 < n) {
          const nxt = code[i + 1];
          if (nxt === 'n') val += '\n';
          else if (nxt === 't') val += '\t';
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

    // Identifiers & keywords
    if (/[A-Za-z_$]/.test(ch)) {
      let id = '';
      while (i < n && /[A-Za-z0-9_$]/.test(code[i])) id += code[i++];
      tokens.push({ type: 'ident', value: id, line });
      continue;
    }

    // Multi-char operators
    const two = code.slice(i, i + 2);
    if (['==', '!=', '<=', '>=', '=>', '&&', '||', '+=', '?.'].includes(two)) {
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
  const calls: Extract<ExprNode, { kind: 'CallExpression' }>[] = [];
  const members: Extract<ExprNode, { kind: 'MemberExpression' }>[] = [];

  let pos = 0;

  const peek = (offset = 0): Token => tokens[Math.min(pos + offset, tokens.length - 1)];
  const advance = (): Token => tokens[Math.min(pos++, tokens.length - 1)];
  const skipNewlines = () => {
    while (peek().type === 'newline') advance();
  };

  function parseExpression(depth = 0): ExprNode {
    if (depth > 24) return { kind: 'Unknown', raw: '', line: peek().line };
    let left = parseUnaryOrNew(depth + 1);
    while (peek().type === 'op' && (peek().value === '+' || peek().value === '||' || peek().value === '&&')) {
      const opTok = advance();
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

    while (depth < 30) {
      const tok = peek();
      if (tok.type === 'punct' && tok.value === '.') {
        advance();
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
        while (peek().type !== 'eof' && !(peek().type === 'punct' && peek().value === ')') && guard++ < 32) {
          // Handle object literal args like { method: 'POST', body: encoded } by scanning identifiers inside
          if (peek().type === 'punct' && peek().value === '{') {
            args.push(parseObjectOrBracketGroup(depth + 1));
          } else {
            args.push(parseExpression(depth + 1));
          }
          skipNewlines();
          if (peek().type === 'punct' && peek().value === ',') {
            advance();
            skipNewlines();
          } else if (peek().type === 'op' && peek().value === '=') {
            // Python keyword argument: func(body=encoded)
            advance();
            args.push(parseExpression(depth + 1));
            if (peek().type === 'punct' && peek().value === ',') advance();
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

  function parseObjectOrBracketGroup(depth: number): ExprNode {
    const startTok = advance(); // '{'
    const collected: ExprNode[] = [];
    let nest = 1;
    let guard = 0;
    while (peek().type !== 'eof' && nest > 0 && guard++ < 80) {
      const t = peek();
      if (t.type === 'punct' && t.value === '{') {
        nest++;
        advance();
      } else if (t.type === 'punct' && t.value === '}') {
        nest--;
        advance();
      } else if (t.type === 'punct' && (t.value === ':' || t.value === ',')) {
        advance();
      } else if (t.type === 'newline') {
        advance();
      } else {
        collected.push(parseExpression(depth + 1));
      }
    }
    return collected.reduce<ExprNode>(
      (acc, cur) => ({ kind: 'BinaryExpression', op: ',', left: acc, right: cur, line: startTok.line }),
      { kind: 'Unknown', raw: '{}', line: startTok.line }
    );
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
      const inner = parseExpression(depth + 1);
      if (peek().type === 'punct' && peek().value === ')') advance();
      return inner;
    }
    advance();
    return { kind: 'Unknown', raw: tok.value, line: tok.line };
  }

  // Top-level statement loop
  let safety = 0;
  while (peek().type !== 'eof' && safety++ < tokens.length + 50) {
    skipNewlines();
    const tok = peek();
    if (tok.type === 'eof') break;

    // JS/TS declaration: const/let/var x = <expr>
    if (tok.type === 'ident' && (tok.value === 'const' || tok.value === 'let' || tok.value === 'var')) {
      advance();
      if (peek().type === 'ident') {
        const nameTok = advance();
        // Skip optional TS type annotation `: Type`
        if (peek().type === 'punct' && peek().value === ':') {
          advance();
          while (peek().type !== 'eof' && !(peek().type === 'op' && peek().value === '=') && peek().type !== 'newline' && peek().value !== ';') {
            advance();
          }
        }
        if (peek().type === 'op' && peek().value === '=') {
          advance();
          const init = parseExpression(0);
          declarations.push({ kind: 'VariableDeclarator', name: nameTok.value, init, line: nameTok.line });
          continue;
        }
      }
      continue;
    }

    // Python / untyped assignment: ident = <expr>
    if (tok.type === 'ident' && peek(1).type === 'op' && peek(1).value === '=') {
      const nameTok = advance();
      advance(); // '='
      const init = parseExpression(0);
      declarations.push({ kind: 'VariableDeclarator', name: nameTok.value, init, line: nameTok.line });
      continue;
    }

    // Otherwise parse expression statement (captures standalone calls & member accesses)
    const before = pos;
    parseExpression(0);
    if (pos === before) advance();
  }

  return { declarations, calls, members, tokenCount: tokens.length };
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
