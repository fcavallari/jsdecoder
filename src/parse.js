import { parse } from 'acorn';

/**
 * Parses code the way the analyzer reads it: as a module if it can be one, otherwise as a script.
 * `layer` allows a `return` outside a function, as code built at run time or an event handler may have.
 */
export function parseProgram(code, layer) {
  try {
    return parseModule(code, layer);
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    return parseScript(code, layer);
  }
}

export function parseModule(code, layer) {
  return parse(code, { ...options(layer), sourceType: 'module' });
}

/** Parses code as a classic script, the way a browser runs a page's scripts and `eval` runs a layer. */
export function parseScript(code, layer) {
  return parse(code, { ...options(layer), sourceType: 'script' });
}

/** The statement that ends the directive prologue and how to leave an empty statement in its place. */
export function directiveBoundary(node, code) {
  const body = node.type === 'Program' ? node.body
    : node.body?.type === 'BlockStatement' &&
      (node.type === 'FunctionDeclaration' || node.type.endsWith('FunctionExpression')) ? node.body.body : undefined;
  const index = body?.findIndex((statement) => statement.directive === undefined) ?? -1;
  if (index < 0) return undefined;
  // The preceding directive can take the first semicolon as its own terminator.
  const separator = index > 0 && code[body[index - 1].end - 1] !== ';' ? ';;' : ';';
  return { statement: body[index], separator };
}

function options(layer) {
  return { ecmaVersion: 'latest', locations: true, allowHashBang: true, allowReturnOutsideFunction: layer };
}
