import { parse } from 'acorn';

/**
 * Parses code the way the analyzer reads it: as a module if it can be one, otherwise as a script.
 * `layer` allows a `return` outside a function, as code built at run time or an event handler may have.
 */
export function parseProgram(code, layer) {
  try {
    return parse(code, { ...options(layer), sourceType: 'module' });
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    return parseScript(code, layer);
  }
}

/** Parses code as a classic script, the way a browser runs a page's scripts and `eval` runs a layer. */
export function parseScript(code, layer) {
  return parse(code, { ...options(layer), sourceType: 'script' });
}

function options(layer) {
  return { ecmaVersion: 'latest', locations: true, allowHashBang: true, allowReturnOutsideFunction: layer };
}
