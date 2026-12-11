import { parse } from 'acorn';

/**
 * Parses code the way the analyzer reads it: as a module if it can be one, otherwise as a script.
 * `layer` allows a `return` outside a function, as code built at run time or an event handler may have.
 */
export function parseProgram(code, layer) {
  const options = { ecmaVersion: 'latest', locations: true, allowHashBang: true, allowReturnOutsideFunction: layer };
  try {
    return parse(code, { ...options, sourceType: 'module' });
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
    return parse(code, { ...options, sourceType: 'script' });
  }
}
