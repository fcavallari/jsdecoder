// Recover the output of a local character-code loop feeding one direct eval.
// The entire sequence has to match before any numeric entries are processed.
const MAX_CHARACTERS = 16_384;

function identifier(node) {
  return node?.type === 'Identifier' ? node.name : undefined;
}

function declaration(node) {
  const entry = node?.type === 'VariableDeclaration' && node.declarations.length === 1
    ? node.declarations[0] : undefined;
  return identifier(entry?.id) ? entry : undefined;
}

function assignment(node) {
  const expression = node?.type === 'ExpressionStatement' ? node.expression : undefined;
  return expression?.type === 'AssignmentExpression' ? expression : undefined;
}

function value(node) {
  return node?.type === 'Literal' ? node.value : undefined;
}

export function decodeLiteralArrayEval(ast, evaluator) {
  const statements = [];
  for (const statement of ast.body) {
    if (statement.directive !== undefined || statement.type === 'EmptyStatement') continue;
    if (statements.push(statement) > 5) return undefined;
  }
  if (statements.length !== 5) return undefined;

  const [arrayStatement, outputStatement, temporaryStatement, loop, sink] = statements;
  const array = declaration(arrayStatement);
  const output = declaration(outputStatement);
  const temporary = declaration(temporaryStatement);
  if (array?.init?.type !== 'ArrayExpression' || value(output?.init) !== '' ||
      temporary?.init?.type !== 'Literal' ||
      outputStatement.kind === 'const' || temporaryStatement.kind === 'const' ||
      loop.type !== 'ForStatement' || loop.body.type !== 'BlockStatement' || loop.body.body.length !== 2) return undefined;

  const initial = declaration(loop.init);
  const implicit = loop.init?.type === 'AssignmentExpression' && loop.init.operator === '=' ? loop.init : undefined;
  const index = identifier(initial?.id ?? implicit?.left);
  const arrayName = array.id.name;
  const outputName = output.id.name;
  const temporaryName = temporary.id.name;
  if (!index || value(initial?.init ?? implicit?.right) !== 0 ||
      (implicit && ast.body.some(node => node.directive === 'use strict')) || loop.init?.kind === 'const' ||
      new Set([arrayName, outputName, temporaryName, index, 'String', 'eval']).size !== 6) return undefined;

  const length = loop.test?.right;
  if (loop.test?.type !== 'BinaryExpression' || loop.test.operator !== '<' || identifier(loop.test.left) !== index ||
      length?.type !== 'MemberExpression' || length.computed || identifier(length.object) !== arrayName ||
      identifier(length.property) !== 'length' || loop.update?.type !== 'UpdateExpression' ||
      loop.update.operator !== '++' || identifier(loop.update.argument) !== index) return undefined;

  const [subtractStatement, appendStatement] = loop.body.body;
  const subtract = assignment(subtractStatement);
  const expression = subtract?.right;
  const access = expression?.left;
  const offset = value(expression?.right);
  if (subtract?.operator !== '=' || identifier(subtract.left) !== temporaryName ||
      expression.type !== 'BinaryExpression' || expression.operator !== '-' || !Number.isSafeInteger(offset) ||
      access.type !== 'MemberExpression' || !access.computed ||
      identifier(access.object) !== arrayName || identifier(access.property) !== index) return undefined;

  const append = assignment(appendStatement);
  const sum = append?.right;
  const conversion = append?.operator === '+=' ? sum
    : append?.operator === '=' && sum.type === 'BinaryExpression' && sum.operator === '+' &&
      identifier(sum.left) === outputName ? sum.right : undefined;
  if (identifier(append?.left) !== outputName || conversion?.type !== 'CallExpression' || conversion.optional ||
      conversion.arguments.length !== 1 || identifier(conversion.arguments[0]) !== temporaryName ||
      conversion.callee.type !== 'MemberExpression' || conversion.callee.computed ||
      identifier(conversion.callee.object) !== 'String' || identifier(conversion.callee.property) !== 'fromCharCode' ||
      evaluator.nativeName(conversion.callee) !== 'String.fromCharCode') return undefined;

  const node = sink.type === 'ExpressionStatement' ? sink.expression : undefined;
  if (node?.type !== 'CallExpression' || node.optional || identifier(node.callee) !== 'eval' ||
      evaluator.nativeName(node.callee) !== 'eval' || node.arguments.length !== 1 ||
      identifier(node.arguments[0]) !== outputName) return undefined;

  const entries = array.init.elements;
  if (!entries.length || entries.length > MAX_CHARACTERS) return undefined;
  const characters = [];
  for (const entry of entries) {
    const literal = value(entry);
    const encoded = typeof literal === 'string' && /^-?[0-9]{1,16}$/.test(literal) ? Number(literal) : literal;
    if (!Number.isSafeInteger(encoded)) return undefined;
    const character = encoded - offset;
    if (character < 0 || character > 0xffff) return undefined;
    characters.push(String.fromCharCode(character));
  }
  return { node, code: characters.join('') };
}
