// How much of its stack a sandboxed run used.
//
// Once the stack is full no function can be called, not even the pretend browser's, so an action a sample
// takes at that point fails before anything can record it, and the sample can swallow the error. Nothing
// inside the sandbox can report that reliably. The interpreter keeps its stack in its WebAssembly memory
// though, which is all zero at the start of a run, so how far down the stack reached can be read from
// outside afterwards, where the sample can neither see nor undo it.

const TRIAL = 32 * 1024; // small, so that measuring works wherever a sample can run at all
let top; // the address a stack starts from, going down: the same in every fresh instance

/** Finds where the stack is by filling a small one, in an instance used for nothing else. */
async function findTop(start) {
  const { memory, context, dispose } = await start(TRIAL);
  try {
    context.evalCode('1').value?.dispose();
    const before = new Uint8Array(memory.buffer).slice();
    context.evalCode('(function f() { f(); })()').error?.dispose();
    const after = new Uint8Array(memory.buffer);
    // The stack is the one stretch of about its own size that changed.
    let from = -1;
    let last = -1;
    for (let at = 0; at <= before.length; at++) {
      if (at < before.length && before[at] === after[at]) continue;
      if (from >= 0 && at - last > 4096) {
        if (last - from > TRIAL * 0.75 && last - from < TRIAL * 1.5) return from + TRIAL;
        from = -1;
      }
      if (from < 0) from = at;
      last = at;
    }
  } finally {
    try { dispose(); } catch { /* released with the instance */ }
  }
  throw new Error('the stack of the sandbox could not be measured');
}

/**
 * Returns a function that gives the bytes of stack used so far in an instance's memory, up to `most`.
 * A stack of n bytes that was filled reads as about n. `start(stackBytes)` makes a fresh instance:
 * { memory, context, dispose }.
 */
export async function stackGauge(start) {
  top ??= await findTop(start);
  return (memory, most) => {
    const from = Math.max(0, top - most);
    const lowest = new Uint8Array(memory.buffer, from, top - from).findIndex(Boolean);
    return lowest < 0 ? 0 : top - from - lowest;
  };
}
