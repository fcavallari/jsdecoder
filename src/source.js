import prettier from "prettier";
import { validateSource } from './validate.js';

// Validation lives in its own module so the analyzer can be bundled without the formatter.
export { validateSource };

export async function beautify(source) {
  validateSource(source);
  try {
    return await prettier.format(source, { parser: "babel" });
  } catch {
    return source;
  }
}
