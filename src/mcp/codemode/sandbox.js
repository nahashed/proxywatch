((names, invoke, log, source) => {
  "use strict";
  const parse = JSON.parse;
  const stringify = JSON.stringify;
  const describe = Function.prototype.call.bind(Function.prototype.toString);
  const code = source.trim().replace(/;$/, "").trimEnd();
  // Evaluate before installing the bridges. Only the arrow itself can run
  // with tool access, never a comma expression or a wrapper around it.
  if (!/^async(?:[ \t]*\(|[ \t]+[^\s(]+\s*=>)/.test(code)) {
    throw new TypeError();
  }
  const task = (0, eval)("\"use strict\"; (" + code + "\n)");
  if (typeof task !== "function" || describe(task) !== code) {
    throw new TypeError();
  }
  const tools = Object.create(null);
  for (const name of parse(names)) {
    tools[name] = async (args = {}) => {
      const response = parse(invoke(name, stringify(args)));
      if (response.error) {
        const error = new Error(response.error);
        error.details = response;
        throw error;
      }
      return response.result;
    };
  }
  const print = (...args) => log(args.map(value =>
    typeof value === "string" ? value : stringify(value)).join(" "));
  Object.defineProperties(globalThis, {
    console: {value: Object.freeze({log: print, info: print, warn: print, error: print})},
    codemode: {value: Object.freeze(tools)}
  });
  return task().then(result => stringify(result === undefined ? null : result));
})
