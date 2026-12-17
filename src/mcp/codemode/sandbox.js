(async (names, invoke, log, source, fail) => {
  "use strict";
  const parse = JSON.parse;
  const stringify = JSON.stringify;
  const describe = Function.prototype.call.bind(Function.prototype.toString);
  const own = Object.getOwnPropertyDescriptor;
  const Type = TypeError;
  const ToolError = Error;
  // Keep the original failure private even if a script changes error.details.
  const failures = new WeakMap();
  const remember = failures.set.bind(failures);
  const lookup = failures.get.bind(failures);
  let missing;
  try {
    const code = source.trim().replace(/;$/, "").trimEnd();
    // Evaluate before installing the bridges. Only the arrow itself can run
    // with tool access, never a comma expression or a wrapper around it.
    if (!/^async(?:[ \t]*\(|[ \t]+[^\s(]+\s*=>)/.test(code)) {
      throw new Type("Expected an async arrow function");
    }
    const task = (0, eval)("\"use strict\"; (" + code + "\n)");
    if (typeof task !== "function" || describe(task) !== code) {
      throw new Type("Expected an async arrow function");
    }
    const tools = Object.create(null);
    for (const name of parse(names)) {
      tools[name] = async (args = {}) => {
        const response = parse(invoke(name, stringify(args)));
        if (own(response, "error")) {
          const error = new ToolError(response.error);
          remember(error, {name, code: response.error});
          error.details = response;
          throw error;
        }
        return response.result;
      };
    }
    const print = (...args) => log(args.map(value =>
      typeof value === "string" ? value : stringify(value)).join(" "));
    // Keep unavailable tools undefined for feature detection. QuickJS reports
    // only "not a function" when a caller tries to invoke one.
    const api = new Proxy(Object.freeze(tools), {
      get(target, key) {
        missing = typeof key === "string" && !(key in target) ? key : undefined;
        return target[key];
      }
    });
    Object.defineProperties(globalThis, {
      console: {value: Object.freeze({log: print, info: print, warn: print, error: print})},
      codemode: {value: api}
    });
    const result = await task();
    return stringify(result === undefined ? null : result);
  } catch (error) {
    const failure = lookup(error);
    if (failure) {
      fail(failure.name, failure.code, "");
    } else {
      const message = typeof error === "string" ? error : own(error ?? {}, "message")?.value;
      if (missing && error instanceof Type && message === "not a function") {
        fail(missing, "unknown_tool", "");
      } else {
        fail("", "javascript_exception", typeof message === "string" ? message : "");
      }
    }
    throw error;
  }
})
