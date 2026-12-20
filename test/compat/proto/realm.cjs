// The code-generation realm: a context whose Function may turn strings into code (made before lockdown).
const vm = require('node:vm');
const realm = vm.createContext({}, { codeGeneration: { strings: true, wasm: false } });
exports.Function = vm.runInContext('Function', realm);
