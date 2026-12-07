// Node marks node:sqlite experimental and prints a warning on every command; agents read it as an error.
// Node's own printer is replaced by one that prints every other warning the same way.
process.removeAllListeners('warning');
process.on('warning',warning=>{
  if(warning.name==='ExperimentalWarning'&&warning.message.includes('SQLite'))return;
  process.stderr.write(`(node:${process.pid}) ${warning.name}: ${warning.message}\n`);
});
export {};
