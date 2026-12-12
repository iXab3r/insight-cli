#!/usr/bin/env node
import './quiet-warnings.js';
import { runHosted } from '@eyeauras/cli-factory-ipc';
import { createDefinition } from './cli.js';
import { commandInput } from './arguments.js';

const argv = process.argv.slice(2);
const input = commandInput(argv, process.stdin);
process.exitCode = await runHosted({ entryPoint: import.meta.url, createDefinition }, argv,
  { input, output: process.stdout, error: process.stderr });
