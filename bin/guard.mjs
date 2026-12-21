#!/usr/bin/env node
// IMMUNE Guard: the "guard" command. See src/cli/guard-cli.mjs and guard --help.
// When the reader of a pipe closes early (for example "guard journal policy --dir <ws> | head -n 5"), a write to stdout fails with
// EPIPE, either as an 'error' event on process.stdout or as a synchronous throw. That is not a Guard failure: exit quietly with 0 and
// no stack trace. Every other stdout error keeps the default behavior (it is rethrown).
const isBrokenPipe=(e)=>Boolean(e&&e.code==='EPIPE');
process.stdout.on('error',(e)=>{if(isBrokenPipe(e))process.exit(0);throw e;});
const stdoutWrite=process.stdout.write;
process.stdout.write=function(...args){try{return stdoutWrite.apply(this,args);}catch(e){if(isBrokenPipe(e))process.exit(0);throw e;}};
import {main} from '../src/cli/guard-cli.mjs';
process.exitCode=await main(process.argv.slice(2));
