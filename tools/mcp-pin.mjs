#!/usr/bin/env node
// Kept for existing scripts. Use guard pin tool-list and guard pin s4-tree (src/cli/guard-pin-cli.mjs).
import {pinValue,PIN_VALUE_USAGE} from '../src/cli/guard-pin-cli.mjs';
const [cmd,...rest]=process.argv.slice(2);
if(cmd!=='tool-list'&&cmd!=='s4-tree'){process.stderr.write(PIN_VALUE_USAGE);process.exit(cmd==='--help'||cmd==='-h'?0:2);}
const die=(code,cause,next)=>{process.stderr.write(code+'\ncause: '+cause+'\nnext step: '+next+'\n');process.exit(2);};
process.stdout.write(await pinValue(cmd,rest,die)+'\n');process.exit(0);
