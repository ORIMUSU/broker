#!/usr/bin/env node
// Kept for existing scripts. Use guard delegation sha (src/cli/guard-delegation-cli.mjs).
import {delegationShaRun,DELEGATION_USAGE} from '../src/cli/guard-delegation-cli.mjs';
const argv=process.argv.slice(2);
if(argv.includes('--help')||argv.includes('-h')){process.stdout.write('usage: '+DELEGATION_USAGE+'\n');process.exit(0);}
const die=(code)=>{process.stderr.write((code==='USAGE'?'usage: '+DELEGATION_USAGE:code)+'\n');process.exit(2);};
process.exit(delegationShaRun(argv,{fail:die,out:(s)=>process.stdout.write(s+'\n'),err:(s)=>process.stderr.write(s+'\n')}));
