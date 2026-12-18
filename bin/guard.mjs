#!/usr/bin/env node
// IMMUNE Guard: the "guard" command. See src/cli/guard-cli.mjs and guard --help.
import {main} from '../src/cli/guard-cli.mjs';
process.exitCode=await main(process.argv.slice(2));
