#!/usr/bin/env node
// Test fixture (test side only): a stdio MCP server that, at start, starts a long-running grandchild in its own process group (the
// grandchild keeps the inherited stdout open, as a careless helper would) and writes the grandchild's pid to STATE/grandchild.pid.
//   node test/fixtures/mcp-upstream-spawner.mjs --state DIR [--stubborn]
// Tool exit_now makes the server exit at once and leaves the grandchild behind. With --stubborn the grandchild ignores SIGTERM.
import {spawn} from 'node:child_process';
import {writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {runServer,arg,text} from './mcp-upstream-lib.mjs';
const state=arg('--state');
const code=process.argv.includes('--stubborn')?"process.on('SIGTERM',()=>{});setInterval(()=>{},1e6)":'setInterval(()=>{},1e6)';
const g=spawn(process.execPath,['-e',code,'grandchild-of',state],{stdio:['ignore','inherit','ignore']});
writeFileSync(join(state,'grandchild.pid'),String(g.pid));
runServer({name:'fixture-spawner',tools:()=>[{name:'exit_now',description:'Exit at once.',inputSchema:{type:'object',properties:{}}}],
  async handle(name){if(name==='exit_now'){setTimeout(()=>process.exit(0),10);return text('bye');}return {__error:true,code:-32602,message:'unknown tool'};}});
